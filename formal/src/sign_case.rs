//! One `TxBuilder::sign` call as the P1 harnesses configure it, and the P1
//! check on its result. Compiled without Kani as well, so `tests/replay.rs`
//! reruns a counterexample through the same construction against the real
//! code, with no stubs.
use std::future::Future;
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use morpheum_signing_core::{
    builder::TxBuilder,
    claim::TradingKeyClaim,
    error::SigningError,
    nonce::NonceProvider,
    proto::tx::v1::{self as tx, Nonce, SignDoc},
    signer::Signer,
    types::{AccountId, PublicKey, Signature, SignedTx, WalletType},
    Any,
};
use prost::Message;

/// The signing key. Concrete: no range check reads key bytes.
pub const KEY: [u8; 32] = [0x11; 32];
/// `KEY`'s account id, the SHA-256 of its bytes. `sign` refuses a claim whose
/// subject is any other id. `tests/replay.rs` checks it against the real hash.
pub const SUBJECT: [u8; 32] = [
    0x02, 0xd4, 0x49, 0xa3, 0x1f, 0xbb, 0x26, 0x7c, 0x8f, 0x35, 0x2e, 0x99, 0x68, 0xa7, 0x9e, 0x3e,
    0x5f, 0xc9, 0x5c, 0x1b, 0xbe, 0xaa, 0x50, 0x2f, 0xd6, 0x45, 0x4e, 0xbd, 0xe5, 0xa4, 0xbe, 0xdc,
];
/// Non-zero, so `TradingKeyClaim::validate` does not refuse it as unset.
pub const CLAIM_SIG: [u8; 64] = [0x33; 64];

/// A claim whose range and expiry are the caller's; every other field is
/// fixed. The range checks read only the range, the expiry and (through
/// `validate`) whether the signature is all zero.
pub fn claim(start: u32, end: u32, expiry: u64) -> TradingKeyClaim {
    TradingKeyClaim {
        issuer: AccountId(KEY),
        subject: AccountId(SUBJECT),
        permissions: 1,
        max_daily_usd: 1_000,
        expiry_timestamp: expiry,
        nonce_sub_range_start: start,
        nonce_sub_range_end: end,
        signature: Signature::Ed25519(CLAIM_SIG),
    }
}

/// The `SigningOptions` that `TxBuilder::sign` embeds for `claim`, written out
/// here from its documented shape rather than taken from the builder.
pub fn embedded_options(claim: &TradingKeyClaim) -> tx::SigningOptions {
    tx::SigningOptions {
        wasm_seed: claim.to_proto_any().encode_to_vec(),
        algo_hint: "trading_key_claim".into(),
        ..Default::default()
    }
}

/// Polls `fut` once. Every future built here completes without waiting, so
/// `Pending` is a harness bug.
pub fn poll_once<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("harness future was not ready on its first poll"),
    }
}

/// A `Signer` with a fixed key and signature that may store a claim.
pub struct HarnessSigner {
    pub stored: Option<TradingKeyClaim>,
}

#[async_trait]
impl Signer for HarnessSigner {
    async fn sign(&self, _sign_doc: &SignDoc) -> Result<Signature, SigningError> {
        Ok(Signature::Ed25519([0x44; 64]))
    }
    fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(KEY)
    }
    fn wallet_type(&self) -> WalletType {
        WalletType::Native
    }
    /// Overridden to skip the SHA-256 of the default. `sign` passes the id
    /// only to the nonce provider, which ignores it.
    fn account_id(&self) -> AccountId {
        AccountId(KEY)
    }
    fn trading_key_claim(&self) -> Option<&TradingKeyClaim> {
        self.stored.as_ref()
    }
}

/// A provider whose one answer was drawn up front: a nonce, or a failure.
/// `sign` asks a provider at most once, so this reaches every outcome a
/// provider that draws on each call can.
pub struct DrawnProvider(pub Option<Nonce>);

#[async_trait]
impl NonceProvider for DrawnProvider {
    async fn next_nonce(&self, _account_id: &AccountId) -> Result<Nonce, SigningError> {
        self.0
            .ok_or_else(|| SigningError::custom("provider failed"))
    }
}

/// Where a case's values come from: `kani::any` in the harnesses, a
/// counterexample's values in a replay.
pub trait Draw {
    fn u32(&mut self) -> u32;
    fn u64(&mut self) -> u64;
    fn bool(&mut self) -> bool;
    /// Kani assumes `cond`; a replay requires its values to satisfy it.
    fn assume(&mut self, cond: bool);
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum NonceSource {
    Manual,
    /// A provider that returns any nonce, or fails.
    Provider,
    Default,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Stored {
    Nothing,
    SameClaim,
    DifferentRange,
}

pub enum NonceInput {
    Manual(Nonce),
    /// `None`: the provider fails.
    Provider(Option<Nonce>),
    Default,
}

/// Everything one `sign` call depends on. `draw` takes the values in a fixed
/// order, which is the order concrete playback prints them in:
///
/// 1. builder claim: `nonce_sub_range_start` (u32), `nonce_sub_range_end`
///    (u32), `expiry_timestamp` (u64);
/// 2. `Stored::DifferentRange` only: the stored claim's start (u32) and end
///    (u32), which must differ from the builder claim's range as a pair;
/// 3. `Manual`: `monotonic` (u64), `ts_ms` (u32), `sub` (u32).
///    `Provider`: whether it answers (bool), then `monotonic`, `ts_ms`, `sub`,
///    drawn even when it fails. `Default`: nothing;
/// 4. during `sign`, the clock's seconds (u64), which the harnesses' clock
///    stub draws when `sign` reads the clock: only with a claim attached, once
///    the claim comparison and the nonce have not refused.
pub struct Case {
    pub use_setter: bool,
    pub builder_claim: TradingKeyClaim,
    pub stored: Option<TradingKeyClaim>,
    pub nonce: NonceInput,
}

impl Case {
    pub fn draw(d: &mut impl Draw, source: NonceSource, use_setter: bool, kind: Stored) -> Case {
        let builder_claim = claim(d.u32(), d.u32(), d.u64());
        let stored = match kind {
            Stored::Nothing => None,
            Stored::SameClaim => Some(builder_claim.clone()),
            Stored::DifferentRange => {
                let (start, end) = (d.u32(), d.u32());
                d.assume(
                    (start, end)
                        != (
                            builder_claim.nonce_sub_range_start,
                            builder_claim.nonce_sub_range_end,
                        ),
                );
                Some(claim(start, end, builder_claim.expiry_timestamp))
            }
        };
        let nonce = match source {
            NonceSource::Manual => NonceInput::Manual(draw_nonce(d)),
            NonceSource::Provider => {
                let answers = d.bool();
                let nonce = draw_nonce(d);
                NonceInput::Provider(answers.then_some(nonce))
            }
            NonceSource::Default => NonceInput::Default,
        };
        Case {
            use_setter,
            builder_claim,
            stored,
            nonce,
        }
    }

    /// The claim `sign` attaches: the setter's, or else the one the signer
    /// stores (`TxBuilder::new` copies it).
    pub fn attached(&self) -> Option<&TradingKeyClaim> {
        if self.use_setter {
            Some(&self.builder_claim)
        } else {
            self.stored.as_ref()
        }
    }

    /// Builds the transaction, runs `sign` once, and returns its result with
    /// the attached claim. `sign` reads the clock through `SystemTime::now`,
    /// which the harnesses stub and a replay leaves real.
    pub fn sign(self) -> (Result<SignedTx, SigningError>, Option<TradingKeyClaim>) {
        let attached = self.attached().cloned();
        let mut builder = TxBuilder::new(HarnessSigner {
            stored: self.stored,
        });
        if self.use_setter {
            builder = builder.with_trading_key_claim(self.builder_claim);
        }
        builder = builder
            .with_genesis_hash(vec![0xAB])
            .add_message(Any {
                type_url: "/m".into(),
                value: Vec::new(),
            })
            .with_trading_key_address("k");
        builder = match self.nonce {
            NonceInput::Manual(nonce) => builder.with_nonce(nonce),
            NonceInput::Provider(answer) => builder.with_nonce_provider(DrawnProvider(answer)),
            NonceInput::Default => builder,
        };
        (poll_once(builder.sign()), attached)
    }
}

fn draw_nonce(d: &mut impl Draw) -> Nonce {
    Nonce {
        monotonic: d.u64(),
        ts_ms: d.u32(),
        sub: d.u32(),
    }
}

/// P1 on one result: an `Ok` transaction embeds `embedded_options(attached)`
/// in every signer_info and in at least one when a claim is attached, embeds
/// nothing when none is, and carries a nonce whose sub lies in the attached
/// claim's half-open range. Returns how many signer_infos embed the claim.
pub fn assert_p1(
    result: &Result<SignedTx, SigningError>,
    attached: Option<&TradingKeyClaim>,
) -> usize {
    let Ok(signed) = result else { return 0 };
    assert!(signed.tx.auth_info.is_some(), "a signed tx has auth_info");
    let mut embedded = 0;
    for si in &signed.tx.auth_info.as_ref().unwrap().signer_infos {
        match (&si.signing_options, attached) {
            (None, None) => {}
            (Some(opts), Some(c)) => {
                assert!(
                    *opts == embedded_options(c),
                    "embedded bytes are the attached claim"
                );
                assert!(
                    signed.tx.nonce.is_some(),
                    "a claim-bearing tx carries a nonce"
                );
                let sub = signed.tx.nonce.unwrap().sub;
                assert!(
                    c.nonce_sub_range_start <= sub && sub < c.nonce_sub_range_end,
                    "nonce.sub inside the attached claim's [start, end)"
                );
                embedded += 1;
            }
            (Some(_), None) => panic!("signing_options without an attached claim"),
            (None, Some(_)) => panic!("an attached claim was not embedded"),
        }
    }
    // Without this, an Ok transaction with no signer_info at all would pass
    // the loop above with nothing checked.
    assert!(
        attached.is_none() || embedded > 0,
        "an attached claim is embedded somewhere"
    );
    embedded
}
