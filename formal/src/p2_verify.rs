//! P2 on the real `verify_signed_tx`. Its cryptography, preimage policy and
//! claim decoder are replaced by stubs, so the harness can range over every
//! claim the decoder might return rather than over byte strings.
//!
//! No `static` carries a harness choice into a stub: under Kani 0.68 a harness
//! that wrote a zero-initialised `static mut` saw an unrelated `Vec::new()`
//! come back with capacity 1 (see `common::any_system_time`). The claim's range
//! reaches the decoder stub inside the `SigningOptions` it decodes, the
//! preimage stub's outcome follows the account number the verifier passes it,
//! and every other stub draws its own outcome.
// The stubs are named only in `#[kani::stub]` attributes.
#![allow(dead_code)]
use crate::common::*;
use morpheum_primitives::{
    errors::PrimitivesError,
    tx::{PreimageRung, TxVerifyContext},
};
use morpheum_signing_core::{
    claim::TradingKeyClaim,
    error::SigningError,
    proto::tx::v1::{
        self as tx, AuthInfo, ModeInfo, Nonce, SignMode, SignerInfo, Tx, TxBody, TxRaw,
    },
    types::{AccountId, PublicKey, Signature, SignedTx},
    verifier::{verify_signed_tx, VerifiedTx},
};

/// The `SigningOptions` of the claim-bearing signer. The verifier reads them
/// only through the decoder, which `decode_harness_range` replaces, so any of
/// their fields can carry the harness's range to that stub. `nonce_override`
/// is an integer, so the range needs no heap buffer: the start in the high 32
/// bits, the end in the low 32.
fn range_options(start: u32, end: u32) -> tx::SigningOptions {
    tx::SigningOptions {
        algo_hint: "trading_key_claim".into(),
        nonce_override: (u64::from(start) << 32) | u64::from(end),
        ..Default::default()
    }
}

/// Stub for `TradingKeyClaim::decode_from_signing_options`: a claim with the
/// range `range_options` wrote and any value in every other field. Only the
/// harness builds these options, so for the harness's range this returns every
/// claim the real decoder might. The signature is the one fixed field: its
/// bytes reach only `validate`'s all-zero check, which can only add a refusal,
/// and the real decoder always yields this variant.
fn decode_harness_range(
    opts: &tx::SigningOptions,
) -> Result<Option<TradingKeyClaim>, SigningError> {
    Ok(Some(TradingKeyClaim {
        issuer: AccountId(kani::any()),
        subject: AccountId(kani::any()),
        permissions: kani::any(),
        max_daily_usd: kani::any(),
        expiry_timestamp: kani::any(),
        nonce_sub_range_start: (opts.nonce_override >> 32) as u32,
        nonce_sub_range_end: opts.nonce_override as u32,
        signature: Signature::Ed25519(CLAIM_SIG),
    }))
}

/// The account number for which the preimage stub fails. The verifier passes
/// its account number only to `accepted_preimages`, so the harness picks the
/// ladder's outcome per shape through it, and each shape's ladder is concrete.
/// (A ladder whose outcome is drawn merges both outcomes into one value, and
/// CBMC then unrolls the signature loop over a symbolic length.)
const LADDER_FAILS: u64 = 1;

/// Stub for `accepted_preimages`: fails for `LADDER_FAILS`, and otherwise
/// returns a one-rung ladder. The verifier passes each rung's bytes only to the
/// signature check, which is itself a nondeterministic stub, so one rung
/// reaches every outcome of the signature loop that a longer ladder can:
/// verified or not.
fn ladder_by_account(
    _body_bytes: Vec<u8>,
    _auth_info_bytes: Vec<u8>,
    account_number: u64,
    _nonce: Option<Nonce>,
    _ctx: &TxVerifyContext<'_>,
) -> morpheum_primitives::errors::Result<Vec<(PreimageRung, Vec<u8>)>> {
    if account_number == LADDER_FAILS {
        Err(PrimitivesError::InvalidTx(String::new()))
    } else {
        Ok(vec![(PreimageRung::Bound, Vec::new())])
    }
}

/// Stub for the verifier's signature check: any outcome on every call.
fn any_signature_outcome(
    _pubkey: &PublicKey,
    _sign_doc_bytes: &[u8],
    _sig_bytes: &[u8],
    _mode: SignMode,
) -> Result<(), SigningError> {
    if kani::any() {
        Ok(())
    } else {
        Err(SigningError::signing(String::new()))
    }
}

/// Stub for `PublicKey::from_proto_any`: stands for an arbitrary public-key
/// `Any`, parsed to any Ed25519 key or to a parse error. The verifier passes
/// the key only to the signature check and `to_account_id` (both stubs that
/// return any outcome) and to `infer_wallet_type`, which sets only `VerifiedTx`
/// metadata, so no other key type can reach a claim check this one cannot.
fn any_public_key(_any: &morpheum_signing_core::Any) -> Result<PublicKey, SigningError> {
    if kani::any() {
        Ok(PublicKey::Ed25519(kani::any()))
    } else {
        Err(SigningError::signing(String::new()))
    }
}

/// Stubs for the clones the verifier stores in `VerifiedTx` on success. P2
/// reads only whether the verifier failed, never the copies, and a clone
/// cannot fail, so returning defaults changes nothing P2 observes. (The derived
/// `ModeInfo` clone is recursive, and CBMC unrolls it.)
fn default_auth_info(_: &AuthInfo) -> AuthInfo {
    AuthInfo::default()
}

fn default_body(_: &TxBody) -> TxBody {
    TxBody::default()
}

/// Stub for `PublicKey::to_account_id`: any id on every call, so the claim's
/// subject may or may not match the signer.
fn any_account_id(_key: &PublicKey) -> AccountId {
    AccountId(kani::any())
}

/// The key's `Any` reaches only the stubbed `from_proto_any`. (`PublicKey::Agent`
/// encodes to the same `Any` as `Ed25519`, and the real parser decodes both
/// as `Ed25519`.) A signer_info without options carries no claim: a second
/// claim could only add a refusal.
fn signer_info(signing_options: Option<tx::SigningOptions>) -> SignerInfo {
    SignerInfo {
        public_key: Some(morpheum_signing_core::Any::default()),
        mode_info: Some(ModeInfo {
            sum: Some(tx::mode_info::Sum::Single(tx::mode_info::Single {
                mode: kani::any(),
            })),
        }),
        signing_options,
        ..Default::default()
    }
}

fn verify(
    account_number: u64,
    signer_infos: Vec<SignerInfo>,
    nonce: Option<Nonce>,
) -> Result<VerifiedTx, SigningError> {
    let tx = Tx {
        body: Some(TxBody::default()),
        signatures: vec![Vec::new(); signer_infos.len()],
        auth_info: Some(AuthInfo {
            signer_infos,
            gas_limit: 25_000,
        }),
        nonce,
    };
    // The raw bytes reach only the stubbed `accepted_preimages`.
    let signed = SignedTx::new(tx, Vec::new(), Some(TxRaw::default()));
    let ctx = TxVerifyContext {
        chain_id: "c",
        genesis_hash: &[],
        fork_version: 0,
    };
    let result = verify_signed_tx(&signed, &ctx, account_number, kani::any());
    // Not dropped: `ModeInfo` is a recursive type, and CBMC unrolls its drop
    // glue to the unwind bound at every level. Leaking changes no checked value.
    std::mem::forget(signed);
    result
}

/// The shape with the claim on the second of two signer_infos.
const CLAIM_SECOND: u8 = 3;

/// One or two signer_infos, one of which carries a claim with range
/// `[start, end)`; the nonce is (or is not) inside that range. Returns the
/// verifier's result and which shape ran.
fn verify_case(want_in_range: bool) -> (Result<VerifiedTx, SigningError>, u8) {
    let (start, end): (u32, u32) = (kani::any(), kani::any());
    let nonce = if kani::any() { Some(any_nonce()) } else { None };
    let in_range = nonce.is_some_and(|n| start <= n.sub && n.sub < end);
    kani::assume(in_range == want_in_range);
    let options = range_options(start, end);

    // One verifier call per shape, each passing literals, so every vector the
    // verifier loops over has a concrete length. Shape 0 fails the preimage
    // ladder; the others pass it.
    let shape: u8 = kani::any();
    let result = match shape {
        0 => verify(LADDER_FAILS, vec![signer_info(Some(options))], nonce),
        1 => verify(0, vec![signer_info(Some(options))], nonce),
        2 => verify(
            0,
            vec![signer_info(Some(options)), signer_info(None)],
            nonce,
        ),
        _ => verify(
            0,
            vec![signer_info(None), signer_info(Some(options))],
            nonce,
        ),
    };
    (result, shape.min(CLAIM_SECOND))
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(
    morpheum_signing_core::claim::TradingKeyClaim::decode_from_signing_options,
    decode_harness_range
)]
#[kani::stub(morpheum_primitives::tx::accepted_preimages, ladder_by_account)]
#[kani::stub(
    morpheum_signing_core::verifier::verify_signature,
    any_signature_outcome
)]
#[kani::stub(morpheum_signing_core::types::PublicKey::to_account_id, any_account_id)]
#[kani::stub(std::fmt::format, no_format)]
#[kani::stub(<morpheum_signing_core::types::AccountId as core::ops::Drop>::drop, skip_account_wipe)]
#[kani::stub(
    morpheum_signing_core::types::PublicKey::from_proto_any,
    any_public_key
)]
#[kani::stub(<morpheum_signing_core::proto::tx::v1::AuthInfo as core::clone::Clone>::clone, default_auth_info)]
#[kani::stub(<morpheum_signing_core::proto::tx::v1::TxBody as core::clone::Clone>::clone, default_body)]
fn p2_out_of_range_rejected() {
    let (result, shape) = verify_case(false);
    assert!(
        result.is_err(),
        "a claim-bearing tx whose nonce is outside the range is rejected"
    );
    // Every earlier check can pass, so the range checks themselves are reached,
    // on the second signer as well as the first.
    let by = |msg: &str| matches!(&result, Err(SigningError::ClaimVerification(m)) if m == msg);
    kani::cover!(
        by("trading key claim requires a nonce.sub inside its range"),
        "rejected for carrying no nonce"
    );
    kani::cover!(
        by("nonce sub is outside the trading key claim range"),
        "rejected for a nonce.sub outside the range"
    );
    kani::cover!(
        shape == CLAIM_SECOND && by("nonce sub is outside the trading key claim range"),
        "the second signer's claim is range-checked"
    );
    std::mem::forget(result);
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(
    morpheum_signing_core::claim::TradingKeyClaim::decode_from_signing_options,
    decode_harness_range
)]
#[kani::stub(morpheum_primitives::tx::accepted_preimages, ladder_by_account)]
#[kani::stub(
    morpheum_signing_core::verifier::verify_signature,
    any_signature_outcome
)]
#[kani::stub(morpheum_signing_core::types::PublicKey::to_account_id, any_account_id)]
#[kani::stub(std::fmt::format, no_format)]
#[kani::stub(<morpheum_signing_core::types::AccountId as core::ops::Drop>::drop, skip_account_wipe)]
#[kani::stub(
    morpheum_signing_core::types::PublicKey::from_proto_any,
    any_public_key
)]
#[kani::stub(<morpheum_signing_core::proto::tx::v1::AuthInfo as core::clone::Clone>::clone, default_auth_info)]
#[kani::stub(<morpheum_signing_core::proto::tx::v1::TxBody as core::clone::Clone>::clone, default_body)]
fn p2_in_range_can_pass() {
    let (result, _) = verify_case(true);
    kani::cover!(
        result.is_ok(),
        "the stubs admit acceptance of an in-range nonce"
    );
    std::mem::forget(result);
}
