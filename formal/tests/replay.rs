//! Reruns Kani counterexamples against the real code: no stubs, the real
//! claim codec, the real clock. `./run.sh --playback HARNESS PROPERTY` prints
//! a harness's values in the order `Case::draw` takes them; pass them to
//! `replay_p1` with that harness's configuration (its name spells it:
//! `p1_<source>_nonce_<new|setter>_stores_<nothing|same|other>`).
use std::time::{SystemTime, UNIX_EPOCH};

use morpheum_signing_core::{
    claim::TradingKeyClaim,
    error::SigningError,
    types::{PublicKey, SignedTx},
};
use morpheum_signing_formal::sign_case::*;

/// A counterexample's values, consumed in draw order.
struct Values<'a>(std::slice::Iter<'a, u64>);

impl Values<'_> {
    fn next(&mut self) -> u64 {
        *self.0.next().expect("fewer values than the harness draws")
    }
}

impl Draw for Values<'_> {
    fn u32(&mut self) -> u32 {
        u32::try_from(self.next()).expect("a u32 draw got a larger value")
    }
    fn u64(&mut self) -> u64 {
        self.next()
    }
    fn bool(&mut self) -> bool {
        match self.next() {
            0 => false,
            1 => true,
            v => panic!("a bool draw got {v}"),
        }
    }
    fn assume(&mut self, cond: bool) {
        assert!(cond, "the values break an assumption the harness makes");
    }
}

const DAY: u64 = 86_400;

/// P1's `to_account_id` stub returns `SUBJECT` for `KEY`, so `SUBJECT` must be
/// `KEY`'s real id for the harnesses to see what the real `sign` sees.
#[test]
fn subject_is_the_real_account_id_of_the_signing_key() {
    assert_eq!(PublicKey::Ed25519(KEY).to_account_id().0, SUBJECT);
}

/// The real clock cannot be set, so a replay keeps the counterexample's
/// ordering of expiry against the clock instead of the clock itself. `sign`
/// refuses a claim whose expiry is at or before now. An expiry the
/// counterexample had after its clock becomes at least a day after the real
/// clock; one at or before its clock becomes at most the real clock, which
/// only moves forward before `sign` reads it. Either way an expiry the real
/// clock already orders the same way is kept as it is. `sign` reads the
/// expiry only through that check and through the claim's bytes, and every
/// claim in one case shares one expiry, so the stored-versus-attached
/// comparison still takes the counterexample's branch.
fn on_real_clock(expiry: u64, cex_now: u64, real_now: u64) -> u64 {
    if expiry > cex_now {
        expiry.max(real_now + DAY)
    } else {
        expiry.min(real_now)
    }
}

/// Builds the configuration the harness builds from `values`, runs the real
/// `TxBuilder::sign` with the real clock, and asserts P1 on the result.
fn replay_p1(
    source: NonceSource,
    use_setter: bool,
    kind: Stored,
    values: &[u64],
) -> (Result<SignedTx, SigningError>, Option<TradingKeyClaim>) {
    let mut draws = Values(values.iter());
    let mut case = Case::draw(&mut draws, source, use_setter, kind);
    // The clock stub's draw, present when `sign` read the clock. Without it
    // `sign` refused before the clock, whatever the expiry.
    if let Some(&cex_now) = draws.0.next() {
        assert!(
            cex_now <= i64::MAX as u64,
            "the values break an assumption the harness makes"
        );
        let real_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for c in std::iter::once(&mut case.builder_claim).chain(case.stored.as_mut()) {
            c.expiry_timestamp = on_real_clock(c.expiry_timestamp, cex_now, real_now);
        }
    }
    assert!(
        draws.0.next().is_none(),
        "more values than the harness draws"
    );

    let (result, attached) = case.sign();
    assert_p1(&result, attached.as_ref());
    (result, attached)
}

fn refused_for(result: &Result<SignedTx, SigningError>, msg: &str) -> bool {
    matches!(result, Err(SigningError::InvalidClaim(m)) if m == msg)
}

const OUT_OF_RANGE: &str = "nonce sub is outside the trading key claim range";

/// M1 (the range check deleted) failed p1_manual_nonce_setter_stores_nothing
/// with these values: sub 0 below the claim's start.
#[test]
fn m1_counterexample_is_refused() {
    let (result, _) = replay_p1(
        NonceSource::Manual,
        true,
        Stored::Nothing,
        &[
            168430090,
            168430208,
            723401728380766730,
            9223372036854775816,
            0,
            0,
            0,
        ],
    );
    assert!(refused_for(&result, OUT_OF_RANGE));
}

/// M2 (an inclusive range check) failed p1_manual_nonce_new_stores_same with
/// these values: sub equal to the claim's end.
#[test]
fn m2_counterexample_is_refused() {
    let (result, _) = replay_p1(
        NonceSource::Manual,
        false,
        Stored::SameClaim,
        &[
            1098907649,
            3254779895,
            u64::MAX,
            9223372036854775816,
            4294967295,
            3254779895,
            0,
        ],
    );
    assert!(refused_for(&result, OUT_OF_RANGE));
}

/// M5 (the transaction stamped with sub + 1) failed
/// p1_default_nonce_new_stores_same with these values: a one-wide range, so
/// start + 1 is the end.
#[test]
fn m5_counterexample_signs_inside_the_range() {
    let (result, attached) = replay_p1(
        NonceSource::Default,
        false,
        Stored::SameClaim,
        &[536870911, 536870912, 18446744069431361283, 1],
    );
    assert_eq!(
        assert_p1(&result, attached.as_ref()),
        1,
        "signed with the claim embedded"
    );
    assert_eq!(result.unwrap().tx.nonce.unwrap().sub, 536870911);
}

/// A mutation that dropped the signer_info when a claim was attached failed
/// p1_default_nonce_setter_stores_nothing with these values, as
/// `run.sh --playback` printed them.
#[test]
fn dropped_signer_info_counterexample_embeds_the_claim() {
    let (result, attached) = replay_p1(
        NonceSource::Default,
        true,
        Stored::Nothing,
        &[168430090, 168430208, 723401728380766730, 0],
    );
    assert_eq!(
        assert_p1(&result, attached.as_ref()),
        1,
        "signed with the claim embedded"
    );
}

/// The clock mapping keeps an expired counterexample expired.
#[test]
fn an_expired_counterexample_stays_expired() {
    let (result, _) = replay_p1(NonceSource::Default, true, Stored::Nothing, &[1, 2, 5, 10]);
    assert!(refused_for(&result, "claim has expired"));
}
