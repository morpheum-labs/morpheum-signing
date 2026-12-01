//! P1 on the real `TxBuilder::sign`. One harness per nonce source, per place
//! the builder's claim comes from (`TxBuilder::new`, which attaches the claim
//! the signer stores, or `with_trading_key_claim`), and per claim the signer
//! stores (nothing, the builder's claim, or one whose range differs). Each
//! runs `sign` once, so no run sees a merge of several configurations.
//!
//! 15 harnesses cover every configuration. With `TxBuilder::new` the attached
//! claim is the stored one and the builder's own claim is never read, so
//! "stores a claim whose range differs" explores the same states as "stores
//! the same claim" (a stored claim with any range and expiry); only the setter
//! variants keep `stores_other`, where the two claims disagree.
//!
//! Values come out of a playback in the order `sign_case::Case` documents.
use crate::common::*;
use morpheum_signing_core::error::SigningError;

fn sign_and_check(source: NonceSource, use_setter: bool, kind: Stored) {
    let (result, attached) = Case::draw(&mut KaniAny, source, use_setter, kind).sign();
    let embedded = assert_p1(&result, attached.as_ref());

    // Each harness covers the outcomes its configuration can reach. With the
    // setter and a stored claim whose range differs, `sign` refuses before it
    // resolves a nonce, so that is the only outcome there.
    let refused = |msg: &str| matches!(&result, Err(SigningError::InvalidClaim(m)) if m == msg);
    let mismatch = use_setter && kind == Stored::DifferentRange;
    if mismatch {
        kani::cover!(
            refused("trading key claim disagrees with the claim stored on the signer"),
            "InvalidClaim: the builder's claim differs from the stored one"
        );
    } else if attached.is_none() {
        kani::cover!(result.is_ok(), "Ok with no claim");
    } else {
        kani::cover!(embedded > 0, "Ok with an embedded claim");
        kani::cover!(
            matches!(result, Err(SigningError::InvalidClaim(_))),
            "InvalidClaim refusal"
        );
        if source != NonceSource::Default {
            kani::cover!(
                refused("nonce sub is outside the trading key claim range"),
                "InvalidClaim: nonce.sub outside the range"
            );
        }
    }
    if source == NonceSource::Provider && !mismatch {
        kani::cover!(
            matches!(result, Err(SigningError::Custom(_))),
            "the provider's error"
        );
    }
    // Not dropped: `ModeInfo` is a recursive type, and CBMC unrolls its drop
    // glue to the unwind bound at every level. Leaking changes no checked value.
    std::mem::forget(result);
}

/// Declares a P1 harness with the shared bound and stubs (see `common`).
macro_rules! p1_harness {
    ($name:ident, $source:expr, $use_setter:expr, $kind:expr) => {
        #[kani::proof]
        #[kani::unwind(4)]
        #[kani::stub(std::time::SystemTime::now, any_system_time)]
        #[kani::stub(morpheum_signing_core::claim::TradingKeyClaim::encode_to_vec, fixed_width_claim_bytes)]
        #[kani::stub(<morpheum_signing_core::types::AccountId as core::ops::Drop>::drop, skip_account_wipe)]
        #[kani::stub(morpheum_signing_core::types::PublicKey::to_account_id, key_account_id)]
        #[kani::stub(prost::encoding::message::encode, skip_message_encode)]
        #[kani::stub(prost::encoding::message::encode_repeated, skip_repeated_message_encode)]
        #[kani::stub(prost::encoding::message::encoded_len, zero_message_len)]
        #[kani::stub(prost::encoding::message::encoded_len_repeated, zero_repeated_message_len)]
        fn $name() {
            sign_and_check($source, $use_setter, $kind);
        }
    };
}

use NonceSource::{Default as DefaultNonce, Manual, Provider};
use Stored::{DifferentRange, Nothing, SameClaim};

p1_harness!(p1_manual_nonce_new_stores_nothing, Manual, false, Nothing);
p1_harness!(p1_manual_nonce_new_stores_same, Manual, false, SameClaim);
p1_harness!(p1_manual_nonce_setter_stores_nothing, Manual, true, Nothing);
p1_harness!(p1_manual_nonce_setter_stores_same, Manual, true, SameClaim);
p1_harness!(
    p1_manual_nonce_setter_stores_other,
    Manual,
    true,
    DifferentRange
);
p1_harness!(
    p1_provider_nonce_new_stores_nothing,
    Provider,
    false,
    Nothing
);
p1_harness!(
    p1_provider_nonce_new_stores_same,
    Provider,
    false,
    SameClaim
);
p1_harness!(
    p1_provider_nonce_setter_stores_nothing,
    Provider,
    true,
    Nothing
);
p1_harness!(
    p1_provider_nonce_setter_stores_same,
    Provider,
    true,
    SameClaim
);
p1_harness!(
    p1_provider_nonce_setter_stores_other,
    Provider,
    true,
    DifferentRange
);
p1_harness!(
    p1_default_nonce_new_stores_nothing,
    DefaultNonce,
    false,
    Nothing
);
p1_harness!(
    p1_default_nonce_new_stores_same,
    DefaultNonce,
    false,
    SameClaim
);
p1_harness!(
    p1_default_nonce_setter_stores_nothing,
    DefaultNonce,
    true,
    Nothing
);
p1_harness!(
    p1_default_nonce_setter_stores_same,
    DefaultNonce,
    true,
    SameClaim
);
p1_harness!(
    p1_default_nonce_setter_stores_other,
    DefaultNonce,
    true,
    DifferentRange
);
