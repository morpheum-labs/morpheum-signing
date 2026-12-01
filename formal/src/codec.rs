//! The claim codec round trip that P1 composes with: a verifier that decodes
//! the builder's `SigningOptions` reads back the claim the builder embedded.
//! Real prost on both sides: `embedded_options` encodes the claim and then its
//! `Any`, and `TradingKeyClaim::decode_from_signing_options` decodes both.
//!
//! Each harness runs that round trip on one fixed claim and asserts the decoded
//! claim equals the original in every field. They are executions, not a proof
//! for all ranges: with a symbolic range value, prost's varint loops and
//! proto3's zero-field skip branch on that value, CBMC cannot decide those
//! branches, and every later byte offset becomes symbolic; no such run
//! finished within the time limit. The boundary-value grid in
//! `tests/codec_roundtrip.rs` covers the varint widths without Kani.
//!
//! Each harness has distinct range ends, so a codec that drops, duplicates or
//! swaps them fails it.
use crate::common::*;
use morpheum_signing_core::claim::{TradingKeyClaim, TRADING_KEY_CLAIM_TYPE_URL};

/// Stub for `core::str::from_utf8`, which prost calls once per decoded
/// `string` field. The only one on this path is `Any.type_url`, which holds
/// the claim type URL; for those bytes (all ASCII) this returns what the real
/// function does, a `str` over the same bytes. Any other input fails
/// verification, so a passing run never relied on the stub elsewhere. The real
/// validator branches on the buffer's address alignment, which CBMC leaves
/// symbolic, and the merged result makes the rest of the decode symbolic.
pub fn from_utf8_claim_type_url(v: &[u8]) -> Result<&str, std::str::Utf8Error> {
    assert!(
        v == TRADING_KEY_CLAIM_TYPE_URL.as_bytes(),
        "from_utf8 on bytes other than the claim type URL"
    );
    // SAFETY: the bytes equal a `&str` constant, so they are valid UTF-8.
    Ok(unsafe { std::str::from_utf8_unchecked(v) })
}

fn roundtrip(start: u32, end: u32, expiry: u64) {
    let original = claim(start, end, expiry);
    let decoded = TradingKeyClaim::decode_from_signing_options(&embedded_options(&original));
    assert!(
        matches!(&decoded, Ok(Some(c)) if *c == original),
        "the decoded claim is the embedded claim"
    );
}

/// Declares a round-trip harness with the shared bound and stubs (see `common`).
macro_rules! codec_harness {
    ($name:ident, $start:expr, $end:expr, $expiry:expr) => {
        #[kani::proof]
        #[kani::unwind(11)]
        #[kani::stub(prost::encoding::skip_field, skip_field_unreachable)]
        #[kani::stub(prost::encoding::bytes::merge, merge_bytes_one_copy)]
        #[kani::stub(std::fmt::format, no_format)]
        #[kani::stub(<morpheum_signing_core::types::AccountId as core::ops::Drop>::drop, skip_account_wipe)]
        #[kani::stub(core::str::from_utf8, from_utf8_claim_type_url)]
        fn $name() {
            roundtrip($start, $end, $expiry);
        }
    };
}

// One-byte range varints, a ten-byte expiry varint.
codec_harness!(codec_roundtrip_short_range, 10, 20, u64::MAX);
// Five-byte range varints; a zero expiry, which proto3 leaves off the wire.
codec_harness!(codec_roundtrip_long_range, 1 << 31, u32::MAX, 0);
