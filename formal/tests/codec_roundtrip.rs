//! The claim codec round trip on the boundary grid, without Kani: for every
//! pair of range ends at a varint width boundary and several expiry widths,
//! decoding the builder's `SigningOptions` yields the embedded claim.
//!
//! This is a test, not a proof. `src/codec.rs` runs the same round trip under
//! Kani on fixed claims. The claims and the `SigningOptions` come from
//! `sign_case`, as in the harnesses.
use morpheum_signing_core::claim::TradingKeyClaim;
use morpheum_signing_formal::sign_case::{claim, embedded_options};

/// Zero, which proto3 leaves off the wire, and both sides of every u32 varint
/// width boundary (1 to 5 bytes), plus the signed-int edge.
const RANGE_ENDS: [u32; 14] = [
    0,
    1,
    127,
    128,
    16_383,
    16_384,
    2_097_151,
    2_097_152,
    268_435_455,
    268_435_456,
    (1 << 31) - 1,
    1 << 31,
    u32::MAX - 1,
    u32::MAX,
];

/// Expiry varint widths 0 (omitted), 1, 2, 4, 6, 9 and 10 bytes.
const EXPIRIES: [u64; 8] = [0, 1, 128, 1 << 21, 1 << 35, 1 << 56, u64::MAX - 1, u64::MAX];

#[test]
fn decoded_claim_is_the_embedded_claim_on_the_boundary_grid() {
    for start in RANGE_ENDS {
        for end in RANGE_ENDS {
            for expiry in EXPIRIES {
                let original = claim(start, end, expiry);
                let decoded =
                    TradingKeyClaim::decode_from_signing_options(&embedded_options(&original));
                assert!(
                    matches!(&decoded, Ok(Some(c)) if *c == original),
                    "start {start}, end {end}, expiry {expiry}: decoded {decoded:?}"
                );
            }
        }
    }
}
