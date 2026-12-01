//! Kani harnesses for the trading-key nonce-range promise. Run them with
//! `./run.sh` (see its header). `cargo test` runs the tests in `tests/`, which
//! need no Kani.
//!
//! P1: every `SignedTx` that `TxBuilder::sign` returns `Ok` with a trading-key
//!     claim in `SignerInfo.signing_options` carries `Some(nonce)` with
//!     `nonce.sub` in the claim's `[nonce_sub_range_start, nonce_sub_range_end)`.
//! P2: `verify_signed_tx` returns `Err` for every `SignedTx` whose
//!     `signing_options` decode to a claim when `tx.nonce` is `None` or
//!     `nonce.sub` lies outside that claim's range.
//!
//! `p1_sign` drives the real `TxBuilder::sign` and proves, for every nonce
//! source and claim configuration, that an `Ok` transaction embeds
//! `embedded_options(attached)` in at least one signer_info exactly when a
//! claim is attached and carries a nonce inside the attached claim's range. It
//! replaces the claim codec with a fixed-width one; `sign` calls the codec only
//! to compare two claims and to embed one, both codecs are deterministic and
//! injective on the claims built here, so the comparison takes the same branch
//! and the embedded bytes come from the same claim under either codec.
//!
//! That leaves the codec itself: P1 also needs a verifier's decode of
//! `embedded_options(c)` to yield `c`'s range. `codec` runs that round trip on
//! the real codec under Kani for two fixed claims, and
//! `tests/codec_roundtrip.rs` runs it for 1568 boundary claims. Neither proves
//! it for every range: with symbolic range values CBMC does not finish (see
//! `codec`).
//!
//! `p2_verify` drives the real `verify_signed_tx` with the decoder replaced by
//! a stub returning an arbitrary claim, so it covers every byte string that
//! decodes to a claim, not only the builder's encoding.
//!
//! `sign_case` is the one module compiled without Kani: the claim family, the
//! P1 configuration and the P1 check, shared with the tests so a
//! counterexample reruns through the same construction against the real code.
pub mod sign_case;

#[cfg(kani)]
mod codec;
#[cfg(kani)]
mod common;
#[cfg(kani)]
mod p1_sign;
#[cfg(kani)]
mod p2_verify;
