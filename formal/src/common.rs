//! Kani-only pieces: the draw source, the clock, and the stubs the harnesses
//! name. Everything a replay shares lives in `sign_case`, re-exported here.
// The stubs are named only in `#[kani::stub]` attributes, which rustc does not
// count as uses.
#![allow(dead_code)]
pub use crate::sign_case::*;
use morpheum_signing_core::{
    claim::TradingKeyClaim,
    proto::tx::v1::Nonce,
    types::{AccountId, PublicKey},
};

/// Draws every value with `kani::any`.
pub struct KaniAny;

impl Draw for KaniAny {
    fn u32(&mut self) -> u32 {
        kani::any()
    }
    fn u64(&mut self) -> u64 {
        kani::any()
    }
    fn bool(&mut self) -> bool {
        kani::any()
    }
    fn assume(&mut self, cond: bool) {
        kani::assume(cond)
    }
}

pub fn any_nonce() -> Nonce {
    Nonce {
        monotonic: kani::any(),
        ts_ms: kani::any(),
        sub: kani::any(),
    }
}

/// Stub for `std::time::SystemTime::now`: any instant whose seconds since the
/// epoch fit the platform's `i64` clock. After `sign`'s
/// `.duration_since(UNIX_EPOCH).map(as_secs).unwrap_or(0)` that is every
/// `now_secs` the real clock can produce; a pre-epoch clock maps to 0, which
/// `secs == 0` also yields here. Drawn here, not handed over in a
/// `static mut`: under Kani 0.68 a harness that wrote a zero-initialised
/// `static mut` saw `Vec::new()` come back with capacity 1.
pub fn any_system_time() -> std::time::SystemTime {
    let secs: u64 = kani::any();
    kani::assume(secs <= i64::MAX as u64);
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
}

/// Stub for `prost::encoding::skip_field`, which prost calls only for a field
/// tag the message does not define. It fails verification if reached, so a
/// passing harness proves no decode in it skips a field and the stub changed
/// nothing. Its purpose is cost: CBMC cannot fold the tag bytes it reads back,
/// so without the stub it explores the recursive group-skipping path.
pub fn skip_field_unreachable(
    _wire_type: prost::encoding::WireType,
    _tag: u32,
    _buf: &mut impl bytes::Buf,
    _ctx: prost::encoding::DecodeContext,
) -> Result<(), prost::DecodeError> {
    panic!("prost skipped an unknown field")
}

/// Stub for `AccountId`'s zeroize-on-drop. It only overwrites the 32 bytes of
/// an id that is being dropped, which nothing reads afterwards, so skipping it
/// changes no value any harness observes.
pub fn skip_account_wipe(_id: &mut AccountId) {}

/// Stub for `PublicKey::to_account_id` in P1: `SUBJECT`, `KEY`'s real id, for
/// every key. `sign` hashes only its signer's key, which is always `KEY` in
/// P1, so the stub returns the real value on every call P1 makes. It skips
/// SHA-256, whose round loops run past P1's unwind bound.
pub fn key_account_id(_key: &PublicKey) -> AccountId {
    AccountId(SUBJECT)
}

/// Stub for `TradingKeyClaim::encode_to_vec`: the expiry, range start and
/// range end as fixed-width big-endian integers. Every other claim field is the
/// same constant in every claim the P1 harnesses build, so on those claims this
/// encoding is, like prost's, deterministic and injective. Unlike prost's, its
/// length does not depend on the values, so CBMC writes no byte at a symbolic
/// offset. `TxBuilder::sign` reads claim bytes only to compare two claims and
/// to embed them, and both results depend only on those two properties.
pub fn fixed_width_claim_bytes(claim: &TradingKeyClaim) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&claim.expiry_timestamp.to_be_bytes());
    out.extend_from_slice(&claim.nonce_sub_range_start.to_be_bytes());
    out.extend_from_slice(&claim.nonce_sub_range_end.to_be_bytes());
    out
}

/// Stubs for prost's nested-message encoders. In `TxBuilder::sign` they write
/// the `SignerInfo`s into `auth_info_bytes` and the messages into
/// `body_bytes`. Those bytes reach only the `SignDoc`, which the harness
/// signer ignores, and the raw fields of `SignedTx`, which P1 does not read; no
/// branch in `sign` reads them. P1 reads the in-memory `Tx`, which these stubs
/// do not touch. The claim's own `Any` is encoded by `Any::encode_raw`, which
/// calls prost's string and bytes encoders, not these.
pub fn skip_message_encode<M: prost::Message>(_tag: u32, _msg: &M, _buf: &mut impl bytes::BufMut) {}

pub fn skip_repeated_message_encode<M: prost::Message>(
    _tag: u32,
    _msgs: &[M],
    _buf: &mut impl bytes::BufMut,
) {
}

pub fn zero_message_len<M: prost::Message>(_tag: u32, _msg: &M) -> usize {
    0
}

pub fn zero_repeated_message_len<M: prost::Message>(_tag: u32, _msgs: &[M]) -> usize {
    0
}

/// Stub for `prost::encoding::bytes::merge`, the decoder of a `bytes` field.
/// Its body is prost's own `bytes::merge_one_copy`, which prost uses for
/// `string` fields: both replace the field with the next `len` bytes after
/// the same wire-type, varint and underflow checks. `merge` copies through
/// `Buf::copy_to_bytes`, whose default goes through `BytesMut::put`, which
/// can call `copy_to_bytes` again; CBMC cannot rule that branch out, so it
/// unrolls the recursion. The one-copy path has no such call.
pub fn merge_bytes_one_copy(
    wire_type: prost::encoding::WireType,
    value: &mut impl prost::encoding::BytesAdapter,
    buf: &mut impl bytes::Buf,
    _ctx: prost::encoding::DecodeContext,
) -> Result<(), prost::DecodeError> {
    prost::encoding::check_wire_type(prost::encoding::WireType::LengthDelimited, wire_type)?;
    let len = prost::encoding::decode_varint(buf)?;
    if len > buf.remaining() as u64 {
        #[allow(deprecated)]
        return Err(prost::DecodeError::new("buffer underflow"));
    }
    value.replace_with(bytes::Buf::take(&mut *buf, len as usize));
    Ok(())
}

/// Stub for `std::fmt::format`, which the decode and verify paths call only
/// to build error messages. The assertions read only whether a call failed;
/// the covers that read a message read ones built from string literals, which
/// never pass through `format`. An empty message changes nothing either sees.
pub fn no_format(_args: std::fmt::Arguments<'_>) -> String {
    String::new()
}
