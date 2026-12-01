# Reference: trading-key claim nonce range

Details behind [SKILL.md](SKILL.md): what each harness fixes, why each stub and assumption is sound, the bounds, the break table and the measured cost. Paths are relative to the repo root.

## Harnesses

### p1: `formal/src/p1_sign.rs`, `formal/src/sign_case.rs`

Each harness runs `TxBuilder::sign` once, on one configuration, so no run merges several configurations. `Case::draw` builds the configuration and `assert_p1` checks the result. The replay tests use the same two functions, so a replay builds exactly what the harness built.

The harness name spells the configuration: `p1_<source>_nonce_<new|setter>_stores_<nothing|same|other>`.

- `<source>`: `manual` calls `with_nonce` with any nonce. `provider` calls `with_nonce_provider` with a provider that returns any nonce or fails. `default` sets neither, so `sign` uses `nonce_with_claim_sub_start`.
- `new` attaches the claim the signer stores, through `TxBuilder::new`. `setter` also calls `with_trading_key_claim`.
- `nothing`, `same` and `other` say what the signer stores: no claim, the builder's claim, or a claim whose range differs.

That gives 15 harnesses. `new` with `other` is left out. With `TxBuilder::new` the attached claim is the stored one, so it explores the same states as `new` with `same`.

The harness draws the builder claim's range and expiry, the stored claim's range for `other`, every nonce field, whether the provider answers, and the clock. The claim's issuer, subject, permissions, daily limit and signature are fixed. The subject is `SUBJECT`, the account id of the signing key `KEY`, so `sign`'s subject check passes on every path. The range checks read only the range, the expiry and whether the signature is all zero.

`assert_p1` checks every `Ok` result:

- Every signer_info with `signing_options` holds exactly `embedded_options(attached)`.
- At least one signer_info embeds the claim when a claim is attached, and none does when no claim is attached.
- The transaction has a nonce, and its `sub` lies in `[nonce_sub_range_start, nonce_sub_range_end)` of the attached claim.

Covers, gated by configuration (the others are UNREACHABLE on purpose):

- With a claim attached: "Ok with an embedded claim" and "InvalidClaim refusal".
- With a claim and a manual or provider nonce: "InvalidClaim: nonce.sub outside the range".
- With no claim attached: "Ok with no claim".
- With the setter and a stored claim whose range differs: "InvalidClaim: the builder's claim differs from the stored one". That is the only outcome there, because `sign` refuses before it resolves a nonce.
- With a provider: "the provider's error".

### p2: `formal/src/p2_verify.rs`

`verify_case` draws a claim range, a nonce or none, and one of four shapes: one claim-bearing signer with a failing preimage ladder, one claim-bearing signer, the claim on the first of two signers, or the claim on the second. It assumes the nonce is outside the range (`p2_out_of_range_rejected`) or inside it (`p2_in_range_can_pass`). The range reaches the decoder stub in the claim-bearing signer's `SigningOptions.nonce_override`, and the stub draws every other field of the decoded claim. The ladder's outcome reaches its stub through the account number the verifier passes it.

Two signers are enough. The verifier treats every signer alike except that signer 0 sets the `VerifiedTx` metadata (`i == 0`), so a claim at any later position behaves as it does at position 1. A claim on the other signer too could only add a refusal, because each claim's checks must all pass.

- `p2_out_of_range_rejected` asserts `Err`. Its covers "rejected for carrying no nonce", "rejected for a nonce.sub outside the range" and "the second signer's claim is range-checked" show that the claim checks themselves reject, on either signer.
- `p2_in_range_can_pass` asserts nothing. Its cover, "the stubs admit acceptance of an in-range nonce", shows that the verifier, with these stubs, can accept an in-range claim. Without it, a verifier that refused every claim transaction with the range message would still pass the first harness.

### codec: `formal/src/codec.rs`, `formal/tests/codec_roundtrip.rs`

`codec_roundtrip_short_range` uses claim(10, 20, u64::MAX). Its range ends are distinct one-byte varints, and its expiry is the longest varint. `codec_roundtrip_long_range` uses claim(2^31, u32::MAX, 0). Its range ends are five-byte varints, and its zero expiry is left off the wire. Each encodes with `embedded_options` and asserts that `decode_from_signing_options` returns the same claim in every field. They draw no values, so they are executions on the real codec, not proofs over all claims.

`formal/tests/codec_roundtrip.rs` runs the same round trip with no stubs for 14 range ends (zero and both sides of every u32 varint width) squared, times 8 expiries.

A symbolic proof was tried and measured. With a symbolic range value, prost's varint loop and proto3's zero-field skip branch on that value. CBMC cannot decide those branches, every later byte offset becomes symbolic, and no such run finished in 555 s.

## Stubs

Each stub replaces one function for cost or to range over outcomes. "Re-check when" names the code whose change can break the stub's argument.

| Stub (in `formal/src`) | Replaces | Harnesses | Why the property cannot tell the difference | Re-check when |
| --- | --- | --- | --- | --- |
| `common::any_system_time` | `std::time::SystemTime::now` | p1 | Any instant up to `i64::MAX` seconds after the epoch. After `sign`'s `duration_since(UNIX_EPOCH).map(as_secs).unwrap_or(0)`, that is every `now_secs` the real clock can produce. A pre-epoch clock maps to 0, which a draw of 0 also gives. | `sign`'s clock read (builder.rs:427-430) |
| `common::fixed_width_claim_bytes` | `TradingKeyClaim::encode_to_vec` | p1 | Expiry, start and end as fixed-width big-endian bytes. Every other field is the same in every claim p1 builds, so on those claims this encoding is deterministic and injective, like prost's. `sign` reads claim bytes only to compare the stored and attached claims (builder.rs:410) and to embed one (builder.rs:508-513). Both depend only on those two properties. | how `sign` uses claim bytes, or a claim field that p1 starts to vary |
| `common::skip_message_encode`, `skip_repeated_message_encode`, `zero_message_len`, `zero_repeated_message_len` | `prost::encoding::message::{encode, encode_repeated, encoded_len, encoded_len_repeated}` | p1 | In `sign` they write the signer_infos into `auth_info_bytes` and the messages into `body_bytes`. Those bytes reach only the `SignDoc`, which the harness signer ignores, and the raw fields of `SignedTx`, which P1 does not read. The claim's `Any` uses prost's string and bytes encoders, not these. | `sign` branching on encoded bytes or lengths, or P1 reading raw bytes |
| `common::key_account_id` | `PublicKey::to_account_id` | p1 | Returns `SUBJECT` for every key. `SUBJECT` is the real id of `KEY`, which `subject_is_the_real_account_id_of_the_signing_key` in `formal/tests/replay.rs` checks. `sign` hashes only its signer's key (builder.rs:432-433), and that key is `KEY` in every p1 harness, so each call returns the real value. It skips SHA-256, whose round loops run past the unwind bound. | `sign` hashing any key but its signer's, or p1 starting to vary the key |
| `common::skip_account_wipe` | `<AccountId as Drop>::drop` | all | It only zeroes the bytes of an id being dropped, which nothing reads afterwards. | never, unless `AccountId`'s drop starts doing more |
| `common::skip_field_unreachable` | `prost::encoding::skip_field` | codec | It fails verification if reached. A pass proves no decode skipped a field, so the stub changed nothing. | Nothing. A change shows up as a FAIL that names the stub. |
| `common::merge_bytes_one_copy` | `prost::encoding::bytes::merge` | codec | Its body is prost's own `bytes::merge_one_copy`. Both replace the field with the next `len` bytes after the same checks. It avoids a `copy_to_bytes` recursion CBMC cannot rule out. | a prost upgrade |
| `common::no_format` | `std::fmt::format` | codec, p2 | Only error messages are formatted. The assertions read whether a call failed. The covers that read a message read literal ones, which never pass through `format`. | a cover or assertion that reads a formatted message |
| `codec::from_utf8_claim_type_url` | `core::str::from_utf8` | codec | Exact on the claim type URL, the only string the decode reads. It fails verification on any other input. | Nothing. A change shows up as a FAIL that names the stub. |
| `p2_verify::decode_harness_range` | `TradingKeyClaim::decode_from_signing_options` | p2 | Returns a claim with the harness's range and any value in every other field, so for that range it returns every claim the real decoder can. The verifier reads `signing_options` through the decoder (verifier.rs:233-234). Its only other use passes them, inside the `auth_info` bytes it takes from `tx_raw` or re-encodes (verifier.rs:169-172), to the stubbed ladder. So the harness can carry the range in any of their fields. The signature is fixed and non-zero. Its bytes reach only `validate`'s all-zero check, which can only add a refusal, and the real decoder always yields the Ed25519 variant. | the verifier reading `signing_options` elsewhere, the decoder's return type, or a verifier check that reads the claim's signature |
| `p2_verify::ladder_by_account` | `morpheum_primitives::tx::accepted_preimages` | p2 | Fails for the harness's `LADDER_FAILS` account number and returns one rung otherwise. The verifier passes the account number only to this function (verifier.rs:179-185), and it passes rung bytes only to the signature check, which is itself a stub with any outcome. So one rung reaches every outcome a longer ladder can. | the verifier using the account number or the `auth_info` bytes (verifier.rs:169-172) elsewhere, or reading rung contents or the rung kind |
| `p2_verify::any_signature_outcome` | `verifier::verify_signature` | p2 | Any outcome on every call. | none |
| `p2_verify::any_public_key` | `PublicKey::from_proto_any` | p2 | Any Ed25519 key, or a parse error. The key reaches only the signature check and `to_account_id` (both stubs with any outcome) and `infer_wallet_type`, which sets only metadata. So no other key type reaches a claim check this one cannot. | the verifier using the key type in a claim check |
| `p2_verify::any_account_id` | `PublicKey::to_account_id` | p2 | Any id on every call, so the claim's subject may or may not match the signer. The verifier calls it twice per signer (verifier.rs:230, 236). The real function returns the same id both times, and the stub may return two, which only adds outcomes. | none |
| `p2_verify::default_auth_info`, `default_body` | `<AuthInfo as Clone>::clone`, `<TxBody as Clone>::clone` | p2 | The verifier clones them into `VerifiedTx` on success. P2 reads only whether the call failed, and a clone cannot fail. | P2 reading `VerifiedTx` contents |

No stub passes a harness choice through a `static`. Under Kani 0.68, a harness that wrote a zero-initialised `static mut` saw an unrelated `Vec::new()` come back with capacity 1. Keep it that way. Draw inside the stub, or pass the value through the stubbed function's arguments as p2 does.

## Assumptions

`kani::assume` appears in three places:

- `any_system_time`: the clock is at most `i64::MAX` seconds after the epoch, the real clock's range.
- `Case::draw` for `stores_other`: the stored claim's range differs from the builder claim's. That is the configuration's definition.
- `verify_case`: whether the nonce is in range, which splits the two p2 harnesses.

The covers show that none of them empties a harness.

## Bounds and flags

`run.sh` passes these, and its header explains each one.

- `#[kani::unwind(4)]` on p1 and p2, `#[kani::unwind(11)]` on codec for the ten-byte varint loop. Unwinding assertions stay on, so a loop that needs more fails the harness instead of hiding paths.
- `--unwindset memcmp.0:80` for CBMC's built-in `memcmp`. The longest comparison is P1's embedded `wasm_seed`, about 75 bytes under the fixed-width stub.
- p1 and p2 also get `<drop_glue::<[ModeInfo]>>:1`. `ModeInfo` is a recursive proto type, and every `ModeInfo` here is `Sum::Single`, so its drop glue never re-enters itself. CBMC checks that. The mangled name carries a hash of the dependency's path, so `run.sh` reads it from each built goto program and stops unless exactly one name matches. The harnesses also `std::mem::forget` their results, so the recursive drop glue never runs on them.
- codec gets CBMC's `--max-field-sensitivity-array-size 512`. The encoder fills the claim's 214-byte `Any` one byte at a time, and CBMC tracks a buffer byte by byte only up to that size (64 by default). Without the flag the decode reads symbolic bytes and times out.
- codec gets Kani's `--no-assertion-reach-checks`. Those harnesses draw nothing and assume nothing, so their one path reaches the assertion or fails, and the reachability checks would only add run time.

## Break table

Each row is a break applied to the real code in a scratch copy, the harness that must catch it, and what `run.sh` reported at the sync commit. Use the row for the property you touched, then restore the copy.

| Break | Edit | Run | Verdict | Check that catches it |
| --- | --- | --- | --- | --- |
| M1 | delete the claim range check in `sign` (builder.rs:502-506) | `formal/run.sh p1_manual_nonce_setter_stores_nothing`, and `cargo test --manifest-path formal/Cargo.toml --test replay` fails | FAIL | `sign_case::assert_p1.assertion.4` "nonce.sub inside the attached claim's [start, end)" |
| M2 | make `sign`'s range check inclusive (`..=`) (builder.rs:502) | `formal/run.sh p1_manual_nonce_new_stores_same`, and `cargo test --manifest-path formal/Cargo.toml --test replay` fails | FAIL | `sign_case::assert_p1.assertion.4` "nonce.sub inside the attached claim's [start, end)" |
| M3 | start the default nonce at the range end (builder.rs:368) | `formal/run.sh p1_default_nonce_setter_stores_nothing`, and `cargo test --manifest-path formal/Cargo.toml --test replay` fails | VACUOUS | `p1_sign::sign_and_check.cover.3` "Ok with an embedded claim" |
| M5 | stamp the transaction with `sub + 1` (builder.rs:566) | `formal/run.sh p1_default_nonce_new_stores_same`, and `cargo test --manifest-path formal/Cargo.toml --test replay` fails | FAIL | `sign_case::assert_p1.assertion.4` "nonce.sub inside the attached claim's [start, end)" |
| NOSI | drop the signer_info when a claim is attached (builder.rs:517) | `formal/run.sh p1_default_nonce_setter_stores_nothing`, and `cargo test --manifest-path formal/Cargo.toml --test replay` fails | FAIL | `sign_case::assert_p1.assertion.8` "an attached claim is embedded somewhere" |
| M4 | encode the range start into the end field, in `to_proto_inner` (claim.rs:268-269) | `formal/run.sh codec`, and `cargo test --manifest-path formal/Cargo.toml --test codec_roundtrip` fails | FAIL | `codec::roundtrip.assertion.1` "the decoded claim is the embedded claim" |
| M9 | encode start and end swapped, in `to_proto_inner` (claim.rs:268-269) | `formal/run.sh codec`, and `cargo test --manifest-path formal/Cargo.toml --test codec_roundtrip` fails | FAIL | `codec::roundtrip.assertion.1` "the decoded claim is the embedded claim" |
| V5 | decode the end from the start field, in `decode_from_signing_options` (claim.rs:251) | `formal/run.sh codec`, and `cargo test --manifest-path formal/Cargo.toml --test codec_roundtrip` fails | FAIL | `codec::roundtrip.assertion.1` "the decoded claim is the embedded claim" |
| V1 | delete the verifier's range check (verifier.rs:246-250) | `formal/run.sh p2_out_of_range_rejected` | FAIL | `p2_verify::p2_out_of_range_rejected.assertion.1` "a claim-bearing tx whose nonce is outside the range is rejected" |
| V2 | make the verifier's range check inclusive (`..=`) (verifier.rs:246) | `formal/run.sh p2_out_of_range_rejected` | FAIL | `p2_verify::p2_out_of_range_rejected.assertion.1` "a claim-bearing tx whose nonce is outside the range is rejected" |
| V3 | skip the range check when the nonce is missing (verifier.rs:241-250) | `formal/run.sh p2_out_of_range_rejected` | FAIL | `p2_verify::p2_out_of_range_rejected.assertion.1` "a claim-bearing tx whose nonce is outside the range is rejected" |
| V6 | range-check only the first signer's claim (verifier.rs:246) | `formal/run.sh p2_out_of_range_rejected` | FAIL | `p2_verify::p2_out_of_range_rejected.assertion.1` "a claim-bearing tx whose nonce is outside the range is rejected" |

M3 is VACUOUS, not FAIL. The default nonce then sits outside the range, so `sign` refuses every claim, and no `Ok` is left to check. Under M1 the range-refusal cover also becomes unsatisfiable, and FAIL takes precedence.

## Playback values

`formal/run.sh --playback HARNESS PROPERTY_ID` prints one failed property's values in draw order. The `run.sh` header lists the order for each group, and the doc of `sign_case::Case` is the source of truth for p1. `formal/tests/replay.rs` takes p1's list as printed. Codec harnesses draw nothing, so their playback is empty, and `cargo test --manifest-path formal/Cargo.toml --test codec_roundtrip` prints the failing claim instead.

## Cost

Measured at the sync commit with `run.sh` and 2 jobs, on a 96 GiB machine at load 6 to 13. Peak memory is `/usr/bin/time`'s maximum resident set size, which includes CBMC.

| Harness | Wall time | Peak memory | Covers |
| --- | --- | --- | --- |
| `p1_sign::p1_default_nonce_new_stores_nothing` | 33 s | 0.9 GiB | 1 of 6 satisfied (5 unreachable) |
| `p1_sign::p1_default_nonce_new_stores_same` | 112 s | 4.9 GiB | 2 of 6 satisfied (4 unreachable) |
| `p1_sign::p1_default_nonce_setter_stores_nothing` | 112 s | 4.8 GiB | 2 of 6 satisfied (4 unreachable) |
| `p1_sign::p1_default_nonce_setter_stores_other` | 65 s | 4.8 GiB | 1 of 6 satisfied (5 unreachable) |
| `p1_sign::p1_default_nonce_setter_stores_same` | 116 s | 5.2 GiB | 2 of 6 satisfied (4 unreachable) |
| `p1_sign::p1_manual_nonce_new_stores_nothing` | 33 s | 0.9 GiB | 1 of 6 satisfied (5 unreachable) |
| `p1_sign::p1_manual_nonce_new_stores_same` | 112 s | 5.4 GiB | 3 of 6 satisfied (3 unreachable) |
| `p1_sign::p1_manual_nonce_setter_stores_nothing` | 121 s | 5.1 GiB | 3 of 6 satisfied (3 unreachable) |
| `p1_sign::p1_manual_nonce_setter_stores_other` | 60 s | 4.9 GiB | 1 of 6 satisfied (5 unreachable) |
| `p1_sign::p1_manual_nonce_setter_stores_same` | 119 s | 5.2 GiB | 3 of 6 satisfied (3 unreachable) |
| `p1_sign::p1_provider_nonce_new_stores_nothing` | 96 s | 4.5 GiB | 2 of 6 satisfied (4 unreachable) |
| `p1_sign::p1_provider_nonce_new_stores_same` | 207 s | 11.0 GiB | 4 of 6 satisfied (2 unreachable) |
| `p1_sign::p1_provider_nonce_setter_stores_nothing` | 216 s | 10.0 GiB | 4 of 6 satisfied (2 unreachable) |
| `p1_sign::p1_provider_nonce_setter_stores_other` | 109 s | 9.3 GiB | 1 of 6 satisfied (5 unreachable) |
| `p1_sign::p1_provider_nonce_setter_stores_same` | 203 s | 10.6 GiB | 4 of 6 satisfied (2 unreachable) |
| `p2_verify::p2_in_range_can_pass` | 137 s | 9.4 GiB | 1 of 1 satisfied |
| `p2_verify::p2_out_of_range_rejected` | 212 s | 16.7 GiB | 3 of 3 satisfied |
| `codec::codec_roundtrip_long_range` | 14 s | 0.7 GiB | none |
| `codec::codec_roundtrip_short_range` | 14 s | 0.7 GiB | none |

The whole run took 1069 s with 2 jobs. The cargo tests take under a second once built.

## Kani notes for this crate

- Kani exits 0 when a cover is UNSATISFIABLE. `run.sh`'s VACUOUS verdict exists for that.
- Kani writes its symbol-table files with every `0` in a name escaped as `\0`. `run.sh`'s lookup of the `ModeInfo` drop glue allows for that. A checkout whose path hash happens to contain a `0` broke an earlier version.
- Every target dir belongs to one checkout. Cargo can treat another checkout's harness build as fresh, so `run.sh` stamps the target dir with its checkout and refuses a foreign one.
- Concrete playback of a whole harness may not finish. `run.sh --playback` restricts CBMC to the one property.
- Kani's `--harness-timeout` stops CBMC. An outer `timeout` on `cargo kani` does not stop the CBMC child, so `run.sh` runs each harness in its own process group and kills the group.
