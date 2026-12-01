---
name: formal-claim-nonce-range
description: "Kani proofs that a trading-key claim transaction keeps nonce.sub inside the claim's [start, end). TxBuilder::sign never returns one outside it, and verify_signed_tx rejects one with no nonce or a nonce.sub outside the range. The claim codec round trip is checked by Kani on fixed claims and by a boundary test. Use when a change touches TxBuilder::new or sign or their nonce and claim setters, TradingKeyClaim encoding, decoding or validate, PublicKey::from_proto_any or to_account_id, verify_signed_tx, SignedTx, the claim error variants, the Signer or NonceProvider traits, or the Tx, AuthInfo, SignerInfo, SigningOptions or Nonce protos, or to check whether the nonce-range promise still holds."
---

# Formal check: trading-key claim nonce range

`formal/` holds Kani proof harnesses and two plain cargo tests. The harnesses run the real `TxBuilder::sign` and the real `verify_signed_tx`, and the codec harnesses run the real claim codec. The table below says which parts are proven for every value and which are only tested. When a change touches the covered code, yours or a teammate's, run the group the covered-code table names. Before a PR that touches it, run everything.

## The promises

- **P1.** Every transaction that `TxBuilder::sign()` returns as `Ok` with a trading-key claim in `SignerInfo.signing_options` carries a nonce. Its `nonce.sub` lies in that claim's `[nonce_sub_range_start, nonce_sub_range_end)`.
- **P2.** `verify_signed_tx` returns `Err` for every transaction whose `signing_options` decode to a claim when `tx.nonce` is `None` or `nonce.sub` lies outside that claim's range.

Why it matters. A claim gives a trading key its own slice of the account's nonce space. A claim transaction outside its slice can take a nonce that belongs to the owner or to another key. A verifier that accepts one lets a delegated key act outside its delegation.

## What is proven and what is only tested

| Leg | Checked by | Scope |
| --- | --- | --- |
| P1, sign side | Kani proof, 15 harnesses in `formal/src/p1_sign.rs` | Every claim range and expiry, every nonce, every clock reading. The nonce comes from `with_nonce`, from a provider that answers or fails, or from the default. The claim comes from `with_trading_key_claim` or from the signer, and the signer stores no claim, the same claim, or one with another range. One message and one signer. |
| Codec, embed then decode | Kani on 2 fixed claims in `formal/src/codec.rs`, and `formal/tests/codec_roundtrip.rs` on 1568 boundary claims | Not proven for every claim. CBMC does not finish once the range values are symbolic. |
| P2, verify side | Kani proof, 2 harnesses in `formal/src/p2_verify.rs` | Every claim the decoder can return, with its signature fixed to a non-zero value. Any nonce or none, any `now`, one or two signers with the claim on either. Key parsing, the preimage ladder and the signature checks may return any outcome. |

P1 is proven for the claim object that `sign` embeds. The codec leg says the verifier decodes the same range back from those bytes, and it is tested, not proven. P2 does not depend on the codec, because its decoder stub can return any claim.

## Does your change touch it?

Code the harnesses run, at the sync commit. A change here means rerun the group named.

| File | Item | Lines | Rerun |
| --- | --- | --- | --- |
| `crates/core/src/builder.rs` | `TxBuilder::new`, which copies the signer's claim | 110-111 | p1 |
| | `with_nonce`, `with_nonce_provider`, `with_trading_key_claim` | 285, 292, 356 | p1 |
| | `nonce_with_claim_sub_start` | 361 | p1 |
| | `sign`: genesis guard, stored-claim comparison, claim validation and subject check, nonce resolution, claim block, nonce stamp | 381-570 (402, 406-415, 417-438, 440-447, 497-514, 566) | p1 |
| `crates/core/src/claim.rs` | `validate` | 85 | p1 p2 |
| | `TradingKeyClaimProto` (range fields are tags 6 and 7), `encode_to_vec`, `to_proto_any`, `decode_from_signing_options`, `to_proto_inner` | 31-49, 172, 181, 211, 261 | codec p1, and the cargo tests |
| `crates/core/src/verifier.rs` | `verify_signed_tx`: preimage ladder call, key parse, claim block with its subject check | 132-278 (179, 200, 233-253) | p2 |
| `crates/core/src/types.rs` | `Signature`, `SignedTx` | 272, 311 | p1 p2 |
| | `PublicKey::from_proto_any`, which `sign` runs on its signer's key | 171 | p1 |
| `crates/core/src/error.rs` | `InvalidClaim` and `ClaimVerification`, whose messages the covers match | 66, 73, 150-157 | p1 p2 |
| `crates/core/src/signer.rs`, `crates/core/src/nonce.rs` | the `Signer` and `NonceProvider` traits, which P1 implements with its own types | signer.rs:41-89, nonce.rs:21-28 | p1 |
| `../morpheum-proto` | `Tx`, `AuthInfo`, `SignerInfo`, `SigningOptions` and `Nonce` in `proto/tx/v1` | sibling repo | everything |

Code a stub replaces. A rerun cannot see a change here, so re-check that stub's row in [reference.md](reference.md) instead.

| Item | Where | Replaced in |
| --- | --- | --- |
| `PublicKey::from_proto_any` | `crates/core/src/types.rs:171` | p2 |
| `PublicKey::to_account_id` | `crates/core/src/types.rs:223` | p1 p2 |
| `verify_signature` | `crates/core/src/verifier.rs:301` | p2 |
| `accepted_preimages` | `../morpheum-primitives`, `src/tx` | p2 |
| the default `Signer::account_id` and `Signer::trading_key_claim` | `crates/core/src/signer.rs:61, 89` | p1, whose signer overrides both |
| `SystemTime::now`, and prost's message encoders | std, prost | p1 |

To see what a branch changed, run these from the repo root:

```bash
git diff --stat e34436a -- crates/core/src/builder.rs crates/core/src/claim.rs \
  crates/core/src/verifier.rs crates/core/src/types.rs crates/core/src/error.rs \
  crates/core/src/signer.rs crates/core/src/nonce.rs
git -C ../morpheum-proto diff --stat 13c0860 -- proto/tx/v1
git -C ../morpheum-primitives diff --stat a2151fd -- src/tx
```

Before a PR that touches anything in either table, run everything.

## Run the check

You need:

- Kani 0.68.0 and its CBMC. Install them with `cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup`. `run.sh` refuses any other version and prints that command.
- The sibling checkouts the workspace needs (`../cryptogram`, `../morpheum-primitives`, `../morpheum-proto`) at commits that build together. The sync record below lists the set this check was confirmed with.
- bash 3.2 or later, perl and pkill. macOS ships them. On a minimal Linux image, install them.
- About 20 GiB of free disk. `run.sh` checks before the build and again before each harness, and stops below `FORMAL_MIN_FREE_GIB`, which defaults to 20. The target dir grows to about 2 GB.
- Up to 18 GiB of RAM per parallel job. The default is one job per 20 GiB of RAM, at most 2. `-j N` overrides it.

From the repo root:

```bash
formal/run.sh                                    # all 19 harnesses
formal/run.sh p2                                 # one group: p1, p2 or codec
formal/run.sh p2_in_range_can_pass               # one harness, by full name or the part after ::
cargo test --manifest-path formal/Cargo.toml     # codec boundary grid and P1 replays, no Kani
```

`run.sh` takes several groups or harness names at once. It builds once, then prints one line per harness and a summary. On unmodified code at the sync commit, with 2 jobs on a lightly loaded machine:

```text
summary: 19 harnesses, 19 PASS, 0 FAIL, 0 VACUOUS, 0 ERROR, 0 TIMEOUT in 1069s; exit 0
```

In that run each p1 harness took 33 to 216 s, the p2 harnesses 137 and 212 s, and each codec harness 14 s, so with 2 jobs the p1 group takes about 14 minutes, p2 about 4 and codec under 1. [reference.md](reference.md) lists each harness. The build before them took 33 s in a fresh checkout, and `run.sh` prints its time. Machine load stretches these times a lot. One harness took 112 s on a quiet machine and 547 s at load 200. The cargo tests take a few seconds after their first build.

`run.sh` builds into `$CARGO_TARGET_DIR`, which defaults to `formal/target`, and writes each run's logs under its `formal-logs/<UTC time>-<pid>/`. They hold `summary.txt` and a `.log` and `.result` per harness. A later run in the same checkout reuses the target dir and rebuilds only what changed. Each checkout needs its own target dir, and `run.sh` refuses one that another checkout built. `formal/run.sh --help` prints the options and environment variables.

Never run `cargo kani` by hand and read its exit status as the verdict. Kani exits 0 when a cover is unsatisfiable, and `run.sh` is what catches that.

## Read the result

| Verdict | Meaning | What to do |
| --- | --- | --- |
| PASS | Kani reported VERIFICATION SUCCESSFUL, and no cover is UNSATISFIABLE. The property holds for every input in that harness's scope. | Nothing. |
| FAIL | A property failed. The line lists each failed check's id and description. | Follow the next section. |
| VACUOUS | Kani reported success, but a cover is UNSATISFIABLE. An outcome the harness exists to reach never happens, so its assertions may hold for no input at all. UNREACHABLE covers are fine, because each harness gates its covers by configuration. | Treat it as a failure. Find what made the outcome impossible, such as a refusal that now fires on every input, a stub, or an assumption. [reference.md](reference.md) lists each harness's covers. |
| TIMEOUT | No verdict. Kani's `--harness-timeout` (`FORMAL_TIMEOUT`, default 1200 s) or the watchdog stopped it. | Rerun on a quieter machine, or raise `FORMAL_TIMEOUT`. A TIMEOUT is never a pass. |
| ERROR | No verdict, because of a build error, a failed symbol lookup, or low disk. | Read the log the line names. A line that says `not run` means free disk fell under `FORMAL_MIN_FREE_GIB` during the run. Free some space, then rerun just those harnesses by name. |

`run.sh` exits 0 when every harness passes, 1 on any FAIL, 3 on a VACUOUS with no FAIL, 4 on an ERROR with neither, and 5 when only TIMEOUTs remain besides PASS. It exits 2 when it refused to start and 130 when interrupted.

## Tell a real bug from a modeling error

A FAIL is either a bug in the covered code or a harness or stub that no longer matches the code. Decide by running the real code, not by reading the trace.

**P1 (`p1_sign::*`).** Print the failing values, then replay them on the real code.

1. Take the property id from a `failed:` line. If several harnesses fail, replay one. The manual-nonce harness is the simplest. Then run `formal/run.sh --playback HARNESS PROPERTY_ID`. It runs CBMC on that one property, which took about a minute for this harness. For example:

   ```bash
   formal/run.sh --playback p1_manual_nonce_setter_stores_nothing sign_case::assert_p1.assertion.4
   ```

   It prints the values in draw order, such as `[168430090, 168430208, 723401728380766730, 9223372036854775816, 0, 0, 0]`. The order is the builder claim's start, end and expiry. For `*_stores_other` the stored claim's start and end come next. A manual nonce adds its monotonic, ts_ms and sub. A provider adds whether it answers (0 or 1), then monotonic, ts_ms and sub. The clock's seconds come last, and only when `sign` read the clock. `sign_case::Case` documents the order.
2. Add a test to `formal/tests/replay.rs` that passes those values to `replay_p1` with the harness's configuration. The name `p1_<source>_nonce_<new|setter>_stores_<nothing|same|other>` spells it. `<source>` is `NonceSource::Manual`, `Provider` or `Default`. `new` means `use_setter` is false and `setter` means true. `nothing`, `same` and `other` are `Stored::Nothing`, `SameClaim` and `DifferentRange`. Write it as a plain test, as `m1_counterexample_is_refused` is. It fails while the bug is there and passes once the code is fixed, so it stays as a regression test.
3. Run `cargo test --manifest-path formal/Cargo.toml --test replay`. `replay_p1` runs the real `TxBuilder::sign` with no stubs, the real codec and the real clock, then asserts P1.
   - A panic in `assert_p1` means the bug is real. Report it as steps in the code's words, with the claim's range, the nonce `sign` used, and what `sign` returned.
   - A pass means the counterexample needed a stub or an assumption. Find which one in [reference.md](reference.md), and fix the harness or the stub, not the product code.
   - Older replay tests may fail as well. Some expect a valid claim to sign, so they also catch a change that refuses valid claims.

**Codec (`codec::*`).** A failed `codec::roundtrip.assertion.1` is a real codec bug, because every codec stub is exact or fails when reached. A failed check that names a stub, such as "from_utf8 on bytes other than the claim type URL" or "prost skipped an unknown field", means the decode took a path the stub does not model. Then `cargo test --manifest-path formal/Cargo.toml --test codec_roundtrip` decides. It runs the real codec with no stubs and prints the first boundary claim whose decoded claim differs. If it fails, the codec bug is real. If it passes, extend the stub.

**P2 (`p2_verify::*`).** There is no replay. Print the values with `--playback` and read them against `formal/src/p2_verify.rs`. The `run.sh` header lists their order. Each P2 stub returns the range that [reference.md](reference.md) states and argues is enough. A FAIL is real only when one transaction, one account number and one `now` could make every stub call in the trace return what it shows, all at once. For example, the two `to_account_id` calls for one signer (verifier.rs:230 and 236) must return the same id. A FAIL that needs anything else is a modeling error.

## After you fix or drop a change

Rerun the group you ran and the cargo tests. Every harness should PASS again, which is 15 PASS for p1, and any replay test you added should now pass.

## Change covered code on purpose

1. Run the group for your change. On a FAIL or VACUOUS, first decide with the section above whether it is a real bug. Only a modeling error, or a promise you mean to change, means the harness, a stub or the promise needs an update.
2. If the promise itself changes, for example a claim range that becomes inclusive, change the assertion in `formal/src/sign_case.rs` (`assert_p1`) or in `formal/src/p2_verify.rs`, and say so in the PR. Never loosen an assertion only to get a PASS.
3. If the code the harnesses drive changes shape, extend them. Examples are a new nonce source, a new builder setter, a new `TradingKeyClaim` field, or a new check in the claim block. P1's configuration lives in `Case` in `sign_case.rs`, and P2's in `verify_case` in `p2_verify.rs`. Recheck every stub in [reference.md](reference.md) whose "Re-check when" names the changed code.
4. Rerun everything: `formal/run.sh` and `cargo test --manifest-path formal/Cargo.toml`.
5. Show that each property you touched can still fail. In a scratch copy, apply its break from the break table in [reference.md](reference.md), rerun the harness it names, check the verdict it lists, and restore the copy.
6. Update every file and line number in this file and in [reference.md](reference.md) (the covered-code, stub and break tables), and the commits in the diff commands. Then move the sync commit, but only after steps 4 and 5 pass on that commit.

## What the check does not cover

- The codec round trip for every claim. Kani runs it on two claims and the cargo test on 1568. Neither is a proof.
- Anything outside `SignedTx.tx`. P1 reads the in-memory `Tx`. `SignedTx.raw_bytes` and `tx_raw` are `TxRaw` encodings, and `TxRaw` has no nonce field. The harness signer ignores the `SignDoc`, so P1 also says nothing about what the signature binds.
- What `VerifiedTx` reports on `Ok`. P2 checks only whether the call fails.
- Signers other than the harness's own. P1 fixes what `Signer` returns. The native and wasm signers are not run.
- Claims whose issuer, subject, permissions, daily limit or signature vary. P1 and both codec checks fix them. The range checks do not read them, but that is argued, not run. P1's subject is the signing key's account id, so `sign`'s refusal of any other subject never runs in P1.
- Builder fields the harnesses fix. The memo, gas limit, agent DID and presentation keep their defaults, the genesis hash is one byte, and the trading key address is "k". So the genesis refusal and the address derived from the claim's subject never run. Transactions with more than one message are not run either.
- What the verifier relies on: signature checks, the preimage ladder from `morpheum-primitives`, public-key parsing and account-id hashing. P2 lets each return any outcome. It proves the range logic holds whatever they decide, not that they decide correctly.
- The claim's own signature. `verify_signed_tx` leaves its cryptographic check to the chain side (claim.rs:106-110) and refuses only an all-zero one (claim.rs:92). P2 fixes it to a non-zero value, so P2 says nothing about it.
- Three or more signers, or two claim-bearing signers, in P2. [reference.md](reference.md) argues why one or two signers reach every case, but no harness runs them.
- Other entry points and verifiers: `SignedTx::decode` of wire bytes, `build_sign_doc`, the wasm package, and any verifier outside this repo.
- Whether `sign` refuses before or after a provider hands out a nonce. That is the guard-order invariant, a separate property.
- Longer loops than the bounds. p1 and p2 unwind loops at most 4 times, and codec 11 times. Kani fails a harness whose loop needs more, so a bound never hides a path silently.

## Sync record

- Sync commit: `e34436a`. It names the product code this check was confirmed against. `formal/` and this skill may land in a later commit, so compare the covered code against the sync commit with the diff commands above.
- Sibling checkouts: cryptogram `5ace694`, morpheum-primitives `a2151fd`, morpheum-proto `13c0860`.
- Tools: Kani 0.68.0 with CBMC 6.11.0. rustc 1.98.1 for the cargo tests.
- Result: at `3d6885d` 19 of 19 PASS and the cargo tests pass (6 tests). At `b10a2b6`, which moved claim validation in `sign` ahead of nonce resolution, the p1 group passes 15 of 15 again. The p2 and codec code did not change between the two commits. At `e34436a`, which requires the claim subject to be the signing key in `sign` and `verify_signed_tx`, 19 of 19 PASS and the cargo tests pass (7 tests). P1 then needed its claim subject set to the signing key's real account id and a `to_account_id` stub, and breaks M1 and V1 still FAIL with the checks the break table names.

Move the sync commit forward only after you confirm that the verification still describes the code at the new commit. Run everything there, and check each item and line in both covered-code tables.

## Upkeep

CI does not build or test `formal/`, so nothing but this skill flags drift. When commits changed the covered code and nobody reran this check, use `/maintain-formal-verification-skill`. In Claude Code it is `/pstack:maintain-formal-verification-skill`. It brings the harnesses and this record back in line with the code, and it tells drift from a real bug.
