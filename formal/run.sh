#!/usr/bin/env bash
# Runs this crate's Kani harnesses and says, per harness, whether a pass can
# be trusted. Bash 3.2 or later (macOS's /bin/bash), plus perl for process
# groups.
#
#   ./run.sh [-j N] [GROUP | HARNESS]...     verify (default: all)
#   ./run.sh --playback HARNESS PROPERTY_ID  print one property's values
#
# Groups: p1 (every p1_sign::* harness), p2 (every p2_verify::*), codec (every
# codec::*), all (all three). A HARNESS is a full name such as
# p1_sign::p1_manual_nonce_new_stores_same, or the part after the last ::
# when that is unique.
#
# One line per harness as it finishes, then a summary:
#   PASS     VERIFICATION SUCCESSFUL and no cover UNSATISFIABLE.
#   FAIL     a property failed; its id and description follow. Feed the id to
#            --playback for the values, and those to tests/replay.rs.
#   VACUOUS  a cover is UNSATISFIABLE: an outcome the harness exists to reach
#            never happens, so its assertions may hold for no input at all.
#            UNREACHABLE covers are fine: each harness gates its covers by
#            configuration, and those outside it are unreachable on purpose.
#   TIMEOUT  inconclusive: Kani's --harness-timeout, or this script's watchdog
#            FORMAL_GRACE seconds later, stopped it. Rerun on a quieter
#            machine or raise FORMAL_TIMEOUT.
#   ERROR    no verdict: a build or CBMC error (read the log), or not run
#            because free disk fell under FORMAL_MIN_FREE_GIB.
# Exit status: 0 every harness PASS; 1 a FAIL; 3 a VACUOUS (and no FAIL);
# 4 an ERROR (and neither of those), also for a failed build or symbol
# lookup; 5 only TIMEOUTs besides PASS; 2 refused to start (usage, Kani
# version, disk space).
#
# Environment (all optional):
#   CARGO_TARGET_DIR     default: target/ next to this script; one per checkout
#   FORMAL_LOGS          default: $CARGO_TARGET_DIR/formal-logs/<UTC time>-<pid>
#   FORMAL_JOBS          harnesses verified at once (default: see JOBS)
#   FORMAL_TIMEOUT       Kani's --harness-timeout, seconds (default 1200)
#   FORMAL_GRACE         watchdog slack past that, seconds (default 300)
#   FORMAL_KANI_VERSION  the Kani version to accept (default 0.68.0)
#   FORMAL_MIN_FREE_GIB  refuse below this much free disk (default 20)
#   FORMAL_CBMC_ARGS     extra CBMC arguments, word-split, appended
#
# JOBS: each harness is one single-threaded CBMC process, and memory bounds
# how many fit at once. Peaks measured with /usr/bin/time (each result line
# shows its own): under 1 GiB for codec, about 5 GiB for most p1 harnesses,
# 9 to 11 GiB for the claim-bearing provider ones and p2_in_range_can_pass,
# and 18 GiB for p2_out_of_range_rejected. So the default is one job per
# 20 GiB of RAM, at most 2, which leaves room for other work on a shared
# machine; -j N overrides it.
#
# CBMC --unwindset entries, on top of each harness's #[kani::unwind] bound:
# - memcmp.0:80 raises the bound of CBMC's built-in memcmp loop alone. The
#   longest byte comparison is the 75-byte wasm_seed P1 compares (the decode
#   path compares a 55-byte type URL).
# - <drop_glue::<[ModeInfo]>>:1 for the modules in DROP_BOUND_MODULES. It
#   bounds the recursion of the drop glue of a `ModeInfo` slice: `ModeInfo` is
#   a recursive proto type (`Sum::Multi` holds a `Vec<ModeInfo>`). Every
#   `ModeInfo` here is `Sum::Single`, so the glue never re-enters itself; CBMC
#   checks that with a recursion unwinding assertion. The mangled name carries
#   a hash of the dependency's path, so it is read from each harness's built
#   goto program, and the run stops unless exactly one name matches. Kani
#   writes that file with every "0" in a name escaped as "\0", so the pattern
#   allows a backslash before any character and the lookup removes them.
# Unwinding assertions stay on, so a bound that is too low fails instead of
# hiding paths.
#
# The codec harnesses get two more flags (see flags_for):
# - CBMC's --max-field-sensitivity-array-size 512. The encoder fills the
#   claim's 214-byte Any one byte at a time, and CBMC tracks a buffer byte by
#   byte only up to that size (64 by default). Without it the decode reads
#   symbolic bytes and the run times out.
# - Kani's --no-assertion-reach-checks. Those harnesses draw no value and
#   assume nothing, so their one path reaches the assertion or fails, and
#   the reachability checks (most of their run time) can guard nothing.
#
# --playback prints the values a failed property's counterexample draws, in
# the order the harness draws them:
# - p1: the builder claim's start (u32), end (u32), expiry (u64); for
#   *_stores_other the stored claim's start and end (u32); for manual nonces
#   monotonic (u64), ts_ms (u32), sub (u32); for provider nonces whether it
#   answers (bool, printed 0/1) then monotonic, ts_ms, sub; last the clock's
#   seconds (u64), present only when sign read the clock (a claim attached,
#   and neither the claim comparison nor the nonce refused). The doc of
#   sign_case::Case is the source of truth; tests/replay.rs takes the list as
#   printed.
# - p2: the harness draws the claim's start and end (u32), whether there is
#   a nonce (bool) and, if so, its monotonic (u64), ts_ms and sub (u32), the
#   shape (u8: 0 one claim-bearing signer and a failing preimage ladder, 1 one
#   claim-bearing signer, 2 the claim-bearing signer first of two, else second
#   of two), each signer's sign mode (i32) in order, and the verifier's `now`
#   (u64). The stubs then draw in the order the verifier calls them; read
#   them against src/p2_verify.rs.
# - codec: nothing; those harnesses draw no value. A codec failure's input is
#   the harness's own claim, and `cargo test --test codec_roundtrip` prints
#   the first boundary claim that fails.

DROP_BOUND_MODULES="p1_sign p2_verify"
DROP_RE='_RINvNtCs[0-9A-Za-z\\]+_4core3ptr9drop_glueSNtNtNtNtCs[0-9A-Za-z\\]+_14morpheum_proto9generated2tx2v18ModeInfoEB[0-9A-Za-z\\]*_'

HERE="$(cd "$(dirname "$0")" && pwd)"
SELF="$HERE/$(basename "$0")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HERE/target}"
TIMEOUT="${FORMAL_TIMEOUT:-1200}"
GRACE="${FORMAL_GRACE:-300}"
KANI=(cargo kani -Z stubbing -Z unstable-options)

die() { echo "run.sh: $1" >&2; exit "${2:-2}"; }

# Succeeds while the target dir's filesystem has FORMAL_MIN_FREE_GIB free;
# otherwise says how much it has.
disk_ok() {
  local kb min=${FORMAL_MIN_FREE_GIB:-20}
  kb=$(df -Pk "$CARGO_TARGET_DIR" | awk 'NR == 2 { print $4 }')
  [ "${kb:-0}" -ge $((min * 1024 * 1024)) ] && return 0
  echo "$((${kb:-0} / 1024 / 1024)) GiB free where $CARGO_TARGET_DIR lives, under FORMAL_MIN_FREE_GIB=$min"
  return 1
}

# Runs "$@" in its own process group with stdout and stderr in $log, under
# /usr/bin/time when it reports peak memory, and kills the whole group (CBMC
# included) after $limit seconds. Sets rc and killed.
run_bounded() {
  local log=$1 limit=$2 pid deadline
  shift 2
  local timer=()
  if /usr/bin/time -l true >/dev/null 2>&1; then timer=(/usr/bin/time -l)
  elif /usr/bin/time -v true >/dev/null 2>&1; then timer=(/usr/bin/time -v); fi
  (cd "$HERE" && exec perl -e 'setpgrp(0, 0); exec @ARGV or die "exec $ARGV[0]: $!\n"' \
    -- ${timer[@]+"${timer[@]}"} "$@") >"$log" 2>&1 &
  pid=$!
  trap 'kill -TERM -- -'"$pid"' 2>/dev/null; sleep 5; kill -KILL -- -'"$pid"' 2>/dev/null; exit 130' INT TERM
  killed=0
  deadline=$(($(date +%s) + limit))
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      killed=1
      kill -TERM -- "-$pid" 2>/dev/null
      sleep 10
      kill -KILL -- "-$pid" 2>/dev/null
      break
    fi
    sleep 2
  done
  wait "$pid"
  rc=$?
  trap - INT TERM
}

# Prints "<id> <description>" for each check in $1 whose status is $2.
checks_with_status() {
  awk -v st="$2" '
    /^Check [0-9]+: / { id = $3; hit = 0; next }
    $0 ~ "- Status: " st "$" { hit = 1; next }
    hit && /- Description: / { sub(/^[ \t]*- Description: "+/, ""); sub(/"+$/, "")
                               print id " \"" $0 "\""; hit = 0 }
  ' "$1"
}

peak_rss() {
  awk '/maximum resident set size/ { printf "%.1fGiB", $1 / 2^30; exit }
       /Maximum resident set size \(kbytes\)/ { printf "%.1fGiB", $NF / 2^20; exit }' "$1"
}

# Prints the extra Kani flags (with "kani") or CBMC flags (with "cbmc") that
# harness $1 runs with. See the header.
flags_for() {
  case ${1%%::*}:$2 in
    codec:kani) echo --no-assertion-reach-checks ;;
    codec:cbmc) echo --max-field-sensitivity-array-size 512 ;;
  esac
}

verdict_of() {
  local log=$1
  if grep -q -- '- Status: FAILURE$' "$log"; then echo FAIL
  elif [ "$killed" = 1 ] || grep -q 'CBMC timed out' "$log"; then echo TIMEOUT
  elif grep -q '^VERIFICATION:- SUCCESSFUL' "$log"; then
    if grep -q -- '- Status: UNSATISFIABLE$' "$log"; then echo VACUOUS; else echo PASS; fi
  else echo ERROR
  fi
}

# Verifies one harness; prints and records its result line.
worker() {
  local h=$1 uw=$2 log start wall verdict covers detail="" line
  log="$LOGS/${h//::/__}.log"
  # Checked again here: a long run can outlast the space it started with.
  if ! detail=$(disk_ok); then
    line=$(printf '%-8s %-52s %5ss %7s  not run: %s' ERROR "$h" 0 - "$detail")
    printf '%s\n' "$line" | tee "$LOGS/${h//::/__}.result"
    return
  fi
  detail=""
  start=$(date +%s)
  # shellcheck disable=SC2086
  run_bounded "$log" $((TIMEOUT + GRACE)) "${KANI[@]}" $(flags_for "$h" kani) \
    --harness-timeout "${TIMEOUT}s" --exact --harness "$h" \
    --cbmc-args --unwindset "$uw" $(flags_for "$h" cbmc) $FORMAL_CBMC_ARGS
  wall=$(($(date +%s) - start))
  verdict=$(verdict_of "$log")
  covers=$(sed -n 's/^ \*\* \([0-9]* of [0-9]* cover properties satisfied.*\)/\1/p' "$log" | tail -1)
  case $verdict in
    FAIL) detail=$(checks_with_status "$log" FAILURE | sed 's/^/    failed: /') ;;
    VACUOUS) detail=$(checks_with_status "$log" UNSATISFIABLE | sed 's/^/    unsatisfiable: /') ;;
    TIMEOUT) [ "$killed" = 1 ] && detail="    killed by the watchdog at $((TIMEOUT + GRACE))s" ;;
    ERROR) detail="    $(grep -m1 -E '^error|ERROR|invalid|CBMC failed' "$log" | cut -c1-200)" ;;
  esac
  line=$(printf '%-8s %-52s %5ss %7s  %s' "$verdict" "$h" "$wall" "$(peak_rss "$log")" "${covers:-no cover summary}")
  [ -n "$detail" ] && line="$line"$'\n'"$detail"
  printf '%s\n' "$line" >"$LOGS/${h//::/__}.result"
  printf '%s\n' "$line"
}

if [ "${1:-}" = "--worker" ]; then
  worker "$2" "$3"
  exit 0
fi

# ---- arguments -------------------------------------------------------------
ram_gib=$( (sysctl -n hw.memsize 2>/dev/null || awk '/^MemTotal:/ { print $2 * 1024 }' /proc/meminfo) |
  awk '{ print int($1 / 2^30) }')
default_jobs=$((${ram_gib:-0} / 20))
[ "$default_jobs" -ge 1 ] || default_jobs=1
[ "$default_jobs" -le 2 ] || default_jobs=2
jobs="${FORMAL_JOBS:-$default_jobs}"
playback=""
targets=()
while [ $# -gt 0 ]; do
  case $1 in
    -j) [ $# -ge 2 ] || die "-j needs a number"; jobs=$2; shift 2 ;;
    -j*) jobs=${1#-j}; shift ;;
    --playback) [ $# -eq 3 ] || die "usage: run.sh --playback HARNESS PROPERTY_ID"
      playback=$3; targets=("$2"); shift 3 ;;
    -h|--help) sed -n '2,/^$/p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) targets+=("$1"); shift ;;
  esac
done
case $jobs in '' | *[!0-9]* | 0) die "-j wants a positive number, got '$jobs'" ;; esac
[ ${#targets[@]} -gt 0 ] || targets=(all)

# ---- preflight -------------------------------------------------------------
want="${FORMAL_KANI_VERSION:-0.68.0}"
have=$(cargo kani --version 2>/dev/null | sed -n 's/^Kani Rust Verifier \([0-9][0-9.]*\).*/\1/p' | head -1)
[ "$have" = "$want" ] || die "needs Kani $want, found ${have:-none}: cargo install --locked kani-verifier --version $want && cargo kani setup (or FORMAL_KANI_VERSION=${have:-X.Y.Z} to try that version)"

mkdir -p "$CARGO_TARGET_DIR" || die "cannot create $CARGO_TARGET_DIR"
# Cargo gives every checkout of this crate the same per-harness build
# directory, and judges freshness by the last build's relative source paths,
# so a target dir shared with another checkout can verify that checkout's
# code. One target dir per checkout, and one run at a time in it.
stamp="$CARGO_TARGET_DIR/formal-checkout"
if [ -f "$stamp" ] && [ "$(cat "$stamp")" != "$HERE" ]; then
  die "$CARGO_TARGET_DIR holds builds of $(cat "$stamp"); give this checkout its own CARGO_TARGET_DIR"
fi
echo "$HERE" >"$stamp"
lock="$CARGO_TARGET_DIR/formal-run.lock"
if ! mkdir "$lock" 2>/dev/null; then
  other=$(cat "$lock/pid" 2>/dev/null)
  if [ -n "$other" ] && kill -0 "$other" 2>/dev/null; then
    die "run.sh (pid $other) is already using $CARGO_TARGET_DIR"
  fi
fi
echo $$ >"$lock/pid"
trap 'rm -rf "$lock"' EXIT
reason=$(disk_ok) || die "refusing: $reason"

export LOGS="${FORMAL_LOGS:-$CARGO_TARGET_DIR/formal-logs/$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "$LOGS" || die "cannot create $LOGS"
export TIMEOUT GRACE FORMAL_CBMC_ARGS

# ---- build once ------------------------------------------------------------
# Builds every dependency and every harness's goto program. Each verification
# below then finds the dependencies fresh and only regenerates its own
# harness's goto program (well under a second, under cargo's build lock, into
# a directory keyed by the harness filter), so parallel runs share one build.
echo "building (log: $LOGS/build.log)"
built=$(date +%s)
(cd "$HERE" && "${KANI[@]}" --only-codegen) >"$LOGS/build.log" 2>&1 ||
  die "build failed; see $LOGS/build.log" 4
echo "built in $(($(date +%s) - built))s"

# The unfiltered build's metadata lists every harness; per-harness builds list
# one each. Newest first, so the latest of any tie wins.
meta="" best=0
while IFS= read -r f; do
  n=$(grep -o '"pretty_name":"[^"]*"' "$f" | wc -l | tr -d ' ')
  if [ "$n" -gt "$best" ]; then best=$n meta=$f; fi
done < <(ls -t "$CARGO_TARGET_DIR"/kani/*/debug/build/morpheum-signing-formal/*/out/*.kani-metadata.json 2>/dev/null)
[ -n "$meta" ] || die "no harness metadata under $CARGO_TARGET_DIR/kani after the build" 4
paste <(grep -o '"pretty_name":"[^"]*"' "$meta" | sed 's/.*:"//; s/"$//') \
      <(grep -o '"goto_file":"[^"]*"' "$meta" | sed 's/.*:"//; s/"$//') >"$LOGS/harnesses.tsv"

# ---- select ----------------------------------------------------------------
known() { cut -f1 "$LOGS/harnesses.tsv"; }
expand() {
  case $1 in
    p1) known | grep '^p1_sign::' ;;
    p2) known | grep '^p2_verify::' ;;
    codec) known | grep '^codec::' ;;
    all) expand p1; expand p2; expand codec ;;
    *::*) echo "$1" ;;
    *) known | grep -- "::$1\$" ;;
  esac
}
selected=()
for t in "${targets[@]}"; do
  names=$(expand "$t")
  case $t in p1 | p2 | codec | all) ;; *)
    [ "$(printf '%s\n' "$names" | grep -c .)" -eq 1 ] && known | grep -qxF -- "$names" ||
      die "no single harness matches '$t'; harnesses: $(known | tr '\n' ' ')" ;;
  esac
  while IFS= read -r n; do [ -n "$n" ] && selected+=("$n"); done <<<"$names"
done
selected=($(printf '%s\n' ${selected[@]+"${selected[@]}"} | awk '!seen[$0]++'))
[ ${#selected[@]} -gt 0 ] || die "nothing selected (an empty group?)"

# ---- unwindsets --------------------------------------------------------------
plan=()
for h in "${selected[@]}"; do
  known | grep -qxF -- "$h" || die "$h is in a group but was not built" 4
  uw="memcmp.0:80"
  case " $DROP_BOUND_MODULES " in *" ${h%%::*} "*)
    goto=$(awk -F'\t' -v h="$h" '$1 == h { print $2 }' "$LOGS/harnesses.tsv")
    syms=$(grep -a -o -E "$DROP_RE" "$goto" | tr -d '\\' | sort -u)
    count=$(printf '%s' "$syms" | grep -c .)
    [ "$count" -eq 1 ] || die "expected one drop_glue::<[ModeInfo]> symbol in $goto, found $count: $syms" 4
    uw="$uw,$syms:1" ;;
  esac
  plan+=("$h" "$uw")
done

# ---- playback ----------------------------------------------------------------
if [ -n "$playback" ]; then
  h=${plan[0]} uw=${plan[1]} log="$LOGS/playback.log"
  echo "playback of $playback in $h (log: $log)"
  # shellcheck disable=SC2086
  run_bounded "$log" $((TIMEOUT + GRACE)) "${KANI[@]}" -Z concrete-playback \
    --concrete-playback=print $(flags_for "$h" kani) --harness-timeout "${TIMEOUT}s" \
    --exact --harness "$h" \
    --cbmc-args --unwindset "$uw" $(flags_for "$h" cbmc) --property "$playback" $FORMAL_CBMC_ARGS
  status=$(awk -v id="$playback" '$1 == "Check" && $3 == id { getline; sub(/^[ \t]*- Status: /, ""); print; exit }' "$log")
  values=$(awk '/let concrete_vals/ { on = 1; next }
                on && /^[ \t]*\];/ { on = 0; print ""; next }
                on && /^[ \t]*\/\/ / { sub(/^[ \t]*\/\/ /, ""); sub(/(ul|u|l|i)$/, "");
                  if ($0 == "true") $0 = 1; if ($0 == "false") $0 = 0; printf "%s, ", $0 }' "$log" |
           sed 's/, $//')
  [ -n "$values" ] || die "no concrete values for $playback (status: ${status:-not found}); see $log" 4
  echo "$playback: ${status:-?}; values in draw order (see the header for each group's order):"
  printf '[%s]\n' "$values"
  exit 0
fi

# ---- verify ------------------------------------------------------------------
echo "kani $have, ${#selected[@]} harnesses, -j $jobs, --harness-timeout ${TIMEOUT}s, logs: $LOGS"
start=$(date +%s)
printf '%s\n' "${plan[@]}" | xargs -n 2 -P "$jobs" bash "$SELF" --worker &
xargs_pid=$!
# Stopped first, so it starts no new worker while the running ones (whose
# traps kill their CBMC) are told to stop.
trap 'kill -STOP '"$xargs_pid"' 2>/dev/null; pkill -TERM -P '"$xargs_pid"' 2>/dev/null
      kill -TERM '"$xargs_pid"' 2>/dev/null; kill -CONT '"$xargs_pid"' 2>/dev/null; exit 130' INT TERM
wait "$xargs_pid"
trap - INT TERM

pass=0 fail=0 vacuous=0 error=0 timeout=0
for h in "${selected[@]}"; do
  r="$LOGS/${h//::/__}.result"
  if [ -f "$r" ]; then cat "$r"; else printf 'ERROR    %s  no result\n' "$h"; fi
done >"$LOGS/summary.txt"
for v in $(awk '/^[A-Z]+ / { print $1 }' "$LOGS/summary.txt"); do
  case $v in PASS) pass=$((pass + 1)) ;; FAIL) fail=$((fail + 1)) ;; VACUOUS) vacuous=$((vacuous + 1)) ;;
    TIMEOUT) timeout=$((timeout + 1)) ;; *) error=$((error + 1)) ;; esac
done
if [ $fail -gt 0 ]; then code=1; elif [ $vacuous -gt 0 ]; then code=3
elif [ $error -gt 0 ]; then code=4; elif [ $timeout -gt 0 ]; then code=5; else code=0; fi
summary="summary: ${#selected[@]} harnesses, $pass PASS, $fail FAIL, $vacuous VACUOUS, $error ERROR, $timeout TIMEOUT in $(($(date +%s) - start))s; exit $code"
echo "$summary" | tee -a "$LOGS/summary.txt"
exit $code
