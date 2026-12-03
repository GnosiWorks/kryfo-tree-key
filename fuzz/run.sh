#!/bin/bash
# builds, seeds and runs the cargo-fuzz targets (README.md).
#
#   fuzz/run.sh build                  build every target (nightly, address sanitizer, debug assertions)
#   fuzz/run.sh seeds                  seed corpora from the vectors and the ffi test corpus, merged
#   fuzz/run.sh fuzz <secs> [target..] one round: each target <secs>, FUZZ_JOBS at a time (default 2)
#   fuzz/run.sh gate [hours]           the 24 h fuzz gate before a release: build, seeds (first time only),
#                                      then rounds of FUZZ_ROUND seconds per target (default 600) until
#                                      [hours] (default 24) of fuzzing are done; clean = no crash, leak, oom
#                                      or timeout. the hours done are kept in KTK_FUZZ_WORK, so a gate that
#                                      was stopped goes on where it stopped when run again
#
# KTK_FUZZ_WORK holds corpora, artifacts, logs and the gate's count (default ~/.cache/ktk-fuzz);
# CARGO_TARGET_DIR is honoured. KTK_FUZZ_LOCK, when set, is a command the seed test, the merges and each
# step of a round run under (a test lock), so a long gate gives the machine back between steps;
# KTK_FUZZ_BUILD_LOCK the same for the build.
set -euo pipefail

# tested with nightly rustc 1.102.0-nightly (064405c5f 2026-12-02), cargo-fuzz 0.13.2
NIGHTLY=${KTK_FUZZ_NIGHTLY:-nightly}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
WORK=${KTK_FUZZ_WORK:-$HOME/.cache/ktk-fuzz}
JOBS=${FUZZ_JOBS:-2}
ROUND=${FUZZ_ROUND:-600}
LOCK=${KTK_FUZZ_LOCK:-}
BUILD_LOCK=${KTK_FUZZ_BUILD_LOCK:-}
export PATH="$HOME/.cargo/bin:$PATH"

targets() { sed -n 's|^path = "fuzz_targets/\(.*\)\.rs"$|\1|p' "$HERE/Cargo.toml"; }

bin_dir() {
  local t=${CARGO_TARGET_DIR:-$HERE/target}
  echo "$t/x86_64-unknown-linux-gnu/release"
}

locked() { if [ -n "$LOCK" ]; then $LOCK "$@"; else "$@"; fi; }

build() {
  cd "$HERE"
  if [ -n "$BUILD_LOCK" ]; then $BUILD_LOCK cargo "+$NIGHTLY" fuzz build; else cargo "+$NIGHTLY" fuzz build; fi
}

seeds() {
  local dumped=$WORK/dumped
  mkdir -p "$dumped" "$WORK/seeds" "$WORK/corpus"
  cd "$REPO"
  KTK_FUZZ_SEEDS=$dumped locked cargo test -q -p kryfo-ktk-ffi --release write_fuzz_seeds -- --ignored
  python3 -I "$HERE/seeds.py" "$dumped" "$REPO/vectors" "$WORK/seeds"
  for t in $(targets); do
    mkdir -p "$WORK/corpus/$t"
    [ -d "$WORK/seeds/$t" ] || continue
    locked "$(bin_dir)/$t" -merge=1 -rss_limit_mb=4096 -timeout=30 "$WORK/corpus/$t" "$WORK/seeds/$t" \
      > "$WORK/merge-$t.log" 2>&1 || echo "merge $t failed, see $WORK/merge-$t.log"
    echo "$t: $(ls "$WORK/corpus/$t" | wc -l) seeds kept"
  done
}

one() {
  local t=$1 secs=$2 log=$WORK/logs/$1.log
  mkdir -p "$WORK/corpus/$t" "$WORK/artifacts/$t" "$WORK/logs"
  # the abi caps an input at 144 MiB and an output at 65 MiB; anything near that from a small input is a bomb
  "$(bin_dir)/$t" "$WORK/corpus/$t" -artifact_prefix="$WORK/artifacts/$t/" -max_total_time="$secs" \
    -rss_limit_mb=3072 -malloc_limit_mb=1024 -timeout=20 -print_final_stats=1 -max_len=1048576 \
    -len_control=100 > "$log" 2>&1 || true
  local execs cov ft per
  execs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log" | tail -1)
  per=$(sed -n 's/^stat::average_exec_per_sec: *//p' "$log" | tail -1)
  cov=$(grep -o 'cov: [0-9]*' "$log" | tail -1 | cut -d' ' -f2)
  ft=$(grep -o 'ft: [0-9]*' "$log" | tail -1 | cut -d' ' -f2)
  printf '%-14s execs %-10s per_s %-7s cov %-6s ft %-6s corpus %-5s artifacts %s\n' "$t" "${execs:-?}" \
    "${per:-?}" "${cov:-?}" "${ft:-?}" "$(ls "$WORK/corpus/$t" | wc -l)" "$(ls "$WORK/artifacts/$t" | wc -l)"
}

round() {
  local secs=$1; shift
  local ts=("$@")
  [ ${#ts[@]} -gt 0 ] || mapfile -t ts < <(targets)
  local i=0
  for t in "${ts[@]}"; do
    one "$t" "$secs" &
    i=$((i + 1))
    if [ $((i % JOBS)) -eq 0 ]; then wait; fi
  done
  wait
}

# a slow unit (over 10 s) is reported, not failed; a timeout (over 20 s) fails
found() { find "$WORK/artifacts" -type f ! -name 'slow-unit-*' 2>/dev/null | wc -l; }

mkdir -p "$WORK"

case "${1:-}" in
  build) build ;;
  seeds) seeds ;;
  fuzz)
    secs=${2:?seconds per target}
    shift 2
    round "$secs" "$@" | tee -a "$WORK/rounds.txt"
    ;;
  gate)
    hours=${2:-24}
    # KTK_FUZZ_GATE_SECONDS sets the length in seconds instead (a short trial of the gate)
    total=${KTK_FUZZ_GATE_SECONDS:-$((hours * 3600))}
    build
    [ -d "$WORK/corpus" ] || seeds
    rustc "+$NIGHTLY" -V | tee -a "$WORK/gate.txt"
    mapfile -t all < <(targets)
    # the seconds of fuzzing done so far, kept across runs
    done_s=$(cat "$WORK/gate-seconds" 2>/dev/null || echo 0)
    while [ "$done_s" -lt "$total" ]; do
      echo "at $((done_s / 60)) of $((total / 60)) min $(date -Is)" | tee -a "$WORK/gate.txt"
      # FUZZ_JOBS targets per locked step, so no step holds a lock longer than one FUZZ_ROUND
      for ((i = 0; i < ${#all[@]} && done_s < total; i += JOBS)); do
        locked "$HERE/run.sh" fuzz "$ROUND" "${all[@]:i:JOBS}" | tee -a "$WORK/gate.txt"
        # a step is FUZZ_ROUND seconds of fuzzing; waiting for the lock does not count
        done_s=$((done_s + ROUND))
        echo "$done_s" > "$WORK/gate-seconds"
      done
    done
    a=$(found)
    s=$(find "$WORK/artifacts" -name 'slow-unit-*' 2>/dev/null | wc -l)
    echo "gate: $done_s s of $total done, $a failing artifacts, $s slow units" | tee -a "$WORK/gate.txt"
    [ "$a" -eq 0 ]
    ;;
  *)
    sed -n '2,19p' "$0"
    exit 2
    ;;
esac
