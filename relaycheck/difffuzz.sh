#!/bin/sh
# the live differential fuzzer (difffuzz_test.go): builds the core's relay_diff test binary, checks the whole
# differential corpus through it, then runs each FuzzDiff target for FUZZTIME (default 60s) on FUZZPAR workers
# (default 4). needs go and cargo on PATH; CARGO_TARGET_DIR and TMPDIR are honoured. a crasher lands in
# testdata/fuzz/<target>/ and reruns with KTK_DIFF_BIN set and go test -run <target>/<file>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.."
KTK_DIFF_BIN=$(cargo test -q --release -p kryfo-ktk --test relay_diff --no-run --message-format=json |
	sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)
[ -x "$KTK_DIFF_BIN" ] || { echo "no relay_diff binary" >&2; exit 1; }
export KTK_DIFF_BIN
cd "$here"
out=$(mktemp)
trap 'rm -f "$out"' EXIT
rc=0
run() {
	if "$@" >"$out" 2>&1; then
		tail -n 3 "$out"
	else
		tail -n 40 "$out"
		rc=1
	fi
}
run go test -count=1 -run '^TestDiffHelperCorpus$' -v .
for f in ${FUZZTARGETS:-FuzzDiffSig FuzzDiffKey FuzzDiffObject FuzzDiffHeld}; do
	echo "$f"
	run go test -run '^$' -fuzz "^$f\$" -fuzztime "${FUZZTIME:-60s}" -fuzzminimizetime=1x -parallel "${FUZZPAR:-4}" .
done
exit $rc
