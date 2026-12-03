#!/bin/sh
# writes vectors/relay/diff-rust.json: the core's verdicts on the relay checker's differential corpus.
# needs go and cargo on PATH; CARGO_TARGET_DIR and TMPDIR are honoured
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$here"
KTK_DIFF_CORPUS="$tmp/corpus.json" go test -count=1 -run TestWriteDiffCorpus .
cd "$here/.."
KTK_DIFF_CORPUS="$tmp/corpus.json" KTK_DIFF_OUT="$here/../vectors/relay/diff-rust.json" \
	cargo test -q --release -p kryfo-ktk --test relay_diff
cd "$here"
if ! go test -count=1 -run TestDifferentialRust -v . >"$tmp/go.out"
then
	cat "$tmp/go.out"
	exit 1
fi
tail -n 3 "$tmp/go.out"
