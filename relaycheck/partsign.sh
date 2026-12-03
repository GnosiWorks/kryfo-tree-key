#!/bin/sh
# the ffi's signed parts through the relay checker: tests_parts.rs relay_handoff writes them, partsign_test.go
# checks them. needs go and cargo on PATH; CARGO_TARGET_DIR and TMPDIR are honoured
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$here/.."
KTK_PARTSIGN_OUT="$tmp/parts.json" cargo test -q --release -p kryfo-ktk-ffi -- --exact tests_parts::relay_handoff
test -s "$tmp/parts.json"
cd "$here"
if ! KTK_PARTSIGN="$tmp/parts.json" go test -count=1 -run TestPartsSignedByTheFFI -v . >"$tmp/go.out"
then
	cat "$tmp/go.out"
	exit 1
fi
tail -n 4 "$tmp/go.out"
