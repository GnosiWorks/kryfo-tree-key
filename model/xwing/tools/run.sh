#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns the xw-1 gate: pass 1 (fixed randomness), then every path opens every random seal, then compare.
# rust and go builds go under the shared build lock.
set -e
cd "$(dirname "$0")/.."
LOCK=${BUILD_LOCK:?set BUILD_LOCK to the shared build lock}
export PATH=$HOME/go1.26.9/bin:$HOME/.cargo/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/hpke/ktk_cross_test.go" "$PWD/go-std/ktk_cross_test.go" > "$T/overlay.json"
(cd go-hand && go build -o "$T/gohand" .)
(cd rs && flock -o "$LOCK" cargo build --release -q)
mkdir -p "$T/ossl"
run() {
	KTK_IN=$PWD/inputs.json KTK_OUT=$T/$1-gostd.json KTK_FOREIGN=$2 go test -overlay "$T/overlay.json" -run KTKCross -count=1 crypto/hpke >/dev/null
	"$T/gohand" inputs.json "$T/$1-gohand.json" $2
	XW_TMP=$T/ossl python3 -I tools/openssl_path.py inputs.json "$T/$1-openssl.json" $2
	rs/target/release/ktkxw inputs.json "$T/$1-rust.json" $2
}
python3 -I tools/inputs.py inputs.json
run p1 ""
python3 -I -c "
import json, sys
fs = []
for i in ('gostd', 'gohand', 'openssl', 'rust'):
    o = json.load(open(sys.argv[1] + '/p1-' + i + '.json'))
    fs += [dict(s, **{'from': o['impl']}) for s in o['random_seals']]
json.dump(fs, open('foreign.json', 'w'), indent=1)" "$T"
run p2 "$PWD/foreign.json"
for i in gostd gohand openssl rust; do cp "$T/p2-$i.json" "out-$i.json"; done
python3 -I tools/compare.py out-gostd.json out-gohand.json out-openssl.json out-rust.json xwing-cross.json >/dev/null
python3 -I -c "import json, sys; ok = json.load(open('xwing-cross.json'))['ok']; print('ok', ok); sys.exit(0 if ok else 1)"
rm -rf "$T" rs/target
