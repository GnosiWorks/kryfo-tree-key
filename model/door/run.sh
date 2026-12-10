#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns v21b (door half) and v23 (work): the two x-wing keys from both seal paths, the requests, three seals by
# go crypto/hpke and the openssl composed path, then the contents and the work. writes door.json here.
set -e
cd "$(dirname "$0")"
export PATH=$HOME/go1.26.9/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/hpke/ktk_cross_test.go" "$PWD/../xwing/go-std/ktk_cross_test.go" > "$T/overlay.json"
mkdir "$T/o"
seal() {
	KTK_IN=$1 KTK_OUT=$T/$2-go.json go test -overlay "$T/overlay.json" -run KTKCross -count=1 crypto/hpke >/dev/null
	XW_TMP=$T/o python3 -I ../xwing/tools/openssl_path.py "$1" "$T/$2-ossl.json"
}
python3 -I tools/inputs.py keys ../vectors-0.2.json "$T/kj.json" "$T/km.json"
seal "$T/kj.json" kj
seal "$T/km.json" km
python3 -I tools/inputs.py requests ../vectors-0.2.json ../vectors-0.4.json "$T/kj-go.json" "$T/kj-ossl.json" \
	"$T/km-go.json" "$T/km-ossl.json" seal-note0.json seal-note256.json seal-token.json plain.json
seal "$PWD/seal-note0.json" s0
seal "$PWD/seal-note256.json" s1
seal "$PWD/seal-token.json" st
python3 -I tools/content.py ../vectors-0.4.json plain.json "$T/s0-go.json" "$T/s0-ossl.json" "$T/s1-go.json" \
	"$T/s1-ossl.json" "$T/st-go.json" "$T/st-ossl.json" door.json
rm -rf "$T"
