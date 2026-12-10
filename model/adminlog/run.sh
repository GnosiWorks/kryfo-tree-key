#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns v85 to v87 (admin log pages, 7.1a point 10): the two reply keys from both seal paths, requests and pages
# from the spec text, four seals by go crypto/hpke and the openssl composed path, then adminlog.json here.
set -e
cd "$(dirname "$0")"
export PATH=$HOME/go1.26.9/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/hpke/ktk_cross_test.go" "$PWD/../xwing/go-std/ktk_cross_test.go" > "$T/overlay.json"
mkdir "$T/o"
seal() {
	KTK_IN=$T/$1.json KTK_OUT=$T/$1-go.json go test -overlay "$T/overlay.json" -run KTKCross -count=1 crypto/hpke >/dev/null
	XW_TMP=$T/o python3 -I ../xwing/tools/openssl_path.py "$T/$1.json" "$T/$1-ossl.json"
}
python3 -I tools/adminlog.py keys "$T/ka.json" "$T/kb.json"
seal ka
seal kb
python3 -I tools/adminlog.py build ../vectors-0.2.json ../vectors-0.4.json "$T/ka-go.json" "$T/ka-ossl.json" \
	"$T/kb-go.json" "$T/kb-ossl.json" "$T"
for s in rq-all rq-about pg-0 pg-1 pg-2 pg-3; do seal $s; done
python3 -I tools/adminlog.py final "$T/plain.json" "$T" adminlog.json
rm -rf "$T"
