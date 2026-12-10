#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns v21 (one rebuild seal): inputs from vectors-0.2.json, then go crypto/hpke and the openssl path, then the item.
set -e
cd "$(dirname "$0")/.."
export PATH=$HOME/go1.26.9/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
python3 -I tools/inputs.py ../vectors-0.2.json inputs.json plain.json
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/hpke/ktk_cross_test.go" "$PWD/../xwing/go-std/ktk_cross_test.go" > "$T/overlay.json"
KTK_IN=$PWD/inputs.json KTK_OUT=$PWD/out-gostd.json go test -overlay "$T/overlay.json" -run KTKCross -count=1 crypto/hpke >/dev/null
mkdir "$T/o"
XW_TMP=$T/o python3 -I ../xwing/tools/openssl_path.py inputs.json out-openssl.json
python3 -I tools/item.py plain.json out-gostd.json out-openssl.json v21.json
rm -rf "$T"
