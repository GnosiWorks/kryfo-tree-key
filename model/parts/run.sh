#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns the parts vectors: parts.py writes the chain, the parts, the running digests and the join packet
# plaintext; go crypto/hpke and the openssl composed path each seal the packet; seal.py checks they agree and
# writes parts.json here.
set -e
cd "$(dirname "$0")"
export PATH=$HOME/go1.26.9/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/hpke/ktk_cross_test.go" "$PWD/../xwing/go-std/ktk_cross_test.go" > "$T/overlay.json"
mkdir "$T/o"
python3 -I parts.py "$T/parts.json" "$T/seal-in.json"
KTK_IN=$T/seal-in.json KTK_OUT=$T/seal-go.json go test -overlay "$T/overlay.json" -run KTKCross -count=1 crypto/hpke >/dev/null
XW_TMP=$T/o python3 -I ../xwing/tools/openssl_path.py "$T/seal-in.json" "$T/seal-ossl.json"
python3 -I seal.py "$T/parts.json" "$T/seal-in.json" "$T/seal-go.json" "$T/seal-ossl.json" parts.json
rm -rf "$T"
