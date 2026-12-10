#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns the ml-dsa-65 key cross-check for the owner chain [q10 a1]: seeds, then openssl, go, rust, compare.
# the rust build goes under the shared build lock.
set -e
cd "$(dirname "$0")/.."
LOCK=${BUILD_LOCK:?set BUILD_LOCK to the shared build lock}
export PATH=$HOME/go1.26.9/bin:$HOME/.cargo/bin:$PATH GOTOOLCHAIN=local
T=$(mktemp -d)
python3 -I tools/seeds.py seeds.json
MD_TMP=$T python3 -I tools/openssl_path.py seeds.json out-openssl.json
printf '{"Replace":{"%s":"%s"}}' "$(go env GOROOT)/src/crypto/internal/fips140/mldsa/ktk_mldsa_test.go" "$PWD/go/ktk_mldsa_test.go" > "$T/overlay.json"
KTK_IN=$PWD/seeds.json KTK_OUT=$PWD/out-go.json go test -overlay "$T/overlay.json" -run KTKMLDSA -count=1 crypto/internal/fips140/mldsa >/dev/null
(cd rs && flock -o "$LOCK" cargo build --release --offline -q)
rs/target/release/ktkmldsa seeds.json out-rust.json
python3 -I tools/compare.py seeds.json out-openssl.json out-go.json out-rust.json mldsa-cross.json
rm -rf "$T" rs/target
