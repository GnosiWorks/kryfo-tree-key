#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns v89 (relaycheck's aboveTransfer and its seeded/unseeded verdicts) and v90 (outside signatures from python
# cryptography), then seed.json here; copy it to the library's vectors/seed/. usage: run.sh <library checkout>
set -e
cd "$(dirname "$0")"
LIB=${1:?library checkout}
# needs go 1.26.9 first on PATH
export GOTOOLCHAIN=local
T=$(mktemp -d)
(cd "$LIB/relaycheck" && KTK_SEED_V89_OUT=$T/v89.json go test -run TestSeedV89Write -count=1 . >/dev/null)
python3 -I tools/seed.py "$LIB/vectors" "$T/v89.json" seed.json
rm -rf "$T"
