#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reads days.json with the relay's go checker (branch ktk-parts): every digest part's envelope, signature,
# item sizes, the header, digest id and leaf list, and the two refused headers
set -e
cd "$(dirname "$0")"
# needs go 1.26.9 first on PATH
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod
T=$(mktemp -d)
python3 -I - days.json ../vectors-0.2.json "$T/in.json" <<'PY'
import json, sys
d, v2 = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
a, b = d["V22a_daily_digest"]["value"], d["V50_running_digest_end"]["value"]
json.dump({"tk1": v2["keys"]["value"]["term key 1"],
           "digests": [{"name": n, "id": x["digest"]["digest id"], "parts": x["digest"]["parts"]}
                       for n, x in (("V22a", a), ("V50", b))],
           "refused": [x["header"] for x in b["refused headers"].values()]}, open(sys.argv[3], "w"))
PY
(cd gocheck && go run . "$T/in.json")
rm -rf "$T"
