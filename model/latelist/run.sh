#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# reruns v82 to v84 (late member keys, spec 18 O-5) from the spec text into latelist.json here; the key tree
# comes from ../tree/tree.py. the rust core replays it byte-equal (crates/kryfo-ktk/tests/latelist.rs).
set -e
cd "$(dirname "$0")"
python3 -I tools/latelist.py latelist.json
