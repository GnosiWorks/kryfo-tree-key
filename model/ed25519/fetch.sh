#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# fetches the third-party ed25519 inputs ed_inputs.py and add_speccheck.py read; not kept in this repository
# C2SP CCTV ed25519 vectors and the ed25519-speccheck cases, pinned by commit and sha256
set -e
cd "$(dirname "$0")"
get() {
	mkdir -p "$(dirname "$2")"
	curl -sSfL -o "$2.tmp" "$1"
	echo "$3  $2.tmp" | sha256sum -c - >/dev/null
	mv "$2.tmp" "$2"
}
get https://raw.githubusercontent.com/C2SP/CCTV/b88c4b206254ac543df240097e0f1fcc6a664821/ed25519/ed25519vectors.json \
	cctv/ed25519vectors.json b38e84caf3e7e89170ff520292dbeae421b0a794c27408ce5ce973018fe3d7f9
get https://raw.githubusercontent.com/novifinancial/ed25519-speccheck/5e4bfc4542293286e9ad3cb2b805badee00503de/cases.json \
	speccheck/cases.json 08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450
