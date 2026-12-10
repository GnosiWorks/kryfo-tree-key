#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# run.sh <spec> <cfg> [more tlc args]: tlc with its state dir in a scratch folder, removed after.
# TLC_TMP picks the scratch root (default /tmp); TLC_LOG keeps the full output there too
set -u
spec=$1; cfg=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TLC_TMP:-/tmp}/tlc.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
cd "$here" || exit 2
java -Xmx2g -XX:+UseParallelGC -cp "${TLA_JAR:-$HOME/opt/tlaplus/tla2tools.jar}" tlc2.TLC \
  -workers "${TLC_WORKERS:-2}" -metadir "$tmp/meta" -config "$cfg" -nowarning "$@" "$spec" > "${TLC_LOG:-$tmp/out}" 2>&1
rc=$?
grep -v '^Starting\|^Running\|^Parsing\|^Semantic\|^Linting\|^Implied\|^Computing\|^Checking temporal\|^Progress\|^The average\|^Finished computing\|^SANY\|^TLC2\|^Running breadth\|^Model checking completed. No error' "${TLC_LOG:-$tmp/out}"
exit $rc
