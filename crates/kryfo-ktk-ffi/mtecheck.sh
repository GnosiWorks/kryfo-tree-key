#!/bin/bash
# runs the ffi tests for arm64 under qemu with glibc heap tagging, where a read past a heap block traps the
# way it does on an mte phone. tests.rs ffi() puts every input at the end of a tag granule, so one byte past
# an input traps. the run has to see tagged heap pointers, trap a planted read one byte past a 33 byte input
# with SEGV_MTESERR (code 9), pass every test, and make a successful call to every ktk_* in the header.
# trixie, not bookworm: qemu 7.2 faults dc zva (every large memset) on a tagged pointer with SEGV_MAPERR.
# needs docker, network for apt, and the aarch64-unknown-linux-gnu target of the pinned toolchain.
# usage: crates/kryfo-ktk-ffi/mtecheck.sh [test filter]   (a filter skips the export check)
set -euo pipefail
cd "$(dirname "$0")/../.."
sysroot=$(rustc --print sysroot)
if [ ! -d "$sysroot/lib/rustlib/aarch64-unknown-linux-gnu" ]; then
	echo "fail: no arm64 std, run: rustup target add aarch64-unknown-linux-gnu"
	exit 1
fi
cargo fetch --locked -q
docker run --rm -e FILTER="${1:-}" \
	-v "$PWD":/src:ro -v "$sysroot":/rust:ro -v "${CARGO_HOME:-$HOME/.cargo}/registry":/cargo/registry:ro \
	debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 bash -c '
set -euo pipefail
apt-get update -qq >/dev/null
apt-get install -y -q --no-install-recommends qemu-user gcc libc6-dev gcc-aarch64-linux-gnu \
	libc6-dev-arm64-cross >/tmp/apt.log 2>&1 || { tail -20 /tmp/apt.log; exit 1; }
grep -m2 -E "^(Need to get|After this operation)" /tmp/apt.log || true
export PATH=/rust/bin:$PATH CARGO_HOME=/cargo CARGO_TARGET_DIR=/tmp/target \
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
cd /src
cargo test --offline --locked --release -q -p kryfo-ktk-ffi --target aarch64-unknown-linux-gnu --no-run 2>/tmp/build.log \
	|| { tail -30 /tmp/build.log; exit 1; }
bin=$(find /tmp/target/aarch64-unknown-linux-gnu/release/deps -maxdepth 1 -type f -executable -name "kryfo_ktk-*")
[ "$(echo "$bin" | wc -l)" = 1 ] || { echo "fail: test binary not found: $bin"; exit 1; }

# a fault prints its signal, si_code and thread (the test name) before the process ends; rust leaves a
# handler that is already set alone
cat >/tmp/shim.c <<"EOF"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <ucontext.h>
#include <unistd.h>
static void on(int sig, siginfo_t *si, void *uc) {
	char name[17] = {0}, line[320];
	unsigned long pc = ((ucontext_t *)uc)->uc_mcontext.pc;
	Dl_info d = {0};
	dladdr((void *)pc, &d);
	prctl(PR_GET_NAME, name);
	int n = snprintf(line, sizeof line, "mtecheck: signal %d code %d addr %p thread %s pc %s+%#lx\n", sig,
			 si->si_code, si->si_addr, name, d.dli_fname ? d.dli_fname : "?", pc - (unsigned long)d.dli_fbase);
	write(2, line, n);
	_exit(128 + sig);
}
__attribute__((constructor)) static void init(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = on;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, 0);
	sigaction(SIGBUS, &sa, 0);
}
EOF
aarch64-linux-gnu-gcc -shared -fPIC -O2 -o /tmp/shim.so /tmp/shim.c
run() {
	qemu-aarch64 -cpu max -L /usr/aarch64-linux-gnu -E GLIBC_TUNABLES=glibc.mem.tagging=3 \
		-E LD_PRELOAD=/tmp/shim.so "$@"
}

echo "== heap pointers carry tags"
run -E MTECHECK=on "$bin" -q --exact tests::mte_probes
echo "== a read one byte past an input, has to trap"
if run -E MTECHECK=plant "$bin" -q --exact tests::mte_probes >/tmp/plant.log 2>&1; then
	tail -5 /tmp/plant.log
	echo "fail: the planted read did not trap, the check proves nothing"
	exit 1
fi
grep -m1 "signal 11 code 9 " /tmp/plant.log || { tail -20 /tmp/plant.log; echo "fail: no mte fault"; exit 1; }

echo "== ffi tests${FILTER:+ matching $FILTER}"
start=$SECONDS
if ! run -E MTECHECK_COVER=/tmp/cover "$bin" -q $FILTER >/tmp/tests.log 2>&1; then
	grep -E "^mtecheck:|panicked|FAILED" /tmp/tests.log | head -30 || true
	tail -5 /tmp/tests.log
	echo "fail: ffi tests under heap tagging"
	exit 1
fi
grep -E "^test result" /tmp/tests.log
echo "took $((SECONDS - start)) s"
[ -n "$FILTER" ] && { echo "ok (filtered, exports not checked)"; exit 0; }

echo "== every export succeeds at least once"
nm=$(aarch64-linux-gnu-nm --defined-only "$bin")
base=$(echo "$nm" | awk "\$3 == \"ktk_free\" {print \$1}")
miss=0 n=0
for f in $(grep -o "\bktk_[a-z0-9_]*(" crates/kryfo-ktk-ffi/include/kryfo_ktk.h | tr -d "(" | sort -u); do
	n=$((n + 1))
	case $f in
	ktk_free) continue ;;
	ktk_version | ktk_abi_version)
		grep -qw "$f" crates/kryfo-ktk-ffi/src/tests*.rs || { echo "never called: $f"; miss=1; }
		continue ;;
	esac
	a=$(echo "$nm" | awk -v f="$f" "\$3 == f {print \$1}")
	[ -n "$a" ] || { echo "not in the binary: $f"; miss=1; continue; }
	grep -qx -e "$((16#$a - 16#$base))" /tmp/cover || { echo "never succeeded: $f"; miss=1; }
done
[ $miss = 0 ] || { echo "fail: exports without a successful call"; exit 1; }
echo "ok: tags on, the planted read traps, the tests pass, all $n exports called"
'
