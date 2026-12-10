# Fuzzing

cargo-fuzz targets for the core's parsers and the C ABI. They complement the differential fuzzer in
`relaycheck/` (Go drives, the core answers), which covers what the relay checks: entries, signatures, keys and
the relay-checked objects. These targets cover what it does not reach.

A target fails on a panic, an address sanitizer report, a leak, an allocation over 1 GiB, a unit over 20 s, a
broken round trip (a parsed object that does not write back to the same bytes), or an ABI call that answers 98
(a panic caught at the boundary), 99 or an unknown code.

## Targets

| target | reaches |
| :- | :- |
| tree | keeper tree, member path and digest window blobs; a member path taking a rekey's wraps, repair wraps, digest wraps |
| wrap | wrap part items at a depth, split into parts; the rekey header |
| door | door content, opened; a request behind the door seal (sealed here); a request alone; a join packet in the clear and behind its seal |
| part | the part envelope, its items, `part::check` against the parts.json chain, leaf lists |
| checkpoint | the checkpoint plaintext; a state caught up to it |
| digest | the digest header; its extras sealed and opened |
| capsule | the reader capsule; its contents behind the AEAD (sealed here) |
| post | the post header and `post::open`; the plaintext rules behind the AEAD (sealed here) |
| state | the chain store and ban list blobs |
| ffi_<family> | every call of one family in `families.txt` (one per ffi source file); the first byte picks the call |

The core's AEAD and KEM gates stop random bytes before any parser behind them. Where a target says "sealed
here", it seals the fuzz input as the plaintext with a key it holds or takes from the input, then calls the
real open, so the plaintext parser gets mutated input.

The first byte of a target's input is a selector; each target's top comment says what it picks. For an
`ffi_` target, a first byte from 0x80 on means the rest is fields with u16 lengths, framed with the ABI's u32
lengths by the target, so a mutation that grows one field keeps the later ones in place.

## Running

Needs a nightly toolchain and cargo-fuzz (`rustup toolchain install nightly --profile minimal`,
`cargo install cargo-fuzz --locked`). Tested with rustc 1.102.0-nightly (064405c5f 2026-12-02) and cargo-fuzz
0.13.2.

```
fuzz/run.sh build                 # every target
fuzz/run.sh seeds                 # seed corpora, merged
fuzz/run.sh fuzz 300              # each target 5 minutes, 2 at a time
fuzz/run.sh fuzz 60 door post     # some targets
fuzz/run.sh gate 24               # the 24 h gate
```

`KTK_FUZZ_WORK` holds corpora, artifacts and logs (default `~/.cache/ktk-fuzz`), `FUZZ_JOBS` the targets run at
once, `FUZZ_ROUND` the seconds per target in a gate round, `KTK_FUZZ_LOCK` a lock wrapper the seed test, the merges
and each gate step run under, `KTK_FUZZ_BUILD_LOCK` one for the build. `run.sh fuzz` prints per target the executions, executions per second, coverage (`cov`, edges)
and features (`ft`).

Seeds: `write_fuzz_seeds` in `crates/kryfo-ktk-ffi/src/tests_fuzz.rs` writes every ffi test corpus input and
output, and opens the sealed post, capsule and join packet plaintexts with their keys. `seeds.py` adds every
hex string of `vectors/`, splits framed fields, puts each target's selectors in front and libFuzzer's
`-merge` keeps what adds coverage.

## The gate

`run.sh gate 24` is the 24 h fuzz gate before a release: it builds, seeds the corpora the first time, then runs
every target in steps of `FUZZ_ROUND` seconds (`FUZZ_JOBS` targets at a time) until 24 hours of fuzzing are
done, and passes when no crash, leak, oom or timeout was written (slow units are listed, not failed). The hours
done are kept in `KTK_FUZZ_WORK/gate-seconds`, so a gate stopped by a shutdown goes on where it stopped when run
again; remove that file to start a new gate. With 2 jobs and 31 targets each target gets about 1 h 33 m of the
24.

A found input goes into a failing test next to the code it hits, then the fix; the artifact stays out of the
repo.

## Toolchain notes

The fuzz crate is its own workspace (its own `Cargo.lock`), so the main workspace, its pinned 1.97 toolchain
and `deny.toml` stay as they are. `libfuzzer-sys` builds libFuzzer with the `cc` crate, which `deny.toml` bans
for the shipped crates; it is used here only. `ffi-rlib/` builds the ffi crate's own source as an rlib for the
targets; the ffi crate stays a cdylib only (an rlib crate type there changes the shipped library's bytes).
`Cargo.lock` follows the main workspace's lock for every crate the two share.
