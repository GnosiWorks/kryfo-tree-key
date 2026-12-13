# Kryfo Tree Key

**Not audited yet.** A specification review and a code audit are planned before any release.

You can fund the review on Open Collective: https://opencollective.com/kryfo/projects/ktk-review

Kryfo Tree Key (KTK) is the key tree Kryfo plans to use for large end-to-end encrypted communities: groups and
channels from a few dozen to many thousands of members, with post-quantum protection, over Tor.

[OVERVIEW.md](OVERVIEW.md) is the place to start. It explains the design, why it isn't MLS, how admins and
keepers work and what comes next. This repository has the specification, the Rust core and its C ABI, the relay's
checker in Go, and the test vectors with the scripts and models behind them.

## Layout

| path | what |
| :- | :- |
| spec/ | specification 0.2 draft 8, outline 0.1.3, an older layouts draft |
| crates/kryfo-ktk | the core: bytes in, bytes out; no network, clock, storage or randomness of its own |
| crates/kryfo-ktk-ffi | C ABI (libkryfo_ktk, header in include/; version 4, not frozen) |
| crates/kryfo-ktk-sim | deterministic simulator: chain, key tree, forks and repair |
| relaycheck/ | the relay's checker in Go: bytes in, verdict out, on the same vectors |
| vectors/ | test vectors the core must reproduce byte for byte |
| fuzz/ | cargo-fuzz targets for the core's parsers and the C ABI (nightly, its own workspace) |
| model/ | the vector generators and cross-checks, a TLA+ model and a ProVerif model |

## Status

- Specification outline 0.1.3, and the byte-level specification 0.2, draft 8. Not frozen yet, its section 16
  has the open items.
- C ABI version 4 with 95 calls, not frozen. Test vectors up to V90, made by the scripts in
  model/; spec section 14 lists the ones still to make.
- Also in the library: read-auth keys for relays, the admin log route, late member keys for moved groups and
  outside signatures under the owner key.
- The TLA+ and ProVerif models are still growing: bounded checks, not proofs.
- Chain: entry encoding, entry ids, the Ed25519 rule, owner chain and owner transfer, term starts, votes, fork
  evidence, admin requests, heartbeat, descriptor, and the held-set rule that computes the chain state.
- Tree: epochs and keys from the root, wraps, path rekeys, grows, repairs, rebuild wraps, X-Wing seals, door
  content, join request, rollover and join packet.
- Catch-up: daily and running digests, checkpoints, signed parts, and the member side that reads them.
- Keeper: the sign floor and the ban record, handed back for the app to store before anything is signed under
  them or counts, and the loop that says when to heartbeat, digest and rekey.

## Build

    cargo test --release --workspace
    cargo clippy --workspace --all-targets -- -D warnings
    cargo fmt --all --check
    cd relaycheck && go vet ./... && go test ./...
    fuzz/run.sh build

The vector generators run with `python3 -I` from their folder in model/; see [model/README.md](model/README.md).

## Feedback

Questions and reviews are welcome: open an issue, or write to Kryfo from inside the
[Kryfo app](https://kryfo.app). Report security issues as in [SECURITY.md](SECURITY.md). Contributions: see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

- Code: AGPL-3.0-only, see [LICENSE](LICENSE).
- Specification and test vectors: CC BY 4.0, see [LICENSE-CC-BY-4.0](LICENSE-CC-BY-4.0) and [NOTICE](NOTICE).
