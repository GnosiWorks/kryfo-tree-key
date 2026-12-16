# Contributing

Issues, reviews and feedback welcome now. Code contributions open once our contributor agreement is published.

## Issues

Open an issue with what you saw, the commit, and the steps or vector that shows it. Security problems go the
private route in [SECURITY.md](SECURITY.md), not into an issue.

## Checks

Every change passes these before it lands, and CI runs them on pushes to main and on pull requests:

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --release --workspace
    cargo deny check
    cd relaycheck && go vet ./... && go test ./...

## Tests and vectors

- A change in behaviour comes with a test, and a change in bytes with a test vector the core and relaycheck both
  reproduce.
- The vectors are made by the scripts in model/ ([model/README.md](model/README.md)); a vector file is never
  edited by hand.
- Dependencies are pinned exactly (Cargo.toml, Cargo.lock); a bump reruns every vector.

## Style

rustfmt as configured, clippy clean, no `unsafe` outside the C ABI crate, terse comments.
