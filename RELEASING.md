# Releasing

Kryfo Tree Key ships as source: a release is a signed git tag on main, and other tags, such as a
specification review tag, are signed the same way. There are no binary downloads; apps
build the library themselves from a tag.

## Before a tag

- The checks in [CONTRIBUTING.md](CONTRIBUTING.md) pass on the commit, in CI and locally.
- Every vector passes, in the core and in relaycheck.
- The 24 h fuzz gate is clean: `fuzz/run.sh gate` (see [fuzz/README.md](fuzz/README.md)).
- CHANGELOG.md has the release, with every security fix in it and its advisory linked.

## The tag

- Release tags are `git tag -s vX.Y.Z` with the project's signing key; no tag is moved or deleted.
- Versions follow the workspace version in Cargo.toml.

## Same build from the same tag

- Cargo.lock is committed and every dependency is pinned exactly.
- rust-toolchain.toml pins the compiler; relaycheck/go.mod pins Go.
- Build with `--locked`, so the lock file is used as it is.

## Bill of materials

Made at tag time and attached to the release, not kept in the repo:

    cargo install --locked cargo-cyclonedx
    cargo cyclonedx --format json

It writes a bom.json next to each crate's Cargo.toml; relaycheck's one dependency is in relaycheck/go.mod.
