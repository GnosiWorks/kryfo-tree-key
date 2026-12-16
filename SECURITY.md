# Security

Kryfo Tree Key is not audited yet. Please report security problems privately first.

## Supported versions

There is no tagged release yet. Reports are taken against main. Once tags exist, the newest tag and main get
fixes.

## Scope

- the Rust core (crates/kryfo-ktk), the C ABI (crates/kryfo-ktk-ffi) and the simulator
- the relay's checker (relaycheck/)
- the specification (spec/) and the test vectors (vectors/): a rule that lets an attacker read, forge, fork or
  take over a community counts, even if the code follows it

## How to report

- GitHub: a [private security advisory](https://github.com/GnosiWorks/kryfo-tree-key/security/advisories/new)
- Email: gnosiworks@proton.me

Please don't open a public issue for a security problem.

A short note is enough: what an attacker can do and what they need first, the commit or spec section, and the
steps or a proof of concept.

## What happens next

You get a reply as soon as possible, with whether the problem reproduces. Fixes for anything that breaks
confidentiality, authenticity or the fork rules come first. Credit is by handle only, and only if you want it.
There is no bug bounty.

Please keep a report private until a fix is out or we agree on a date together. When it is fixed, we publish a
GitHub security advisory and list the fix in CHANGELOG.md. We will not take action against research done in
good faith within this policy.
