# Kryfo Tree Key (KTK)

Not audited yet. Specification outline 0.1.3 (frozen), November 2026. Nothing here has shipped in Kryfo yet.

## What it is

Kryfo Tree Key (KTK) is a small library for end-to-end encrypted groups, channels and communities, up to around
200,000 members. It's going to be the encryption layer for communities in the Kryfo messenger. Posts go through
relays that only ever store ciphertext. The relays can't read anything, and they don't get a say in anything either.

KTK itself has no networking, no clock and no storage. Bytes go in, bytes come out. The app takes care of Tor,
relays and the disk. The app also hands KTK every random byte it uses, so any test run can be replayed exactly.

The core idea isn't new, and that's on purpose: a binary tree of keys, the Logical Key Hierarchy (Wong, Gouda and
Lam, 1998; RFC 2627). Every member sits at a leaf. A phone only holds the keys on the path from its own leaf up to
the top, which is about 17 keys in a community of 100,000. The top key protects the posts.

When someone is removed, only the keys on their path are replaced. At 100,000 members that's 33 small encrypted
pieces, about 1.8 KB all together, and each member only downloads the bit it needs (about 0.7 KB in the middle
case, measured in the project's prototype). A new member gets one sealed packet of roughly 3 to 6 KB (computed).
Nobody else downloads anything when someone joins.

## Why not MLS

MLS (RFC 9420) is the IETF standard for group encryption. It's well analysed, and honestly the project would
rather use a standard than write its own. At this size it just doesn't fit yet:

- **Joins get too big.** In MLS a new member receives the whole tree. Going by the per-member size another project
  measured, that's about 36 MB at 100,000 members (computed). Over Tor that's 10 to 24 minutes of waiting. KTK
  sends 3 to 6 KB.
- **Ordering is hard.** If two admins change a group at the same moment, every device has to agree which change
  came first. MLS projects running over relays need extra rules to pick a winner. KTK is built so most of these
  races can't happen in the first place (more below).
- **The lighter variant isn't ready.** There's a "partial" MLS draft that would shrink joins, but as of November
  2026 it has expired without a new version, and there's no Rust library for it. The member side of KTK sits
  behind a clean interface so it can be swapped out later if that changes.

What this gives up is a ready-made standard with years of analysis behind it. The project plans to make up for that
with an outside review of the specification, a formal model of the new parts, and a full code audit.

## How it stays post-quantum

Here "post-quantum" means confidentiality: Kryfo Tree Key is designed so that a future quantum computer can't read
today's posts.

- Joining uses X-Wing, a hybrid of ML-KEM-768 (the NIST standard, FIPS 203) and X25519. An attacker would have to
  break both.
- Everything after the join is symmetric: HKDF-SHA256 and AES-256-GCM. Known quantum attacks don't break these at
  this key size.
- Admins talk to each other over channels that are already post-quantum in Kryfo.

Two limits to be upfront about. Signatures are still Ed25519 for now, so a future quantum attacker could
forge new signatures, though still not read old posts. The outline keeps room for a post-quantum owner key before
the format is fixed. And X-Wing is still an Internet-Draft, not an RFC yet.

## How admins and keepers work

Every change to members, roles, settings and keys goes into one signed, numbered list called the chain. The chain
decides the order of everything, never the relays. If two relays deliver changes in a different order, every
device still ends up in the same place.

- **The owner** holds the community's root key. Day to day it does very little: it names admins and starts new
  terms.
- **Admins** sign moderation and settings. Most admins don't hold any tree keys at all.
- **The keeper** is one admin device, usually a desktop that stays online. Only the keeper writes to the chain, and
  only the keeper replaces tree keys. Other admins send it requests. With a single writer, two admins acting at
  once isn't a conflict anymore: the keeper just puts their requests in order.
- **Terms.** A keeper writes during a numbered term. If the keeper is lost (broken, offline too long, stolen), a
  majority of the other keeper-capable devices can start the next term. Each device votes once per term, so two
  competing takeovers would need someone to vote twice, and that leaves signed proof behind.
- **Forks.** If a keeper ever signs two different entries at the same position (say, after being restored from a
  backup), neither one wins. Both are voided, the state goes back to the last entry before the split, and the next
  keeper sends one repair. The rule only looks at signed data, never at what arrived first.

A member who's been away for weeks catches up with one signed daily summary per missed day, instead of replaying
every single change.

## What relays and servers see

Relays see ciphertext, roughly how big a community is, and when it's active. They don't hold member lists,
pseudonyms or contact graphs. In Kryfo each community gets its own Tor circuit, so a relay can't easily tell which
communities belong to the same phone.

Some things no design can give you at this size, and KTK doesn't pretend otherwise: keeping secrets among 100,000
people, taking back something someone already read, hiding that a community exists at all, or stopping mass-made
accounts without asking for identity or payment.

## Where the project stands

- A specification outline, version 0.1.3 ([spec/OUTLINE-0.1.3.md](spec/OUTLINE-0.1.3.md)), with the rules for
  ordering, takeovers, forks and post-quantum use, plus an honest list of what's still open.
- The byte-level specification, 0.2 draft 8 ([spec/SPEC-0.2.md](spec/SPEC-0.2.md)). Not frozen: its section 16
  lists what is still open.
- A prototype of the tree, which is where the size figures above come from.
- A small toy model (model/chain_toy.py) that checks the fork and takeover rules across lots of random small runs.
  Two draft rules the project rejected are kept in it, to show the checks actually catch them. It's a sanity
  check, not a proof.
- A TLA+ model of the chain rule, the repair, the ban set and the grow (model/tla), and a ProVerif model of late
  member keys (model/proverif). Both are still growing, checked at small bounds, and neither is a proof.
- The core library in Rust (crates/kryfo-ktk): the chain, the key tree, catch-up and the keeper's side. Like the
  design says, it has no networking, no clock and no storage of its own.
- A C interface to the core (crates/kryfo-ktk-ffi), which is how the Kryfo apps will call it.
- A deterministic simulator (crates/kryfo-ktk-sim): owner, keeper, voters, relays, the key tree and faults, all run
  from one seed, so any bug can be replayed exactly. The idea is borrowed from FoundationDB and TigerBeetle.
- The relay's checker in Go (relaycheck/), which judges the same bytes the core writes.
- Test vectors (vectors/) that the core and the relay's checker both have to match byte for byte, and the
  scripts that make them (model/).

## What's next

1. Finish the open items of specification 0.2 and freeze the byte layouts.
2. A second implementation of the test vectors.
3. An outside review of the specification by protocol cryptographers.
4. Grow the formal models over the new parts, then a full code audit before communities ship in Kryfo.

Kryfo Tree Key is open source: the code under AGPL-3.0-only, the specification and the test vectors under
CC BY 4.0. The "Not audited yet" line stays until the audit is done.

Questions, doubts and "this will break because..." are all very welcome. Open an issue. For security problems,
see [SECURITY.md](SECURITY.md).
