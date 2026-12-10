# Kryfo Tree Key (KTK)

Not audited yet. Specification outline 0.1.3 (draft), November 2026. Nothing here has shipped in Kryfo yet.

## What it is

Kryfo Tree Key (KTK) is a small library for end-to-end encrypted groups, channels and communities of up to around
200,000 members. It will be the encryption layer for communities in the Kryfo messenger. Posts go through relays
that only ever store ciphertext. A relay can't read anything and doesn't decide anything.

KTK has no networking, no clock and no storage. Bytes go in, bytes come out. Tor, relays and the disk are the app's
job. The core takes every random byte from its caller, so any test run can be replayed exactly; the C interface
that apps use draws those bytes from the operating system itself, so no app can store or replay them.

The core idea is old, on purpose: a binary tree of keys, the Logical Key Hierarchy (Wong, Gouda and Lam, 1998;
RFC 2627). Each member sits at a leaf. A phone holds only the keys on the path from its own leaf up to the top,
about 17 keys in a community of 100,000, and the top key protects the posts.

Removing someone replaces only the keys on their path. At 100,000 members that's 33 small encrypted pieces, about
1.8 KB in total, and each member downloads only the bit it needs (about 0.7 KB in the middle case, measured in the
project's prototype). A new member gets one sealed packet of roughly 3 to 6 KB (computed). Nobody else downloads
anything when someone joins.

## Why not MLS

MLS (RFC 9420) is the IETF standard for group encryption and it is well analysed. The project would rather use a
standard than write its own, but at this size MLS doesn't fit yet.

- **Joins get too big.** A new MLS member receives the whole tree. Going by the per-member size another project
  measured, that's about 36 MB at 100,000 members (computed), or 10 to 24 minutes of waiting over Tor. KTK sends
  3 to 6 KB.
- **Ordering is hard.** When two admins change a group at the same moment, every device has to agree which change
  came first, and MLS projects that run over relays need extra rules to pick a winner. KTK is built so that most
  of these races can't happen, see the keeper below.
- **The lighter variant isn't ready.** A "partial" MLS draft would shrink joins. As of November 2026 it has expired
  without a new version, and there's no Rust library for it. KTK's member side sits behind a clean interface, so
  it can be swapped out if that changes.

What KTK gives up is a ready-made standard with years of analysis behind it. To make up for that the project plans
an outside review of the specification, a formal model of the new parts and a full code audit.

## How it stays post-quantum

Post-quantum here means confidentiality: a future quantum computer shouldn't be able to read today's posts.

Joining uses X-Wing, a hybrid of ML-KEM-768 (the NIST standard, FIPS 203) and X25519, so an attacker would have to
break both. Everything after the join is symmetric, HKDF-SHA256 and AES-256-GCM, and known quantum attacks don't
break those at this key size. Admins talk to each other over channels that are already post-quantum in Kryfo.

Signatures are still Ed25519 for now. A future quantum attacker could forge new ones, but still couldn't read old
posts. The outline keeps room for a post-quantum owner key before the format is fixed. X-Wing itself is still an
Internet-Draft, not an RFC yet.

## How admins and keepers work

Every change to members, roles, settings and keys goes into one signed, numbered list called the chain. The chain
decides the order of everything, never the relays. If two relays deliver changes in a different order, every
device still ends up in the same place.

The **owner** holds the community's root key and does very little day to day. It names admins and starts new
terms. **Admins** sign moderation and settings, and most of them don't hold any tree keys at all.

The **keeper** is one admin device, usually a desktop that stays online. Only the keeper writes to the chain and
replaces tree keys; other admins send it requests. With a single writer, two admins acting at once isn't a
conflict anymore. The keeper just puts their requests in order.

A keeper writes during a numbered **term**. If it's lost (broken, offline too long, stolen), a majority of the
other keeper-capable devices can start the next term. Each device votes once per term, so two competing takeovers
would need someone to vote twice, and that leaves signed proof behind.

If a keeper ever signs two different entries at the same position, say after a restore from a backup, that's a
**fork** and neither entry wins. Both are voided, the state goes back to the last entry before the split, and the
next keeper sends one repair. The rule only looks at signed data, never at what arrived first.

A member who's been away for weeks catches up with one signed daily summary per missed day instead of replaying
every change.

## What relays and servers see

Relays see ciphertext, roughly how big a community is, and when it's active. They don't hold member lists,
pseudonyms or contact graphs. In Kryfo each community gets its own Tor circuit, so a relay can't easily tell which
communities belong to the same phone.

Some things are out of reach for any design at this size, KTK included: keeping secrets among 100,000 people,
taking back something someone already read, hiding that a community exists at all, or stopping mass-made accounts
without asking for identity or payment.

## Where the project stands

The specification comes in two parts. The outline, version 0.1.3 ([spec/OUTLINE-0.1.3.md](spec/OUTLINE-0.1.3.md)),
has the rules for ordering, takeovers, forks and post-quantum use, plus an honest list of what's still open. The
byte-level specification is 0.2 draft 8 ([spec/SPEC-0.2.md](spec/SPEC-0.2.md)). It isn't frozen, and its section
16 lists what is still open.

The core library is in Rust (crates/kryfo-ktk): the chain, the key tree, catch-up and the keeper's side. As the
design says, it has no networking, no clock and no storage of its own. The Kryfo apps will call it through a C
interface (crates/kryfo-ktk-ffi). The relay's checker in Go (relaycheck/) judges the same bytes the core writes.
Both have to match the test vectors (vectors/) byte for byte, and the scripts that make them are in model/.

Around that:

- A prototype of the tree, which is where the size figures above come from.
- A deterministic simulator (crates/kryfo-ktk-sim). Owner, keeper, voters, relays, the key tree and faults all run
  from one seed, so any bug can be replayed exactly. The idea is borrowed from FoundationDB and TigerBeetle.
- A small toy model (model/chain_toy.py) that checks the fork and takeover rules over lots of random small runs.
  It keeps two draft rules the project rejected, to show the checks catch them. It's a sanity check, not a proof.
- A TLA+ model of the chain rule, the repair, the ban set and the grow (model/tla), and a ProVerif model of late
  member keys (model/proverif). Both are still growing and only checked at small bounds, so neither is a proof.

## What's next

1. Finish the open items of specification 0.2 and freeze the byte layouts.
2. A second implementation of the test vectors.
3. An outside review of the specification by protocol cryptographers.
4. Grow the formal models over the new parts, then a full code audit before communities ship in Kryfo.

Kryfo Tree Key is open source. The code is under AGPL-3.0-only, the specification and the test vectors under
CC BY 4.0. The "Not audited yet" line stays until the audit is done.

Questions, doubts and "this will break because..." are all welcome, just open an issue. For security problems,
see [SECURITY.md](SECURITY.md).
