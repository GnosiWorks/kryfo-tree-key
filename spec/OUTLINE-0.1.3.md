# Kryfo Tree Key (KTK): specification outline

Section 17 amends this outline.

Version 0.1.3 (outline), 2026-11-26. FROZEN. Not audited yet.

This is an outline of the specification, not the specification. It fixes the structure, the rules and the
choices; the byte layouts come in 0.2. Sizes are marked (measured) when they come from a prototype, (computed)
when they are arithmetic on measured values, and (guess) otherwise. Points still open are marked OPEN. Rules
with an id (for example FK-3) are mapped to the simulator invariants and tests that check them in the test plan;
deployment rules are checked by review. A value marked (decided) was chosen by the project on the date given;
where it is also marked (guess), it is the starting default until the simulator or a beta measures it.

Numbering: outline versions are 0.1, 0.1.1, 0.1.2, 0.1.3 and so on. The byte-level specification is 0.2.

### What "frozen" means
- The rules, rule ids, section numbers and decided values in this outline no longer change silently. Spec 0.2
  is written from this text.
- A change is made only by a dated amendment in section 17, agreed by the project owner before it is
  written in. The amendment says what changed, why, and which rule ids it touches. The body text is then edited
  to match, and the changelog names the amendment.

What the freeze does not cover:
1. Byte layouts, field orders, exact sizes and test vectors: these are fixed in spec 0.2, not here.
2. Values marked (guess), including decided defaults that are still guesses (T, the succession step, the vote
   wait, the repair limit, retention, F, ban windows, batch timings): the simulator and a beta may change them.
   A changed guess is still recorded in the changelog.
3. Points still marked OPEN (section 14, "still open"). Each is closed by an amendment when it is decided. Two of
   them change bytes and must be closed before spec 0.2 is reviewed: the rebuild choice (7.4) and the owner
   chain with its post-quantum reserve (4, 4.2, 10).

### Changes
- 0.1.3 (2026-11-26): FROZEN. Decided values written in: keeper-capable set sizes (AO-6, TK-2), takeover
  timeouts as defaults (TK-3, TK-6), a rebuild after every takeover except a planned hand-off (TK-9), the repair
  limit of 64 voided rekeys (FK-6), outline numbering, co-signed powerful entries as a later owner switch (14),
  the join time target measured from "request sent" (7.1), scheduled posts held on the sender's device on the
  0.7.1 line (PO-3), signatures out of every link and identity with one strict Ed25519 rule (2.1,
  2.2), and the X-Wing crate rule with the Go cross-check as a gate (2.3). The title gives the full name first.
  Section 14 split into decided and still open; section 17 added for amendments.
- 0.1.2 (2026-11-26): one strict Ed25519 rule for every implementation, and chain links, evidence and term
  comparisons over the unsigned entry, so signature bytes never decide order, identity or forks (2.1, 2.2). X-Wing
  rules: seed keys, all-zero shares refused, the Go cross-check as a gate (2.3). Input caps, error contents and
  state blobs bound to a community (2.4). Roles recomputed at the named position (3). A join packet is sent only
  after its entries are read back from the home relay; join keys single use (7.1). Post names only from the
  verified certificate; scheduled posts keyed at release (5.5). Random leaves for joins (6).
- 0.1.1 (2026-11-26): two entries at one position now has one rule, decided from signed objects only, with
  finality, a repair rekey and evidence the relay keeps (8.5 to 8.8). Takeover uses a quorum of keeper-capable
  devices with timeouts tied to F, and a stolen keeper is fenced by term, door keys and a rebuild (8.4). The
  owner chain rules are written out (4.1 to 4.4). Order across several relays (5.4), the always-online device
  (8.3), per-community Tor circuits and a worked rotating-tags option (11.3) are spelled out. The hash
  tie-break is gone. Epochs are named by entry hash. Section 16 lists outside design questions and where each
  is answered.
- 0.1 (2026-11-25): first outline.

## 0. What KTK is for

KTK gives end-to-end encrypted groups, channels and communities of up to 200,000 members, over relays that store
ciphertext and decide nothing. A member's phone holds about log2(N) keys. A removal costs about 2·log2(N) small
symmetric wraps. A join costs one packet to the joiner and nothing to anyone else. Every change to membership,
roles and keys is ordered by one signed chain written by admins, never by the order in which relays deliver it.

KTK is a library with no networking, no clock of its own and no storage. It takes bytes in and returns bytes out.
The application supplies time, storage and transport, and passes random bytes in as an input to every call that
needs them (salts, keys, encapsulation), so tests and the simulator run the exact code that ships. Section 11 describes one application profile
(Kryfo: Nostr-style relays over Tor).

### 0.1 Goals
1. Confidentiality of content against relays, hosts and the network.
2. Removed and banned members lose access to new content after the next key change.
3. Authenticity: every post is signed by a member pseudonym that an admin certified; relays cannot forge.
4. One order for every state change, the same on every device, whatever the relays do.
5. Small joins and small removals at 100k-200k, usable over Tor at 25-60 KB/s.
6. Confidentiality that holds against a future quantum computer (section 10).
7. Servers hold no member lists, no pseudonyms and no contact graphs.

### 0.2 Non-goals (not achievable at this size by anyone)
Secrecy among 100,000 members; taking back what a member already read; per-message forward secrecy together with
readable history; hiding from the relay that a community exists, its size band and its activity; a member cap
enforced by cryptography; stopping mass-made accounts without identity or payment.

## 1. Words used

| word | meaning |
| :- | :- |
| community | one KTK instance: a tree, a chain, and the rooms keyed from it. A group or channel is a community with one room |
| member | a device set acting under one pseudonym in one community |
| pseudonym | a per-community signing key (Ed25519) with a certificate; never reused across communities |
| owner | holds the owner key, the root of authority; the community id is the hash of the genesis |
| admin | signs moderation and settings; may or may not hold the tree |
| keeper-capable admin | an admin device that holds every tree key; at most a handful |
| keeper | the one keeper-capable device that writes the chain and the rekeys during a term |
| term | a numbered period in which one keeper writes; begun by a term start |
| term start | the first entry of a term: names its base, the new keeper's term key and the voter set; signed by the newest owner key or by a quorum of voters (8.4) |
| base | the entry of the earlier term that a term start builds on; everything after it in that term is void |
| voter set | the keeper-capable devices, other than the keeper, that may vote to start the next term (8.4) |
| fork evidence | two validly signed entries at one position, or two votes by one voter for one term (8.7) |
| chain | the hash-linked, signed list of state changes (genesis, roles, settings, removals, bans, rekeys) |
| epoch | a state of the tree keys; changes on every rekey (and, with history off, on clock boundaries) |
| door | the keeper's public key for join requests, published in the descriptor |
| descriptor | the public, signed summary of a community: genesis, owner chain, current term, door keys |
| relay | a server that stores and serves events; never orders, never decides |
| admin channel | an authenticated, confidential channel among admin devices, supplied by the application (section 9) |

## 2. Building blocks

- Signatures: Ed25519 under the strict rule of 2.1. Hash: SHA-256. KDF: HKDF-SHA256. AEAD: AES-256-GCM.
- Public-key encryption: HPKE (RFC 9180) base mode with the KEM MLKEM768-X25519, also called X-Wing (KEM id 0x647a
  in draft-ietf-hpke-pq; X-Wing itself is draft-connolly-cfrg-xwing-kem, not yet an RFC), with HKDF-SHA256 and
  AES-256-GCM, under the rules of 2.3. A classical X25519 mode exists only for test vectors.
- Every label starts with `ktk/1 ` (the protocol version is in every label). Every signature covers
  `label || 0x00 || bytes`. No raw tree key is ever used as an AEAD key; every AEAD key is derived with a fresh
  salt or a unique id, so no key and nonce pair repeats even after a crash or a restore from backup.
- Epoch identity (EP-1): an epoch is named by the hash of the chain entry that created it (32 B). The epoch
  counter is for display only. Every key derived from an epoch takes the epoch id as input, so two branches of a
  fork can never produce the same key, even when both call their epoch "501" (invariant 8, test 4). The epoch id
  hashes the entry without its signature (2.2).

### 2.1 One Ed25519 rule (SIG-1, decided 2026-11-26)
Different Ed25519 libraries accept different sets of signatures (small-order points, non-canonical encodings,
the cofactored or cofactorless equation). If the relay and a member, or two members, disagree on one signature,
the community splits. So every KTK implementation, the relay's checker included, accepts a signature only if:
1. the public key A and the R part are canonical encodings (y below the field prime), else refuse;
2. neither A nor R is of small order (one of the eight points of order dividing 8), else refuse;
3. S is below the group order L, else refuse;
4. [S]B = R + [k]A holds, checked without the cofactor (cofactorless), with k = SHA-512(R || A || message) mod L.
Keys are also checked when they are issued: a certificate, admin grant, voter set or term start that names a
small-order or non-canonical key is refused. The C2SP CCTV Ed25519 vectors decide what each implementation must
accept and refuse; an implementation that differs on any of them is wrong, whatever its library says.

What each side does (application profile, section 11):
- Go relay checker: Go's crypto/ed25519 already requires S below L, but accepts some non-canonical encodings of
  A. So the checker first refuses non-canonical A and R and small-order A and R itself, then calls Verify. Which
  equation Go's Verify uses is to be confirmed by the vectors, not assumed.
- Rust core: ed25519-dalek's strict verify call (not the plain one, which follows other rules), plus its own
  canonical-encoding checks of A and R where the crate does not refuse them; confirmed by the same vectors.
- Both run the same vector file and a differential fuzzer against each other (test 26). A library update that
  changes any answer fails the build.

### 2.2 Signatures never decide order, identity or forks (SIG-2, decided 2026-11-26)
- Every hash that links or names an entry is over the unsigned entry: `entry id = H("ktk/1 entry" 0x00 ||
  header || body)`, without the signature. That covers the previous hash, a term start's base, the predecessor
  hash of an owner rotation (4.3), the epoch id (EP-1), the head prefix in posts, and votes.
- Two entries are the same entry when their unsigned bytes are equal and both signatures verify, even if the
  signature bytes differ. Fork evidence (8.7) needs two different unsigned entries at one position.
- Relays compare stored entries, term starts and rotations by entry id, never by full bytes.
- Why this and not full bytes plus a strict rule alone: under full bytes, anyone who finds a signature that one
  verifier takes in a second form (if 2.1 is ever implemented wrongly anywhere) could make "two entries at one
  position" out of one, and by 8.5 that voids a term. With the signature left out, only the key holder can make
  fork evidence, as the rules of 8.4 and 8.5 assume. Ed25519 signatures are not unique in any case: a key holder
  can sign the same bytes with another nonce, so full-byte identity was never the right notion. The strict rule
  stays, because a split on accept or refuse is not fixed by hashing.

### 2.3 X-Wing rules (XW-1, decided 2026-11-26)
- The suite is X-Wing with HKDF-SHA256 and AES-256-GCM, base mode. In the Rust core this is the `hpke` crate,
  0.15.2 or later, with the KEM type `XWingRejectNonContrib`, which refuses an all-zero X25519 share as Go's
  crypto/hpke does. The default `XWing` type accepts it and must not be used.
- Private keys are the 32 B seed from key generation. Deriving a key pair from other input keying material is
  never used.
- Encapsulation takes its 64 B of randomness from the caller (KTK draws none, section 0). Decapsulation vectors
  are library-independent; encapsulation vectors depend on how the library draws, and are pinned per version.
- Gate: no format freezes, and no dependency bump of `hpke`, `x-wing` or `ml-kem` merges, until the vectors give
  byte-for-byte the same results against Go's crypto/hpke for this exact suite, including the all-zero share.
  The vectors run in CI on every bump of those crates.

### 2.4 Library boundary (LB-1)
- Every input has a size cap at the C ABI and when stored state is read back; over the cap is an error, not an
  allocation.
- Errors carry a code only: no community id, pseudonym, key or entry bytes.
- Every stored state blob carries the community id and is refused when opened for another community.
- Every key type is wiped when dropped.

## 3. Roles and authority

| role | may sign | holds the tree |
| :- | :- | :- |
| owner | genesis, owner rotation, term starts, voter sets, admin grants and revocations, voids, "keeper lost" reports | no (by default; see 8.3) |
| keeper | chain entries during its term, rekeys, digests, heartbeats, join packets, a hand-off | yes |
| keeper-capable admin | everything an admin signs; heartbeats; votes and, as candidate, a term start (8.4) | yes |
| admin | invites, approvals, bans, timeouts, deletions, settings | no |
| moderator | approvals, timeouts, deletions, ban requests | no |
| poster (channels) | posts | no |
| member | own posts, reactions, own leave | no (only its path) |

Rules: a request is valid only if its signer held the role at the chain position it names. Roles are recomputed
from the chain at that position by the core itself, never read from a cached table or decided by the application
(RO-1, test 25). Nobody acts against an
equal or higher rank. The owner key does nothing day to day.

## 4. Identity of a community

- Genesis: owner key, a commitment to the owner key chain, a random salt, community type (private tree, public,
  official), protocol version, history mode (fixed for life). Community id = H(label || genesis body).
- Owner key chain: future owner keys are made at creation from an offline seed and pinned in the genesis by a hash
  chain, so a stolen, revealed owner key cannot fork the chain. The rules are 4.1 to 4.4. They depend on choosing
  this pinned chain over a one-step "next owner" commitment (OPEN, to be chosen before the formats freeze; the
  order rule in 5.2 holds either way).

### 4.1 The live owner key and the chain seed (OW-1)
- The live owner key O_0 is drawn first, at random, on the creating device. It is not derived from the seed.
- Then a 32 B chain seed S is drawn. Owner keys O_1 ... O_64 come from
  `s_k = HKDF-SHA256(IKM = S, salt = genesis salt (16 B) || O_0 public key (32 B), info = "ktk/1 owner key" 0x00
  || u32 big-endian k)`, the 32 B output used as the Ed25519 seed (RFC 8032).
- O_0 is in the salt so the chain belongs to one genesis signer: a copy of the genesis re-signed under another
  O_0 keeps the real chain head, but the seed then derives another head, so a restore never runs on the copy.

### 4.2 The commitments (OW-2)
- Chain end: c_65 = 32 zero bytes. For k = 64 down to 1: `c_k = H("ktk/1 owner chain" 0x00 || O_k public (32) ||
  r_k (32) || c_k+1 (32))`. r_k is 32 zero bytes in version 1, or the hash of a post-quantum public key derived
  from s_k (reserved room, OPEN; it costs 32 B per rotation and is only possible before the freeze).
- The genesis holds c_1. A genesis with c_1 equal to zero is refused. A zero commitment is never a hash output in
  practice (2^-256), so the end marker is unambiguous. No rotation is accepted after c_65.

### 4.3 Rotation k (OW-3)
- Body: revealed O_k (32), r_k (32), c_k+1 (32), the position from which O_k-1's entries are void (8), and the
  entry id of the previous rotation (32), over its unsigned bytes (2.2); for k = 1 the genesis entry. Signed by O_k.
  136 B of body, 104 B if the reserve r_k is not taken; 64 rotations add about 19.6 KB to the descriptor
  (computed: 106 header + 136 body + 64 signature each), still under the 32 KB class.
- Accepted only if the commitment matches the current c_k and the predecessor hash matches. From the moment
  rotation k+1 exists, every byte of rotation k is fixed by a key that a thief of the dead O_k never held. While
  rotation k is the newest, its live holder may re-sign it: then both versions reveal the same key (fixed by the
  chain), the rotation counts, and the void position taken is the later of the two (it voids less), until
  rotation k+1 or an owner-signed term start pins one version by hash (OW-3, test 9).
- Relays compare stored rotations by entry id (2.2) below the stored newest one, and the newest by revealed key
  and commitment only.

### 4.4 The seed is a lifetime secret (OW-4)
- S covers the community's whole life. A copy found years later still works, and a thief with it can publish
  every remaining step at once. Then both sides hold O_64 and the community stays contested for good. Applications
  say so when the file is saved ("Anyone with it can take the community").
- S and O_1..O_64 exist only in the creating process's memory, are exported once and wiped. On restore the file
  is streamed into the same process, which derives s_k and c_k+1 and wipes S.
- Any owner device and the keeper that see a rotation the owner did not make show: "Your recovery file was used.
  If this wasn't you, it has leaked."
- Takeover (8.4) never uses S or any chain key. That would be ownership, not takeover.

## 5. The signed chain, and why order never comes from relays

### 5.1 Entry
Each entry has: version, type, community id, owner rotation count, term, sequence number, hash of the previous
entry, the signer's time, the epoch it was written in, the signer's key id, a body (clear or sealed under the
epoch's log key), and a signature. Types the relay or a joiner must read before holding keys are clear: genesis,
owner rotation, term start, void, rekey header. Everything else is sealed. The header (version, type, community
id, rotations, term, sequence, previous hash, signer key id) is always clear, and the signature covers the sealed
bytes, so a relay can check who signed which position without reading the body.

The envelope reserves room for one optional second signature by another admin, for co-signed powerful entries,
decided 2026-11-26 as a later owner switch and not used in 0.x. Its place in the bytes and how it relates to the
entry id (2.2) are fixed in 0.2.

A term start is the entry at sequence 0 of a term. Its previous hash names its base: the last entry of the earlier
term that the new term builds on. It names the new keeper's term key. An owner start also names the voter set, the
silence timeout and the succession order; a quorum start inherits them (FK-0). It is signed by the newest owner key
or by a quorum of the voter set (8.4).

### 5.2 The order rule
1. The order of state changes is the order of the chain: by (owner rotations, term, sequence), each entry linked to
   the previous one by hash.
2. A device applies entry n only after n-1. A gap means "fetch", never "skip".
3. Relay arrival order, relay timestamps, relay sequence numbers and event ids never decide anything. They are
   fetch hints. (Marmot's convergence rules say the same about transport order.)
4. A chain with more owner rotations, carrying the accepted rotations as a prefix, wins whatever its term. With
   equal rotations, a higher term wins; within a term, the single writer's sequence is the order. Rotations come
   first so that a member who saw a thief's high term still takes the owner's rotated chain (CH-1, test 9).
5. No rollback: a device never moves to a state that does not extend the one it holds, except in the cases 5.3
   lists. There is no hash tie-break: a lower or higher entry hash never picks a winner, because the holder of a
   signing key can make as many versions as it likes and pick the hash it wants (CH-2, invariant 3).
6. Every post carries a 16-byte prefix of the chain head its sender holds. A post on an unknown head makes the
   reader fetch and compare. Two different heads at one position are evidence of a fork (8.7).

### 5.3 What can roll back, and what never can (CH-3)
The state is a pure function of the set of validly signed chain objects a device holds (8.5). From that:
- Settled: every entry at or below the base of the newest term start, when that term has exactly one valid start.
  No keeper key, relay or member can move this line back, and no late keeper entry can. Only the authorities that
  start terms can: the owner key, or a quorum of the voter set, by signing (a) a second start at the same term (the
  whole term then falls back to its base) or (b) a start of a higher term with a lower base. Members cannot check
  whether voters kept the silence timeout or the base rule (TK-3, TK-5); they trust the voter set as they trust the
  owner, and every such start is signed and visible to every admin.
- Not settled: entries of the newest term. They roll back in only two cases: (a) evidence of a fork in that term
  (two entries at one position, 8.5), back to the last entry before the fork; (b) a valid start of a higher term
  whose base is below them (8.4), back to that base.
- What rolls back is bounded in practice: a takeover's base is at or above the head every voter held (TK-5), and
  the keeper sends its head to the other keeper-capable devices at least every 5 minutes (8.3).
- Rolled-back state is repaired by one rekey, not by keeping old keys around (8.6).

### 5.4 Several relays (RL-1 to RL-5)
- RL-1: Relays are sources, never authorities. A device fetches the control stream from the community's home
  relay and, where copies exist, from one copy picked at random each session, and applies 8.5 to the union of what
  both returned.
- RL-2: A relay that is behind is only behind. Its shorter view never replaces a longer one a device holds.
- RL-3: The keeper publishes every entry, term start and descriptor to every relay of the community. A device
  that holds an entry a relay lacks publishes it there (entries are self-certifying).
- RL-4: A relay keeps every validly signed entry it is given for the newest two terms, including a second entry
  at a position it already holds, and serves both. It must never keep only the first one it saw, since that would
  let arrival order decide what members can see (8.8).
- RL-5: Given the same events, any split of them across relays and any delivery order gives every device the same
  state as one honest relay (invariants 10 and 23, test 17).
- Posts from several relays are deduplicated by event id and shown by 5.5.

### 5.5 Posts are not state
Posts do not change keys or membership, so their order does not matter for security. They are shown by the
sender's time (checked against the epoch window), then by relay position as a display tie-break. Each sender
keeps a counter inside the ciphertext, so gaps are visible.
- PO-1: a post's display name and pseudonym come only from the certificate its signature verifies against, never
  from a field inside the post.
- PO-2: media in a post is checked, after decryption, against the hashes listed in the signed post.
- PO-3: a scheduled post, where the application offers them, is held by the sender's device or sealed so that its
  key is wrapped under the epoch current at release, not at scheduling; otherwise a member removed in between could
  open it and a joiner from that window could not. Decided 2026-11-26 for the Kryfo profile: scheduled posts go
  on the Kryfo 0.7.1 line, not 0.7; the sender's device holds them and seals them at release, so the relay needs
  no change.

## 6. The key tree

- Binary tree in heap order, capacity padded to the next power of two (hides the exact count). 32-byte node keys.
- A join takes a random free leaf. Joiners of one window are therefore scattered, so removing a raid costs like
  a random batch (7.3, 1% at 100k: 18.0 KB median per member, measured). Placing them side by side would be
  cheaper but would show the relay, through the wraps' node ids, who joined together.
- From each epoch root: the content key, the log key, room keys, a read-auth seed for the relay, a 16-byte key
  check value (KCV), and the mention seed.
- Removal: fresh keys for every ancestor of the removed leaf, each wrapped under both children's current keys. At
  100k: 33 wraps, 1.8 KB raw; a member downloads its share only (section 7.3).
- History off: keys tick forward with a one-way hash at fixed clock boundaries, with no message. A rekey moves the
  epoch's second counter. History on: no ticks; each rekey seals the previous content key under the new one, so new
  members can read back.
- Wraps for the top six levels go to everyone; the rest are grouped into 64 buckets by subtree. Every part is
  signed by the keeper and listed under a Merkle root in the rekey header, so a member can check it holds the
  right parts and a relay cannot mix parts of two rekeys.

### 6.1 Catch-up after days or weeks (core)
- A daily digest brings a member from the start of a day to its end in one signed, bucketed object: every node
  changed that day, wrapped under its children's keys at the day's end. A running digest each hour covers the day
  so far.
- A daily checkpoint entry (roles, settings, ban and removed sets) lets a member skip that day's sealed entries.
- History off: a missed-epoch list, sealed to the members present for the whole window (a subset-cover key), lets
  a returning member open the posts of the days it missed. Built last.
- Replay of each rekey is the fallback that always works.
- Cost at 100k, 1% churn a day: 8-36 KB a day per member on the wire with digests (computed); 30 days about
  0.45-0.8 MB with chained daily digests (computed), against 8-23 MB by replay.
- Away longer than the profile keeps digests: a rollover through the door (about 3.6 KB up, 5 KB down) when a
  keeper is online.

## 7. Membership operations at 100k-200k

### 7.1 Join
The joiner makes a pseudonym and sends the door a sealed request: pseudonym key, rollover commitment, mention key
commitment, a fresh X-Wing key, name, avatar seed, invite token, optional note. Requests are padded to one size
class so joins, rollovers and rebuilds look the same. The keeper answers with a join packet sealed to the joiner's
X-Wing key: leaf, epoch, path keys, certificate, chain head, read-auth and mention seeds, the role and settings
entries in force, and (history off) the keys of the last 50 posts.
- JN-1: the keeper publishes the entries and the rekey a join packet depends on, and reads them back from the home
  relay, before it sends the packet. The joiner fetches the named head before its first post. So no one is
  admitted on a state no one else can see.
- JN-2: the X-Wing key in a join, rollover or rebuild request is single use. The door refuses a second request
  that carries it.
- The join time target (decided 2026-11-26): over Tor, p50 under 5 s, measured from "request sent". The door's
  proof of work (about 5 s on a mid-range phone, guess) runs before that and is shown as its own step ("A quick
  check runs first"); it is not counted in the target. Checked in the application's own tests, not the library's.

### 7.2 Welcome size (the join packet)

| design | what a joiner downloads at 100k | at 200k | source |
| :- | -: | -: | :- |
| KTK, history on | about 3.2 KB sealed | about 3.3 KB | computed from the 0.x layout |
| KTK, history off (with the last 50 post keys) | about 5.7 KB sealed | about 5.7 KB | computed |
| KTK join request (upload) | 3,584 B padded | same | computed |
| plain MLS Welcome (whole ratchet tree) | about 36 MB | about 72 MB | computed from 965 + 358 bytes per member, measured by Marmot |
| the same over Nostr gift wrap | about three times that | | Marmot transport notes |
| Partial MLS | two log-size proofs | | draft, expired, no library |

### 7.3 Leave, removal, ban
- Leave and removal: a chain entry, then a rekey of the leaf's path. Timing by size: at once up to 1,000 members;
  batched every 15 minutes up to 20,000; batched weekly above (OPEN: final values).
- Ban, step 1 at once: the signed ban entry. Honest apps wipe the community; the door refuses the pseudonym line;
  members' apps drop its posts and messages; optional "delete all from" as tombstones.
- Ban, step 2, the key change: within a short ban window (for example 0 in small communities, about 1 minute in
  big ones, stretching to 5 when many bans wait; plus "ban now"). The rekey also changes the read-auth key, so the
  relay stops serving the banned person.
- Bulk: up to 200 removals in one entry and one rekey; shared ancestors make it cheaper than 200 single rekeys.

| | 100k raw | 100k, what a member fetches | 200k raw | 200k, what a member fetches |
| :- | -: | :- | -: | :- |
| one removal (measured) | 1.8 KB, 33 wraps | 0.7 KB median, 1.9 KB worst bucket | 1.9 KB, 35 wraps | 0.7 KB median, 2.0 KB worst |
| one removal as one relay event (computed) | about 2.9 KB | lone rekeys padded to 2 KB of content | about 3 KB | same |
| 1% batch (measured) | 658 KB | 18.0 KB median, 22.3 KB worst | 1,311 KB | 31.2 KB median, 40.0 KB worst |
| 10% batch, worst bucket (measured) | | 76.5 KB | | 144.5 KB |

"About 17 keys and about 1 KB per member" (the short form) is right for the keys a member holds and for the
median download; the worst bucket and the wire format bring it to 2-3 KB.

### 7.4 Removing an admin who holds the tree
A keeper-capable admin knows every node key. Removing one cannot be a path rekey. It needs a rebuild: fresh keys
for the whole tree. Two ways (computed, at 100k):
- every member sends a rebuild request to the door: 100k requests of 3.6 KB in and packets of 3.2-5.7 KB out,
  about 0.7-0.9 GB through the keeper, spread over however long members take to come online;
- each member keeps the X-Wing key from its join (or last rollover) as a rebuild key, the keeper stores the
  public key in the roster (about 120 MB at 100k) and wraps a fresh leaf key to each: about 117 MB out, 31-78
  minutes over Tor, and each member fetches about 1.2 KB.
OPEN: which one. The second is cheaper for the keeper and needs no member round trip, but it keeps a long-lived
decryption key on every phone (replaced at each rollover). Either way the keeper-capable set stays small (five or
fewer). Removing an admin who does not hold the tree is an ordinary removal. A takeover of a lost or stolen
keeper uses the same rebuild (8.4, TK-8 and TK-9).

### 7.5 Rollover (refresh, device removal)
A member replaces its pseudonym with a new one on a fresh leaf. The request reveals a rollover key RK whose
commitment is in the certificate. RK stays on the primary phone and never on linked devices, so a removed linked
device can never take the line. Two valid claims for one line freeze it for admins to settle.

## 8. Two admins at once, keepers, and the always-online device

### 8.1 One writer per term
Only the keeper appends to the chain and rekeys. Other admins send signed requests over the admin channel (and,
as a fallback, sealed through the door). The keeper applies them in the order it receives them and writes each as
a chain entry. In normal running there are never two writers, so there are no commit races.

Each request is signed by the admin's own key, names the chain position it was made against, and is carried
whole inside the entry that applies it. So a request outlives the entry: if that entry is ever voided (8.5), the
next keeper can apply the same signed request again (8.6). The keeper's own rekeys cannot be carried over like
this; they are replaced by the repair rekey.

### 8.2 When two admins act at once
Two admins acting at the same moment send two requests, never two entries. The keeper orders them and checks
each against the state after the one before.

| case | rule |
| :- | :- |
| two bans, two removals, two approvals | both applied, in the keeper's order; sets commute |
| ban and promote of the same person | applied in chain order; the second is checked against the state after the first and refused if it no longer holds |
| two settings changes to the same field | the later chain entry wins; admins see both in the mod log |
| an admin acts on a target of equal or higher rank | refused |
| an admin's request names an old chain position | checked against the state at that position; refused if the signer had lost the role since |
| the keeper is offline | requests wait (up to 7 days at the door, guess); nobody else writes until a takeover (8.4) |
| a request is refused | the keeper tells the sender why over the admin channel ("Not applied: already banned by another admin"); the refusal is in the mod log |

Two entries at one position can still happen, but never from two admins acting at once. The real cases are in
8.5.

### 8.3 The always-online admin device (AO-1 to AO-7)
Above a few thousand members someone must be online most of the time to answer joins and run rekeys. KTK
supports a headless keeper: a desktop or a small server run by the owner or an admin.
- AO-1: It is never run by the service operator. A keeper holds the pseudonym roster, and an operator holding it
  would break the rule that servers hold no member lists.
- AO-2: It holds the tree and the door keys, never the owner key and never the owner chain seed.
- AO-3: Its term key is made on the device when the term starts, never exported and never written to a backup.
  A device restored from a backup therefore cannot sign in its old term at all. It comes back through a new
  term: a hand-off by quorum (8.4) or a start signed by the owner. This turns "don't sign after a restore" from a
  promise into a fact.
- AO-4: Persist before publish. It writes each signed entry to its own storage and flushes it before sending it
  anywhere. After a crash it republishes the same bytes; it never signs that position again.
- AO-5: It sends its head to the other keeper-capable devices with each append, coalesced to at most one every 5
  minutes. This bounds what a takeover can roll back (5.3).
- AO-6 (decided 2026-11-26): above 5,000 members, a keeper-capable set of four (the keeper and three voters), so
  any two of the three voters can take over without the owner (8.4); this survives one lost voter and a lost
  keeper at once. At 5,000 members or fewer, a set of two: the other device takes over alone. Applications warn
  against a set of three, which needs both others online and so stays alive less often than two or four.
- AO-7: It signs a heartbeat every hour. If no keeper-capable device is online for the freshness bound F (for
  example 3 hours), members stop sending and say so; reading continues. Other keeper-capable devices that hold the
  head may sign heartbeats too, so a dead keeper does not stop posting at once; it stops joins, bans and rekeys.

### 8.4 Takeover of a lost keeper (TK-1 to TK-9)
The keeper is gone: broken, offline for days, seized or stolen. A keeper-capable admin takes over by starting the
next term.

TK-1, who votes. The owner-signed term start names a voter set V: the keeper-capable devices other than the keeper,
at most four, by their admin keys, and an order of succession among them. Grants to vote come only from the newest
owner key, and every owner rotation clears them: after a rotation the owner must sign a fresh term start before
any takeover is possible. A takeover never uses the owner chain seed or any owner chain key.

TK-2, the quorum: a strict majority of V. Recommended sets (decided 2026-11-26, AO-6): four above 5,000 members,
two at or below; three is warned against.

| keeper-capable devices (keeper included) | voters in V | votes needed | what it means |
| -: | -: | -: | :- |
| 1 | 0 | none possible | only the owner can start a new term |
| 2 | 1 | 1 | the one other device takes over alone |
| 3 | 2 | 2 | both others must be online: weaker than 2 or 4 for liveness |
| 4 | 3 | 2 | any two of three |
| 5 | 4 | 3 | any three of four |

Two quorums of the same V always share a voter. Since each voter signs at most one vote per term (TK-4), two
valid takeovers at one term need a voter to sign twice, which is itself signed evidence (8.7).

TK-3, when a voter may vote. Only when one of these holds:
- the keeper has been silent for T on the admin channel and on every relay the voter reads (no entry, no
  heartbeat, no message). Relay silence alone never counts, so a relay that withholds heartbeats cannot provoke a
  takeover. T is set in the owner-signed term start: default 2F, 6 hours (decided 2026-11-26 as the default,
  value a guess until the simulator and a beta), the owner may set 1 to 72 hours. The field is fixed in 0.2;
- the voter holds fork evidence in the current term (8.7), which anyone can check;
- a "keeper lost" report signed by the owner key or by the admin key of the admin who runs the keeper (from
  another of their devices). This is the trigger for a stolen keeper that stays online and keeps sending
  heartbeats, where silence never comes;
- a hand-off signed by the current keeper (planned move to another device).

TK-4, the vote. A vote signs (community id, rotations, the new term number, the candidate's admin key, the new
term key, the base entry hash, the reason). A voter stores its vote before sending it and never signs a second
vote for the same term. A voter that would vote for another candidate or base must wait for the next term number.

TK-5, the base. A voter votes only for a base that equals or extends its own head of the current term. If it holds
fork evidence in that term, the base must be at or below the last entry before the fork. So the base is at or
above the head of every voter in the quorum, and nothing any voter saw is lost, except entries after a fork.

TK-6, who proposes. Successor i in the succession order proposes after T plus i times 20 minutes (decided default,
guess), or at once on evidence, a lost report or a hand-off. Voters wait 2 minutes (decided default, guess) after
the first proposal they see and vote
for the lowest-listed candidate among those that reached them. If votes split and no candidate reaches the quorum,
proposals move to the next term number after another 20 minutes. Liveness costs a term number, never safety.

TK-7, the new term start. It carries the candidate's signature and the quorum's votes (about 450 B with three
votes, computed: header 106, term key 32, base hash 32, three votes of key id and signature 3 x 72, the candidate's
signature 64). Its voter set is V minus the candidate; the old keeper is never in it. The owner can widen the set
again with a fresh start. Which term numbers a quorum start may claim, and whose set counts, is FK-0; relays check
the same (8.8).

TK-8, fencing a stolen keeper. A takeover fences writes at once and reads only after a rebuild:

| what the old keeper held | fenced by | when |
| :- | :- | :- |
| term key (writes) | members refuse its entries after the base; relays refuse control writes under the old term's write key | as soon as the term start reaches them |
| heartbeats | a heartbeat signed under an old term is ignored once a newer start is held | same |
| door keys | the new term publishes new door keys; joiners use the newest descriptor | at the next descriptor; join requests sent to the old door meanwhile can be read by the thief (pseudonym key, invite token, name) |
| certificates it signed | any certificate under the old term after the base is void; after the rebuild every member holds a certificate from the new term, and old-term certificates stop counting | after the rebuild |
| every tree key, the read-auth seed, the mention seed | the rebuild (7.4): fresh keys for the whole tree, new read-auth and mention seeds | when the rebuild completes (31-78 minutes over Tor at 100k if 7.4 picks rebuild keys, computed) |
| the roster and its admin log copy | nothing | lost for good: the thief keeps every pseudonym, leaf and join time, and every post up to the rebuild |

TK-9, rebuild or not (decided 2026-11-26). After every takeover except a planned hand-off (for silence, a lost
report or evidence), the new keeper runs the rebuild (7.4) before it answers joins, because "gone" and "seized"
look the same from outside. After a planned hand-off it does not. The cost depends on the rebuild chosen in 7.4
(OPEN): about 117 MB from the new keeper at 100k with rebuild keys (computed), about 0.7-0.9 GB without.

A false takeover, where the admin channel is cut off from an honest keeper that keeps working, ends the same way:
the old keeper sees the new start, stops writing, hands its pending requests to the new keeper, and its entries
after the base are repaired like a fork (8.6). No member stays on the old branch, since the start is signed
evidence the old keeper cannot outrank.

### 8.5 Two entries at one position (FK-1 to FK-4)
The cases that really produce two validly signed entries at one position:
- the same term key signs twice: a crash between signing and publishing without persist-before-publish, a bug, or
  a stolen term key (AO-3 and AO-4 make the first two rare);
- two term starts at one term: two takeover claims (needs a voter to sign twice, TK-4), the owner on two devices,
  or the owner and a quorum at the same moment;
- two versions of the newest owner rotation (4.3, handled there).

FK-0, a valid term start. An owner start is signed by the newest owner key of its rotation count and may raise
the term by at most 1,000. A quorum start must (a) claim exactly the term after its base's term, (b) carry votes
from a strict majority of the voter set of the start of its base's term, (c) be signed by a member of that
set as candidate, and (d) have no owner rotation between its parent owner start and itself (every rotation clears
the voter set). The voter set of an owner start is the one it names; that of a quorum start is its parent's set
minus its candidate. So voters the owner has replaced can only claim the term right after an old base, and lose
to any newer term the owner started (invariant 17, test 11).

FK-1, the rule. Every device computes its state from the set of validly signed chain objects it holds, and
nothing else:
1. Take the highest (rotations, term) that has a valid term start whose chain back to the genesis is held.
2. If that term has exactly one valid start, the state is: the start's chain back to the genesis, then the entries
   of that term in sequence order, stopping before the first sequence at which the term key signed two different
   entries (wherever their previous hashes point) or at the head.
3. If that term has two or more valid starts, none of them counts, and the state is the longest common prefix of
   their bases. A start, even a disputed one, is a signed statement that the term before it ended no later than its
   base, so the old keeper's later entries do not come back.

FK-2, nothing else decides. Not the order in which objects arrived, not which relay had them, not an entry hash,
not a timestamp. Two devices with the same set hold the same state (invariant 1, test 10). A small model of the
rule has been run against random runs and every delivery order of small sets; that checks the rule as written, not
the code, and is not a proof.

FK-3, finality, as in 5.3. A fork below the base of the newest unique start is kept as evidence and changes no
state. The settled line moves back only through an owner or quorum start (invariant 3, test 10).

FK-4, what happens to the losing entry. Neither entry wins. Both, and all entries after them in that term, are
void. The signed admin requests they carried are applied again by the next keeper (8.6). The next term starts from
the last entry before the fork. A keeper whose term key signed twice cannot continue: the next term needs a
takeover (8.4; fork evidence lets voters vote at once) or the owner.

### 8.6 Repair after a void (FK-5 to FK-7)
FK-5, requests. The new keeper takes the signed admin requests from every voided entry it holds, from both
branches, and applies them again as new entries, checked against the state at the base as in 8.2. Bans and
removals go first. A request that no longer holds is refused and its sender is told (invariant 24).

FK-6, the repair rekey. Members may hold different versions of some node keys: the version at the base, or a
version from either voided branch. A keeper-capable device can open every rekey after the base, since it holds
every node key at the base, so the new keeper knows every version. Its first rekey gives fresh keys to every node
changed after the base in any branch. A node not on the path of a removed leaf is wrapped under every version of
both children's keys from the base on. A node on the path of a leaf removed by a restated request is wrapped as in
any removal: under the fresh key of its child on that path, and under every version of its other child only. No
version of a removed member's own path is ever used as a wrapping key, so it opens nothing (invariant 19, test 19).
Every other member, whichever version it holds, opens it. With history on, it also seals the content keys of every
voided epoch under the new epoch, so posts sent in the voided window stay readable. Cost: about 33 wraps per voided
rekey at 100k (computed from 7.3). The repair limit (decided 2026-11-26 as the starting value, guess): up to 64
voided rekeys are repaired in place (about 2,100 wraps at 100k, near a 1% batch, computed); above 64 the keeper
runs the rebuild instead (7.4).

FK-7, joiners and the door. A join answered from a voided state names a voided epoch. The joiner's key check
fails, and it sends its join request again; the door answers it like any join. Door requests that arrive during the
repair wait.

### 8.7 Fork evidence and what members see (FK-8 to FK-10)
FK-8, evidence. Fork evidence is two validly signed entries at one position with different entry ids (2.2), or
two votes by one voter for one term with different content, with their headers and signatures. It is small (two headers and signatures, about 340 B, computed) and
anyone can check it. A device that finds it publishes it to the community's control stream on every relay, and
sends it to admins over the admin channel.

FK-9, how members find a fork:
- the 16-byte head prefix in every post (5.2.6): a post on an unknown head makes the reader fetch and compare;
- heartbeats name the head, and may be signed by any keeper-capable device that learned the head over the admin
  channel, so a keeper that shows one branch to some members is contradicted by another device's heartbeat;
- relays keep both entries at a position (RL-4), and devices fetch from two relays where copies exist (RL-1);
- the freshness gate (8.3, AO-7) bounds a relay that hides everything: a member stops sending after F.
A single relay that shows two groups of members two different chains and hides all evidence from each is not
caught by any of these until some cross-traffic arrives (a post, a heartbeat, a second relay). The freshness
gate limits how long such a member can send on the hidden branch.

FK-10, what a member sees. While a device holds fork evidence in the current term, or a higher term start it
cannot yet check: reading goes on; sending waits with "This community is being repaired. You can read, but you
can't post yet." Admins see the evidence and, when they can vote, "Vote to move the keeper". After the repair the
mod log shows "Restored after a keeper problem", and admins see which requests were refused. Posts a member wrote
in the voided window stay on its screen; they reach the others who held that epoch, and everyone with history on.

### 8.8 What relays check for term starts and evidence (RL-6, RL-7)
- RL-6: A relay accepts a term start that is valid by FK-0: signed by the newest owner key, or a quorum start for
  the term right after its base's term, carrying a majority of that term's voter set. It checks the signatures and
  the base hash against the clear headers it stores. It cannot check silence, so a voter set could take over early;
  the owner's override (a higher term, voids) and the visible takeover are the remedy.
- RL-7: A relay that receives a second validly signed entry at a position it holds, or a second valid start at a
  term it holds, stores it as evidence and serves it on the control stream. It never replaces the first one and
  never drops the second. Evidence is kept while its term is one of the newest two.
- Relays decide nothing with this. They only make sure no one can hide evidence by being first.

## 9. The admin channel

KTK does not carry admin messages itself. It requires an application channel among admin devices with: per-message
confidentiality and authenticity, forward secrecy and healing, post-quantum confidentiality, and membership driven
by the chain's admin grants and revocations. It does not require ordering or reliable delivery: the chain orders,
and devices compare heads. Over this channel go: admin requests to the keeper, the keeper's signed head (to
keeper-capable devices, coalesced, for example every 5 minutes), tree state for keeper-capable admins, the admin log
(invite tokens and their use, approvals, the ask-to-join queue, mod log), and, for takeovers, proposals, votes,
"keeper lost" reports, hand-offs and fork evidence (8.4, 8.7). The head interval also bounds what a takeover can
roll back (5.3). Kryfo uses its existing pairwise PQ Signal sessions (PQXDH and SPQR). An MLS group would also
satisfy the requirements.

Binding: each admin device signs, with its admin key from the chain, the identity key it uses on the admin channel
("admin channel card"), and the grant entry commits to the hash of that card. A device sends admin traffic only to
channel identities whose card verifies against a current grant, and drops a session when the grant is revoked.
Without this binding, "membership follows the chain" would not be enforced.

## 10. Post-quantum

- Joins, rollovers and rebuilds: X-Wing (ML-KEM-768 with X25519). Door keys and join packets are X-Wing.
- Everything after a join is symmetric (HKDF, AES-256-GCM), so content stays confidential against a quantum
  attacker as long as the join was. Mention wraps: X-Wing.
- Signatures stay Ed25519 in 0.x. A future quantum attacker could forge, but not read the past. OPEN: reserve room
  for a post-quantum owner key in the owner chain before the format freezes.
- Admin channel: PQ through the application (Kryfo: PQXDH and SPQR).
- Cost: X-Wing adds about 1.1 KB per join request and per join packet (measured).

## 11. Kryfo profile: relays, Tor, metadata

### 11.1 Relays
Each community has one home relay holding the real copy; copies on other relays only for big communities (OPEN:
the size line). Events are Nostr-shaped with new kinds, signed by throwaway keys. Streams: control (the chain,
rekey parts, digests, heartbeat), door, one per room, and per-member mention addresses. Members fetch "stream X
after position S" with a cursor. Relay positions are fetch hints only (5.2). Order across the home relay and its
copies follows 5.4; what relays keep for term starts and evidence follows 8.8.

### 11.2 Retention of catch-up objects
Daily digest parts and rekey parts are kept 90 days (guess, to be checked against real gaps in a beta); running
digest parts, the heartbeat and the descriptor only in their newest version. Construction: 6.1.

### 11.3 Separate Tor circuit per community, and other metadata steps
- Route: in Kryfo's Private mode every community fetch and post goes over Tor. Whether communities may run without
  Tor (Kryfo's Fast mode, or a switch where bridges fail) is OPEN; without Tor the relay sees the device's IP
  address on every community it uses, which links them.
- MD-1, a circuit per community: over Tor, each community's traffic goes over its own circuits. The application
  gives Tor a SOCKS user name per community, H(a random per-install secret || community id), and a password that
  changes at every app start and at least every 24 hours (guess). Tor keeps streams with different SOCKS
  credentials on different circuits by default. A community's circuits are never shared with another community,
  with 1:1 traffic or with the push gateway. So the relay sees each community's fetches arrive on circuits that
  have no link to the circuits of the same phone's other communities, and no circuit lives long enough to act as
  a pseudonym across days.
- MD-2, nothing shared across communities: every token, key, posting credential, read-auth key and event
  signing key belongs to one community and is never shown to another.
- Fetches after a push knock are spread with random delays and in random order, so a relay does not see several
  communities fetched at the same moment by what is likely one person.
- Events are padded to a small set of size classes.
- MD-3, rotating storage tags (OPEN, a worked option). What it would be: each stream gets a daily alias,
  `H("ktk/1 stream tag" 0x00 || stream seed || day)` cut to 16 B, with the stream seed from the community's
  epoch root; the keeper tells the relay each day's aliases; posts are stored and fetched under the alias of
  their day. What it buys: someone holding a copy of the relay's stored events, without the relay's alias table,
  cannot join one community's days together by tag. What it costs: the relay must still hold the alias table to
  enforce budgets, retention, deletions and legal removals, so the live relay, or anyone who seizes it with the
  table, links everything as before; a member back after 30 days asks for 30 aliases per stream, and those
  requests link the days again; cursors restart every day; the keeper publishes aliases ahead, and a rekey in the
  middle of a day needs a rule for which seed counts; joiners with history on need every past alias. The
  recommended default keeps stable stream ids and rotates only what the relay does not need to map: mention
  addresses already rotate daily with the mention seed.
- Push: mention addresses register at the relay's knock table, which the push gateway maps to a phone's push
  token. Together, the operator could group one phone's communities when platform push is used. Register knocks by
  a coarse bucket (hash mod 64), not the exact address; after a knock, wait a random delay and fetch only the
  knocked community; say the residual plainly.
- The main residual link is timing over days: a phone's community streams go quiet and wake together. Syncing
  communities in random subsets per session blurs it; it does not remove it.

### 11.4 What each party sees

| party | sees | never sees |
| :- | :- | :- |
| home relay and copies | that a community exists (public descriptor), its rounded size band, stream ids, sizes and times of posts and control events, door request counts, rekey times (so roughly how often people are removed), fetches per circuit, the community's paid level; over days, which streams wake together | members, pseudonyms, content, who fetched what; IP addresses when Tor is used |
| push gateway (with platform push) | a device token, its bucket subscriptions (64 buckets), knock times; together with the relay's knock table, which communities one phone follows (see 11.3) | content, pseudonyms |
| directory (opt-in listings only) | the listing | members |
| network observer | that Tor is used | which relay, which community |
| a member | pseudonyms and posts of the rooms it is in | other communities of the same person |
| an admin | pseudonyms, join method and time, mod log | real identities |
| the keeper | every pseudonym and leaf, the roster | real identities |

## 12. Versions and compatibility
Unknown entry types in 0x80-0xFF are skipped; in 0x00-0x7F they stop the device with "Update needed". The minimum
protocol version is a signed setting. The labels carry the version, so a change of label is a new protocol.

## 13. Test vectors
Every label, every wrap kind, the entry envelope and entry id (without the signature), the CCTV Ed25519 set run
through the 2.1 rule, X-Wing with the all-zero share refused and encapsulation with fixed randomness, the term start (owner and quorum), the vote, the "keeper lost"
report, the hand-off, fork evidence, the repair rekey, the owner chain (seed to keys, chain head, rotation with
its predecessor hash), the descriptor, the join packet, the certificate, the post envelope, the digest header,
KCV, padding classes, and X-Wing seal and open with fixed seeds, checked by two independent implementations.

## 14. Decided and open issues (0.1.3)

Frozen as written, values decided on 2026-11-26 (written into the sections named):
1. Two entries at one position (8.5): the rule FK-1 to FK-10 as written; decided: repair limit 64 voided rekeys
   before a rebuild (FK-6, starting value, guess).
2. Takeover (8.4): the rule TK-1 to TK-9 as written; decided: defaults T = 6 hours (owner may set 1 to 72), 20
   minutes per succession step, 2 minutes vote wait (all guesses until measured); a rebuild after every takeover
   except a planned hand-off (TK-9); a keeper-capable set of four above 5,000 members and two at or below, three
   warned against (AO-6).
3. Labels: `ktk/1` as written; earlier drafts used another prefix.
4. One strict Ed25519 rule (2.1) and signatures out of every link and identity (2.2).
5. X-Wing: `hpke` 0.15.2 or later with `XWingRejectNonContrib`, Go cross vectors as a gate for the freeze and
   every bump (2.3).
6. Co-signed powerful entries (admin and keeper-capable grants, removals above some count in one entry): later,
   as an owner switch after the first release; only the optional second signature has room in the envelope now
   (5.1).
7. Scheduled posts: on the Kryfo 0.7.1 line, held on the sender's device and sealed at release (PO-3).
8. Join time target measured from "request sent", the proof of work shown as its own step (7.1).

Still open (each closed by an amendment, section 17):
1. Removing a keeper-capable admin (7.4): which rebuild. Changes bytes (a field in the roster and in the join
   request); must close before spec 0.2 is reviewed.
2. The pinned owner chain (4) against a one-step commitment, and the post-quantum reserve r_k (4.2, 10). Changes
   bytes; must close before spec 0.2 is reviewed. The rules of 4.1 to 4.4 are written for the pinned chain.
3. Rotating storage tags (11.3, MD-3).
4. The home relay's size line and where small communities re-fetch (11.1).
5. A public community with "ask to join" needs a door that issues certificates without a tree.
6. Communities without Tor (11.3).
7. Push registrations by coarse bucket (11.3).
8. Leave and removal batch timings by size (7.3), ban window and clock tick values, the freshness bound F.

## 15. Prior work
Logical Key Hierarchy (Wong, Gouda, Lam 1998; RFC 2627, 1999); batch rekeying (Li, Yang, Gouda, Lam 2001); one-way
function trees (Sherman, McGrew 2003); subset difference (Naor, Naor, Lotspiech 2001); lower bounds (Micciancio,
Panjwani 2004; Anastos et al. 2024); adaptive security of an LKH variant (Panjwani 2007); Keybase teams (signed team
chains, lazy rotation); MLS (RFC 9420) and Partial MLS (draft); server-aided CGKA (SAIK) and CoCoA; Marmot (MLS over
Nostr).

## 16. Design questions from outside review, and where they are answered

| question | answer in short | where |
| :- | :- | :- |
| Several relays deliver in different orders and at different times. Who decides the order? | the signed chain, and only the chain; relays are sources, a relay that is behind is only behind, both entries of a fork are kept, any split of events across relays ends in the same state | 5.2, 5.4 (RL-1 to RL-5), 8.8 |
| Two admins act at the same time. What does every device do? | two admins make two requests, never two entries; one keeper orders them; real double entries (a key signing twice, two term starts) void each other and are repaired, decided from signed objects only, never by arrival or hash | 8.1, 8.2, 8.5 (FK-1 to FK-4), 8.6 |
| A very large group needs one admin client online all the time. | a headless keeper run by the owner or an admin, never by the service; its term key is never backed up, it persists before publishing, and a quorum of other keeper-capable devices can replace it | 8.3 (AO-1 to AO-7), 8.4 |
| The keeper device is lost, seized or stolen. | majority vote of the other keeper-capable devices after a silence timeout, or at once on evidence or a "keeper lost" report; writes fenced at once, reads after a rebuild; what is lost for good is listed | 8.4 (TK-1 to TK-9), 7.4 |
| How does a member notice a fork? | head prefix in every post, heartbeats from other keeper-capable devices, evidence kept and served by relays, two relays where copies exist, the freshness gate | 8.7 (FK-8 to FK-10) |
| Relays see one person asking for several communities and can link them. | a separate Tor circuit per community and per session, nothing shared across communities, fetch jitter, padding, coarse push buckets; the residual (timing over days) is stated | 11.3 (MD-1 to MD-3), 11.4 |
| Should storage tags rotate? | worked out in MD-3: it helps against a copied database, little against the live relay, and costs catch-up and cursors; the default keeps stable stream ids and rotates mention addresses | 11.3 (MD-3) |
| Members without the whole tree cannot check everything. | they do not need the tree: every post is signed by a pseudonym with a certificate from the keeper, and every state change is a signed chain entry they can check from clear headers | 3, 5.1, 7.1 |

## 17. Amendments after the freeze

Each amendment gets a dated heading ("Amendment 1, YYYY-MM-DD"), the yes it was agreed with, what changed and
why, and the rule ids it touches. The amendments below are in force. The body above stays as frozen and is not
edited for them (decided 2026-11-27); where the two differ, the amendment wins. Spec 0.2 follows them.

### Amendment 1, 2026-11-27: keys inside the entry that creates an epoch
- Agreed: 2026-11-27. Rule ids: EP-1 (2, 6).
- Was: every key derived from an epoch takes the epoch id as input.
- Now: the epoch id is the entry id of the rekey that creates the epoch, and that entry holds values derived
  from the new root (the key check value, the read-auth key, the history link and, through its parts root, the
  wraps). Those cannot take the hash of the entry they are in. Inside the creating rekey they take the entry's
  fresh random salt and its predecessor instead: the wrap keys take the salt and the predecessor id; the history
  key takes the salt and the predecessor id; the link key for a voided epoch takes the salt and the voided
  epoch's id; the read-auth seed takes the salt; the key check value takes neither and depends on the root, the
  community id and the period only; a rebuild seal binds the predecessor id. Every key used after the entry
  exists (content, log, room, mention, posts) takes the epoch id as before.
- Why the aim of EP-1 holds: the salt is fresh per entry, so two branches that both write "epoch 501" still get
  different keys, and the predecessor id fixes the branch.

### Amendment 2, 2026-11-27: votes and proofs outside the entry id
- Agreed: 2026-11-27. Rule ids: SIG-2 (2.2), TK-7 (8.4), FK-1, FK-8 (8.5, 8.7).
- Was: a term start carries the quorum's votes, and two entries are the same entry when their unsigned bytes are
  equal and both signatures verify.
- Now: votes, hand-off and keeper lost proofs, and the later optional co-signature travel in a trailer after
  the entry signature, outside the entry id. Two entries are the same entry when their unsigned bytes are equal,
  both signatures verify and both trailers are valid for that entry type.
- Why: with the votes inside the hashed bytes, the same start sent again with one more vote, or with another
  majority, would have a new entry id, and by FK-1 two starts at one term void each other. A third vote that
  arrives late would split a takeover.

### Amendment 3, 2026-11-27: the void position of a rotation
- Agreed: 2026-11-27. Rule ids: OW-3 (4.3).
- Was: the position from which O_k-1's entries are void is 8 B; rotation body 136 B.
- Now: 12 B, the term (u32) then the sequence number (u64), with the rotation count fixed at k-1. Rotation body
  140 B (375 B as an entry in spec 0.2); 64 rotations stay in the 32 KB class.
- Why: once terms exist, a sequence number alone is ambiguous across terms.

### Amendment 4, 2026-11-27: removing a keeper-capable admin uses rebuild keys
- Agreed: 2026-11-27. Rule ids: 7.4, TK-8, TK-9. Closes still-open item 1 of section 14.
- Now: each member keeps the X-Wing key of its join or last rollover as a rebuild key, replaced at each
  rollover; the keeper keeps the public keys in the roster (about 122 MB at 100k) and seals a fresh leaf key and
  a new certificate to each member. No member round trip. Agreed at about 160 MB from the keeper at 100k, with
  small seal parts of about two items per 4 KB; spec 0.2 computes about 183 MB once part headers and padding
  are counted (10.6), more if the member count is to stay hidden. A member fetches one small part.
- Rejected: every member asking the door again (0.7 to 0.9 GB through the keeper at 100k, and a round trip for
  every member).

### Amendment 5, 2026-11-27: the pinned owner chain with the post-quantum reserve
- Agreed: 2026-11-27. Rule ids: OW-1 to OW-4 (4.1 to 4.4), 10. Closes still-open item 2 of
  section 14.
- Now: the pinned chain of 4.1 to 4.4 is the owner chain. r_k is taken: the hash of an ML-DSA-65 public key
  whose 32 B seed is derived from s_k. In version 1 that key signs nothing; it is pinned so that a later version
  can require a post-quantum signature on every rotation without a new genesis.
- Rejected: a one-step "next owner" commitment (a revealed owner key could fork the chain), the pinned chain
  without the reserve (no post-quantum room), and a zero reserve (zero bytes cannot later commit to a key).

### Amendment 6, 2026-11-27: owner voids are owner starts and rotation void positions
- Agreed: 2026-11-27. Rule ids: 3, 5.1, FK-0, FK-1, OW-3.
- Was: the owner signs "voids" (3), and "void" is among the clear entry types (5.1).
- Now: version 1 has no void entry. Every void the owner needs is already a signed object with a place in the
  order: an owner term start whose base is below the head voids every entry after the base (FK-0, FK-1); a
  rotation's void position voids the objects signed by the previous owner key from that position (OW-3,
  Amendment 3); old-term certificates after the base, heartbeats and door keys are fenced by TK-8. The entry
  type kept for a void is reserved, and a version 1 device refuses it.
- Why: FK-1 computes the state from term starts and entries only, so a void entry would have no effect without
  a new stop condition in FK-1. The one case owner starts do not cover, a community whose only keeper-capable
  device is stolen with no other device to name, is the set of one that AO-6 already warns against.

### Amendment 7, 2026-11-27: the checkpoint also commits to timeouts and frozen lines
- Agreed: 2026-11-27. Rule ids: 6.1, 7.5.
- Was: the daily checkpoint holds roles, settings, ban and removed sets (6.1).
- Now: it also holds a timeout set, and a line frozen by two valid claims (7.5) goes into the ban set, marked as
  frozen rather than banned.
- Why: both are state. A member that skips a day's sealed entries through the checkpoint would otherwise miss
  running timeouts and frozen lines. It costs 32 B per checkpoint.

### Amendment 8, 2026-11-27: the clock period is fixed at creation
- Agreed: 2026-11-27. Rule ids: 4, 6.
- Was: the genesis holds the owner key, the chain commitment, a salt, the community type, the protocol version
  and the history mode (4); the clock period of history-off ticks (6) had no fixed home.
- Now: with history off, the genesis also holds the clock period, fixed for life. It is not a setting. Its
  value is still a guess (14, still open item 8).
- Why: period numbers are part of every epoch reference. A period changed later would make them go backwards.

### Amendment 9, 2026-11-27: rebuild seal parts, one seal per part, padded to the band
- Agreed: 2026-11-27. Rule ids: 6, 7.4, TK-9, 11.4. Replaces the figures of Amendment 4.
- Was: every part is listed under the Merkle root in the rekey header (6); Amendment 4 counted about 160 MB at
  100k with small seal parts of about two items each.
- Now: each member's rebuild seal is a part of its own, found by its leaf. Seal parts are the one kind of part
  outside the rekey's Merkle root; each is signed by the keeper and names the rebuild rekey. The keeper adds
  dummy seals at random empty leaves until the number of seal parts equals the top of the community's band,
  the same band as the rounded member count in the public descriptor. About 211 MB from the keeper at 100k
  (computed in spec 0.2, 10.6); a member fetches one part of 1,792 B.
- Why: about a hundred thousand seal parts at 100k do not fit the part numbering under one root, and a member
  needs only its own seal. Without padding, the parts show the relay the exact member count, which the padded
  tree capacity and the rounded count otherwise hide. One seal per part pads only empty leaves and costs less
  than pairs padded to the band (about 227 MB).

### Amendment 10, 2026-11-27: two more things the relay sees
- Agreed: 2026-11-27. Rule ids: 11.4.
- Was: 11.4 lists what the home relay sees, and does not list these two.
- Now: the relay also sees which leaves were joined in a catch-up window, through the clear node ids of the
  missed-epoch list's cover wraps (6.1); and during a rebuild, roughly how many members are active, through
  their seal fetches, whatever the padding of Amendment 9. Padding hides the count only from someone holding a
  copy of the stored parts without the fetch log, and across a few rebuilds such a copy can still show which
  leaves are used.
- Why: join counts are already visible from door requests, and hiding the positions would need cover wraps for
  every node of a fixed level. No padding changes the fact that each online member fetches its own seal.

### Amendment 11, 2026-11-27: lifting a ban and ending a timeout early
- Agreed: 2026-11-27. Rule ids: 3, 6.1, 7.3, FK-5 (8.6).
- Was: an admin signs bans and timeouts (3); a ban stays in the ban set for the community's life, and a timeout
  ends only at its end time (7.3); FK-5 restates bans and removals first; the checkpoint's removed set (6.1)
  holds keys removed or left.
- Now: an admin may also lift a ban, under the rank rule; the owner key signs none. A lift takes the line out of
  the ban set, and members show its past posts again, except those already turned into tombstones. It does not
  bring the line back once the ban's rekey has removed its leaf: the person returns only through a new invite,
  as a new line. A line frozen by two valid claims (7.5) cannot be lifted. A timeout request whose end time is
  at or before its own time ends a running timeout early. When requests are restated (FK-5), bans and lifts
  that name one line keep their chain order, and removals still go first. The removed set also holds the live
  key of each banned line once a rekey has removed its leaf.
- Why: without a lift the ban record only grows, and an appeal can only end with a new invite. Restating bans
  first would turn ban, lift, ban into ban, ban, lift and leave the line unbanned. A member that skips entries
  through a checkpoint would otherwise not see a banned line's key as removed.

### Amendment 12, 2026-11-27: growing the tree
- Agreed: 2026-11-27. Rule ids: 6, 6.1, FK-6 (8.6).
- Was: the capacity is padded to the next power of two (6), and nothing grows it except a rebuild (7.4); the
  catch-up cover (6.1) assumes one capacity; FK-6 says nothing about depth.
- Now: a grow rekey doubles the capacity by adding one level above the old root. Old node v at level l becomes
  v + 2^l, so the old root becomes node 2 and leaf j stays leaf j. The keeper makes a fresh root and fresh keys
  for the empty new half, and wraps the new root under both children. Members get no new key but the root; a
  grow carries no removals. The cover of a catch-up window is computed at the depth at the window's end. Depth
  never goes down: a repair rekey after a void takes the highest depth of any branch since the base, and a
  member at a lower depth renumbers first. The tree never shrinks in version 1.
- Why: a grow costs about 600 B per doubling; a rebuild at each doubling costs 132 MB at 65,537 members and
  278 MB at 131,073 (computed in spec 0.2). The renumbering is to be checked in the formal model before the
  byte freeze; a rebuild at a higher depth stays valid as the fallback.

### Amendment 13, 2026-11-27: clock rules
- Agreed: 2026-11-27. Rule ids: 0, 4, 6, 6.1. Closes the clock tick values of still-open item 8 of section 14.
- Was: KTK takes time as an input and has no clock of its own (0), with no bound on how far an entry's time may
  run ahead; the clock period had no values (Amendment 8: a guess); a running digest each hour (6.1), with no
  fixed window times.
- Now: a member holds, rather than applies, an entry whose time is more than D = 3 hours (guess) after its own
  corrected clock; a member's period never goes back; a keeper never signs a lower period than one it signed
  before. Version 1 has no period correction: its entry type is reserved and refused. The clock period is one of
  300, 900 or 3,600 seconds, any other value refused; a later version may widen the set, never narrow it; the
  Kryfo profile's default is 900 seconds (guess). Digest windows are UTC days, a running digest ends on a whole
  UTC hour, and a digest whose window times break that is refused.
- Why: without a bound, a wrong clock could push periods far ahead, and periods never go back (Amendment 8).
  Each allowed period divides 3 hours and a day, so the missed-epoch list's 3-hour rhythm falls on period
  boundaries, and whole-hour windows keep that rhythm after a digest the keeper missed.

### Amendment 14, 2026-11-27: the notice key, signed by the owner and carried by the keeper
- Agreed: 2026-11-27. Rule ids: 3, 11.
- Was: the owner signs the genesis, rotations, term starts, voter sets, admin grants and revocations, voids and
  keeper lost reports (3).
- Now: the owner may also sign a notice key certificate for an official community (profile): a post with a second
  signature by that key shows as a security notice. The keeper carries the certificate as the body of a clear
  entry of its own term, in the range of types a device may skip, so the owner key needs no chain position of
  its own. A certificate signed by an earlier owner key stops counting at the next rotation. Where these entries
  sit in an official community without a keeper stays with still-open item 5.
- Why: FK-1 has no rule for an owner-signed entry with a position of its own. A notice key changes no key, role
  or member, so a device that does not use it skips the entry instead of stopping.

### Amendment 15, 2026-11-27: no rotating storage tags in version 1
- Agreed: 2026-11-27. Rule ids: MD-3 (11.3). Closes still-open item 3 of section 14.
- Now: version 1 keeps stable stream ids, as MD-3 recommends. Spec 0.2 keeps the bytes of rotating tags as an
  option that is not in force, with its labels reserved.
- Why: as worked out in MD-3, rotating tags help against a copied database, little against the live relay, and
  cost catch-up and cursors.

### Amendment 16, 2026-11-27: a quorum start still counts after a newer rotation
- Agreed: 2026-11-27. Rule ids: TK-1 (8.4), FK-0 (d) (8.5), OW-3 (4.3), RL-6 (8.8).
- Was: TK-1 says every owner rotation clears the grants to vote, so that after a rotation no takeover is
  possible until the owner signs a fresh term start; FK-0 (d) forbids an owner rotation between a quorum
  start's parent owner start and the start itself. The two read differently once a newer rotation is held.
- Now: validity is a function of chain positions only, never of what a device held when a start was signed or
  when it arrived. A rotation k stops new grants under the old key: an owner start signed by O_k-1 after rotation
  k's void position is void (OW-3), and with it its voter set and every quorum start that rests on it. A voter set
  from an owner start at or before the void position stands. A quorum start from it, at the same rotation count
  as its parent (FK-0 (d), read by position), stays valid after rotation k is held, and counts until a start at
  rotation count k outranks it (5.2 point 4). A keeper lost report on such a start is checked under the owner key
  of the start's rotation count, not under the newest owner key. Relays take the same reading (RL-6).
- Why: refusing quorum starts below the newest rotation count would roll a running takeover back to its base the
  moment the rotation lands, and give the old, possibly stolen, term key its writes back until the owner's next
  start. Read by position, the rule is the same on every device whatever it holds, and the owner still ends such
  a term with its first start at the new count.

### Amendment 17, 2026-11-27: two starts at one term, by kind; an owner start outranks a quorum start
- Agreed: 2026-11-27. Rule ids: FK-0, FK-1 (8.5), CH-3 (5.3), FK-8, FK-10 (8.7), TK-3, TK-8 (8.4), RL-6, RL-7
  (8.8).
- Was: FK-1 step 3 treats any two valid starts at one term alike: none of them counts, and the state is the
  longest common prefix of their bases. 8.5 lists "the owner and a quorum at the same moment" among the cases,
  FK-0 says replaced voters lose only to a newer term the owner started, 5.3 lets a second start at the same term
  move the settled line back to its base, and FK-8 counts any two starts at one term as fork evidence.
- Now: at one (rotations, term), an owner start outranks every quorum start.
  1. One valid owner start: it is the term's start, whatever quorum starts exist at that term. Those quorum
     starts are outranked and do not count; entries written in their term are repaired like voided entries
     (8.6).
  2. Two or more valid owner starts: none counts, and the state is the longest common prefix of the owner starts'
     bases (FK-1 step 3). Quorum starts at that term stay outranked.
  3. No owner start and two or more valid quorum starts: none counts, and the state is the longest common prefix
     of their bases (FK-1 step 3).
  The rank applies only among the starts of the term that FK-1 step 1 picks. A higher term with a valid start
  still wins (5.2 point 4), and finality (FK-3) is unchanged.
  Per kind, without a fault: two quorum starts at one term need a voter that signed two votes for that term
  (TK-2, TK-4); two owner starts need the owner key to sign twice. An owner start and a quorum start at one term
  are not a fault: they are settled by point 1. Such a pair is not fork evidence (FK-8): it does not stop sending
  (FK-10) and is not a trigger to vote (TK-3). Evidence of two starts at one term is two owner starts or two
  quorum starts. Relays accept both kinds (RL-6) and keep and serve both starts (RL-7), so every member sees the
  owner start; once a relay holds it, it refuses control writes under an outranked start's write key, as under an
  old term's (TK-8). In 5.3, the settled line moves back through a second start of the same kind at the same term,
  or through an owner start at the term of a quorum start (the term then follows the owner start's base).
- Why: the owner and a quorum signing at one term happens with no fault, as 8.5 says, and as a dispute it left
  the community with no start in force until the owner signed again. The owner can already end a quorum's term by
  a higher term with a lower base, so winning at the same term gives it no new power and ends most disputes at
  once.

### Amendment 18, 2026-11-27: after a split vote only the owner recovers
- Agreed: 2026-11-27. Rule ids: TK-4, TK-6 (8.4), FK-0 (a) (8.5).
- Was: TK-4 says a voter that would vote for another candidate or base waits for the next term number; TK-6 says
  that if votes split and no candidate reaches the quorum, proposals move to the next term number after another
  succession step, so liveness costs a term number, never safety.
- Now: there is no retry round. A quorum start claims only the term right after its base's term (FK-0 (a)), and a
  voter signs at most one vote per term (TK-4), so once the votes for a term have split, no quorum start can be
  made from that base term. The community then waits for the owner: an owner start (any term up to 1,000 above
  its base, with a fresh voter set) ends the wait. Until then members read, and sending follows the freshness
  gate (AO-7). A split costs liveness until the owner acts, never safety. The vote wait of TK-6 is there to make
  splits rare.
- Why: no valid start exists at the split term, so a proposal for the next term number has no base in it and
  could never be valid. A retry round would need quorum starts that claim a later term than base + 1, and FK-0 (a)
  forbids that on purpose: it keeps voters the owner has replaced from claiming a high term.

### Amendment 19, 2026-11-27: relay silence and a cut admin channel
- Agreed: 2026-11-27. Rule ids: TK-3 (8.4), the false takeover paragraph after TK-9 (8.4), 9.
- Was: TK-3 says relay silence alone never counts, so a relay that withholds heartbeats cannot provoke a takeover.
  The paragraph after TK-9 describes a false takeover as one "where the admin channel is cut off from an honest
  keeper that keeps working".
- Now: relay silence alone never counts only as long as the admin channel does not run through the relays the
  voter reads. Where it does, one relay that both withholds the keeper's entries and heartbeats and drops its
  admin traffic can make a working keeper look silent for T; the false takeover repair stays the backstop. A
  false takeover needs both: the admin channel to an honest keeper cut, and the relays the voters read
  withholding the keeper's entries and heartbeats (or silent) for T. A cut admin channel alone gives no takeover
  while a voter still sees the keeper on a relay. The repair is unchanged: the old keeper sees the new start,
  stops writing, hands its pending requests to the new keeper, and its entries after the base are repaired like a
  fork (8.6).
- Why: TK-3 assumed two independent paths without saying so, and the false takeover paragraph described a
  takeover from a cut admin channel alone, which TK-3 itself forbids while the keeper still writes to relays.

### Amendment 20, 2026-11-28: no start rests on an outranked term
- Agreed: 2026-11-28. Rule ids: FK-0, FK-1, FK-3 (8.5), CH-3 (5.3), TK-8 (8.4), RL-6 (8.8).
- Was: by Amendment 17 an owner start outranks every quorum start at its (rotations, term), and a higher term with
  a valid start still wins (5.2 point 4). Read together, a start of a higher term may rest on the outranked quorum
  start or on an entry of its term: voters that never saw the owner start, or were kept from it by a relay, can
  sign a quorum start at the next term on that chain, and it outranks the owner start one term later.
- Now: a term that lost to an owner start is dead. A term start, owner or quorum, is valid only if the start of its
  base's term counts at that term: its base is neither an outranked quorum start nor an entry of an outranked
  quorum start's term. Every start that rests on a dead term is invalid, at any higher term, and so is every start
  that rests on such a start. The test uses positions and held objects only: the start of the base's term is a
  quorum start, and a valid owner start is held at the same (rotations, term). If that owner start is later voided
  by a rotation's void position (OW-3), the quorum start's term counts again, and so do the starts that rest on it.
  A higher term with a valid start still wins (5.2 point 4); a start that rests on a dead term is not a valid
  start. In 5.3 and FK-3: an owner start at the term of a quorum start also undoes every start that rests on that
  quorum start's term, so the settled line can move back across several terms, to the owner start's base. It still
  moves back only through an owner or quorum start. Relays apply the same test (RL-6) and refuse control writes
  under the write key of a start that rests on a dead term, as under an outranked start's (TK-8).
- Why: without it, Amendment 17's "the owner wins at its term" holds for one term only. With it, the owner start
  settles the race at its term for good, at the cost of one test in FK-0 that a relay applies as a member does.

### Amendment 21, 2026-11-28: an owner-signed lost report is voided at the quorum start's position
- Agreed: 2026-11-28. Rule ids: OW-3 (4.3), TK-3 (8.4), FK-0 (8.5), RL-6 (8.8).
- Was: TK-3 lets a keeper lost report signed by the owner key trigger a takeover, and OW-3 voids what the previous
  owner key signed from a rotation's void position. Neither says at which position a report carried in a quorum
  start sits. Amendment 16 checks the report under the owner key of the start's rotation count and leaves that
  open.
- Now: a lost report signed by O_r, with r the quorum start's rotation count, sits at the quorum start's own
  position. It is void when that position is at or after the void position of rotation r+1, whatever the start's
  base, and the start then has no trigger proof and is not valid. A report signed by the admin key that runs the
  lost keeper is never voided by a rotation. The owner publishes a rotation together with an owner start at the new
  rotation count. The owner's tooling warns before it publishes a rotation whose void position voids a held quorum
  start whose only report is owner-signed, and when the owner's device lags behind the head the other admins hold,
  since it then cannot see which starts the void position reaches.
- Why: after a theft of O_r, the thief can sign lost reports that make voters depose an honest keeper. Voided at the
  start's own position, every such start at or after the void position fails, whatever base its candidate picks.
  Voiding at the base's position would let a start on an old base stand although its report may postdate the
  theft, and comparing the report's time with the rotation's would use clocks, which Amendment 16 rules out. The
  honest case it can hurt: an owner whose device lags rotates with a void position at or below a quorum start that
  rests on the owner's own report. That start falls, and the lost keeper's term key, possibly stolen with the
  device, can write again until an owner start at the new count arrives. Publishing that start with the rotation
  closes the gap, and the warning makes the case rare.

### Amendment 22, 2026-11-28: the dead-term test applies at the newest rotation count held
- Agreed: 2026-11-28. Rule ids: FK-0, FK-1, FK-3 (8.5), OW-3 (4.3), RL-6 (8.8).
- Was: by Amendment 20 a quorum start outranked by a valid owner start at its (rotations, term) makes its term
  dead, and a start is valid only if the start of its base's term "counts at that term". A rotation's void
  position (OW-3) voids only owner-signed objects at or after it, so the owner key O_r that rotation r+1 retires
  can still sign a valid owner start below the void position. Backdated to the term of a quorum start at count
  r, such a start makes that term dead, and with it every start that rests on it, the owner's own start at count
  r+1 included. And "counts at that term" reads wider than the test after it: under Amendment 17 cases 2 and 3
  no start counts, so a disputed term would read as dead too.
- Now: the dead-term test of Amendment 20 applies to a quorum start at rotation count r only while no rotation
  r+1 is held, so only at the newest rotation count held. Once rotation r+1 is held, the terms at count r rank
  as before Amendment 20: an owner start at count r still outranks a quorum start at its own (rotations, term)
  (Amendment 17), but no start that rests on that quorum start or an entry of its term is invalid for it. The
  owner start at count r+1, which the owner publishes with the rotation (Amendment 21), outranks every start at
  count r by position. In Amendment 20, "valid only if the start of its base's term counts at that term" reads
  "valid only if the start of its base's term is not outranked at that term": its base is neither a quorum
  start outranked by a valid owner start at the same (rotations, term) nor an entry of such a start's term. A
  term with two owner starts, or with two quorum starts and no owner start (Amendment 17 cases 2 and 3), is
  disputed, not dead. Relays apply the same test (RL-6).
- Why: without it a thief of O_r, the very key the rotation retires, can undo everything since a takeover with
  one backdated owner start, and only a new count r+1 start below the takeover gets the owner back. With it, a
  rotation ends what O_r can do to the chain. The cost is the window of Amendment 16 (rotation r+1 held, no
  start at count r+1 yet): the test is off at count r there, so a start that colluding voters put on a term the
  owner outranked counts again until the count r+1 start arrives, and the revival clause of Amendment 20 has
  no effect once the rotation is held. Publishing the rotation together with the count r+1 start keeps that
  window short.

### Amendment 23, 2026-11-28: a rotation's void position is at or below the newest start of the old count
- Agreed: 2026-11-28. Rule ids: OW-3 (4.3), FK-0 (8.5), RL-6 (8.8).
- Was: OW-3 lets the owner put the void position of rotation k anywhere. By Amendment 16 an owner start that
  O_k-1 signs below that position stays valid by position, and by Amendment 22 no term at count k-1 is dead once
  rotation k is held. So in the window of Amendment 16 (rotation k held, no start at count k yet), with the void
  position above the newest start at count k-1, the retired key O_k-1 can sign an owner start at that start's
  (rotations, term) on a base of its choice. It outranks a quorum start there (Amendment 17) and takes the chain,
  and a descriptor on it that carries rotation k orders after the honest one and takes the door keys, until a
  descriptor on a start at count k arrives. Nothing bounds that window, and the honest keeper cannot win the
  descriptor back by its sequence.
- Now: the owner's tooling puts the void position of rotation k at or below the position of the newest start at
  rotation count k-1 that the owner's device holds, whatever its kind. An owner start that O_k-1 signs at that
  start's term or above is then void, on the chain and in every descriptor that carries rotation k, and one
  below it sits at a lower term than a start that counts and outranks nothing that decides the head. The tooling
  warns when this void position voids one of the owner's own owner starts, a quorum start whose only lost report
  is owner-signed (Amendment 21), or a grant O_k-1 made at or after it. A voided start takes its term with it:
  every entry of that term and of the terms that rest on it is repaired (8.6), so the owner start at count k,
  published with the rotation (Amendment 21), rests at or below the base of the voided start, and the requests
  of the voided terms are restated after it (FK-5). The rule is for the owner's tooling only: members and relays
  check nothing new, and a rotation with a later void position stays valid.
- Why: the thief of O_k-1 is the one a rotation is for. With the void position at the newest start of the old
  count, every owner start the retired key can still sign is below a start that counts on every device that
  holds the rotation, so the rotation ends what O_k-1 can do to the chain and to the descriptor at once, not when
  the start at count k lands. The cost: when the newest start of the old count is the owner's own, or a quorum
  start that rests on the owner's own report, it falls, and with it the entries written since it, which are
  repaired as after any void (8.6); every other object O_k-1 signed at or after the void position (OW-3) falls
  too, and the owner signs the grants among them again under O_k. A void position one past that start would
  keep the term, but leave the retired key a twin of the owner start at its term, which disputes the term on
  the chain and takes the descriptor by its sequence until the start at count k arrives. A rule in the
  descriptor's order that would hold whatever void position the owner picks is not taken: it would also hold
  back an honest start at count k-1 posted after the rotation. A device that lags may not hold the newest start
  of the old count; the warning of Amendment 21 for a device behind the head covers that case.

### Amendment 24, 2026-11-29: owner transfer
- Agreed: 2026-11-29. Rule ids: 3, 4, OW-1 to OW-4 (4.1 to 4.4), 5.1, 5.2 point 4, CH-1 (5.3), AO-2 (8.3), FK-0,
  FK-1, FK-3 (8.5), FK-8, FK-10 (8.7), TK-1 (8.4), RL-6, RL-7 (8.8).
- Was: the owner is whoever holds the chain seed S (4.4). Handing a community over means handing over S, and the
  old owner, who still holds it, can reveal the next owner key at any time; 5.2 point 4 lets a chain with more
  owner rotations win, and the old seed can always make more. 3 lists no transfer.
- Now:
  1. Owner steps. An owner step is a rotation (4.3) or a transfer. The owner rotation count in the entry counts
     steps, at most 64 in a community's life; a transfer at count 64 is refused. The owner key of count r is O_0 at
     r = 0, the key a rotation at r reveals, or the new owner key a transfer at r names. Every rule that names the
     owner key of a rotation count or the next rotation reads it for owner steps.
  2. A transfer at count n reveals the next committed key O_n of the chain in force, with its commitment checked as
     for a rotation, and is signed by O_n, which comes from the recovery file. It names a new owner key O'_0, a new
     chain head c'_1, a new salt and the head the hand-over rests on; objects O(n-1) signs after that head are void
     (OW-3). O_n signs nothing else and is the owner key of no count.
  3. The new owner draws O'_0 and a fresh seed S' on its own device and derives its chain as 4.1 and 4.2 do, with the
     new salt and O'_0 in the HKDF salt. S' is a lifetime secret of the new owner (OW-4). Rotations after a transfer
     reveal the new chain's keys in order; the old chain's next commitment never matches again.
  4. A transfer counts only together with its pin: a valid owner start at its count, signed by O'_0, that names the
     transfer as its pinned step and rests on the head the transfer names. The pin travels with the transfer. The
     head is at the count below and, unless the transfer is at count 1, in a term above 0. A device that holds the
     head counts the pin at once; until it does, the count below runs as for any gap (5.2 point 2).
  5. The owner line. In 5.2 point 4, CH-1 and FK-1 step 1, "more owner rotations win" is replaced: every device and
     relay reads the steps it holds as one line from the genesis. At each count, on the line's step below: versions
     of one rotation are that rotation (4.3); one transfer with its pin and no other step is that transfer; a
     transfer and any other step is an owner dispute. Steps above count only on the line. FK-1 step 1 takes the
     highest (rotations, term) start on the line. In 4.3, a transfer is compared by entry id, and a rotation and a
     transfer are never the same step.
  6. Owner dispute. The community is frozen for good: no term start counts, at any count; members keep the keys
     they hold, read, and do not send (FK-10). Kryfo shows "This community is paused. You can still read messages."
     Two steps of a dispute are fork evidence (FK-8), the one kind that finality (FK-3) does not settle.
  7. Voids. A transfer's void position is one past the head it names. Amendment 23's placement stays for rotations:
     with the pin in hand for an honest hand-over (point 4), the old owner's term up to the hand-over is kept.
  8. TK-1: every owner step clears the grants to vote; the pin names the new voter set. 3: the owner may sign a
     transfer. Takeover still never uses any owner chain key (4.4), and no quorum can sign a transfer.
  9. Relays (RL-6) take the same readings, refuse a transfer without its pin, refuse control writes under starts off
     the line and, after an owner dispute, under every start of the community, and keep and serve the two steps of
     a dispute (RL-7). The descriptor's steps are self-delimited and its cap is 65,536 B.
  10. Where S lives (OW-4, AO-2). Communities keep S only in the recovery file. Groups of up to 1,000 members also
     keep S on the owner's phone, in the encrypted database and never in backups, so a leaving owner can always hand
     over. In such a group OW-4's "exported once and wiped" and AO-2's "never the owner chain seed" do not apply to
     that phone, as the owner key may already sit on the keeper below 1,000 members.
- Why: with S handed over, an old owner can take a community back at any time. A transfer that consumes the next
  committed key cannot be made from the live owner key alone, so in a community, where S lives only in the recovery
  file, a stolen owner key cannot give it away (in a group S also sits on the owner's phone, point 10). The
  pin makes the new owner consent and closes the window that Amendments 16, 22 and 23 deal with. The owner line
  keeps the state a function of held objects only while ending what the old seed can win. No rank between a transfer
  and another step at its count is safe: the old seed can sign a transfer at any count it already rotated, and a
  rank that let it win would hand it any community back. Two steps made by one seed cannot be told apart from signed
  objects, so they freeze the community. After a hand-over the old seed can end a community, never take it back.

### Amendment 25, 2026-11-29: what a relay takes, and who signs a heartbeat
- Agreed: 2026-11-29. Rule ids: RL-3, RL-4 (5.4), RL-6, RL-7 (8.8), TK-8 (8.4), AO-7 (8.3), Amendment 24 point 9.
- Was: a relay stores control writes (entries, starts, owner steps, parts, heartbeats, descriptors, door answers)
  only under the relay write key of a start in force (TK-8) and keeps the newest two terms (RL-4). Under that gate a
  member cannot republish an entry a relay lacks (RL-3), and a start that a later step makes count can find its
  base refused. Any keeper-capable admin key may sign a heartbeat (AO-7), and a relay cannot tell those keys from
  other admin keys, since roles are sealed.
- Now:
  1. A relay takes every chain object on its own checks, within the community's budget, whoever sends it:
     entries, starts with their trailers, owner steps, parts, heartbeats, descriptors and fork evidence.
  2. It keeps what a valid start's term key signed in the term in force, the held term below it and every term
     above it at the newest step count. This window replaces RL-4's "newest two terms".
  3. The relay write key of the start in force gates only what a relay cannot check: door answers. TK-8's row
     "relays refuse control writes under the old term's write key" reads "relays take no door answer under the
     old term's write key". Amendment 24 point 9, "refuse control writes under starts off the line and, after an
     owner dispute, under every start of the community", reads "take no door answer under starts off the line
     and, after an owner dispute, under any start".
  4. A heartbeat is signed by the term key, the keeper admin key or a voter key of the start in force, for
     members and relays alike. A heartbeat under a start that is not in force is ignored.
- Why: a relay is a carrier. It can check every chain object from its bytes, so the gate added nothing there and
  broke RL-3 and the keep rule of 6.1. Door answers are sealed, so only the write key tells a relay who may post
  them. By AO-6 the keeper-capable set is the keeper and its voters, so naming them changes no honest heartbeat,
  and members and relays accept the same ones.
