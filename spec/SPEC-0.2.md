# Kryfo Tree Key (KTK): specification 0.2, byte level

Draft 8. Not reviewed, not audited, not frozen. Written from the outline 0.1.3, published beside this text as
[OUTLINE-0.1.3.md](OUTLINE-0.1.3.md) ("the outline"); section and rule ids such as 2.1, SIG-1 or TK-7 point there.
Where this draft changes a rule of the outline, the change is an amendment: Amendments 1 to 25 are in the
outline's section 17 and summarised in section 17 here; Amendments 26 and later are written in section 17 here
only, for the outline's next edit. The byte-level specification keeps the number 0.2 until it is reviewed.

Sizes marked (computed) come from the vector scripts in model/ (vectors.py, vectors-0.3.py, vectors-0.4.py,
vectors-0.5.py); values marked (guess) are starting values a simulation or a beta may change. Test vectors are
listed in section 14 with their source.

License: CC BY 4.0, see [LICENSE-CC-BY-4.0](../LICENSE-CC-BY-4.0). Attribution: "Kryfo Tree Key by GnosiWorks".

### Version history
- Draft 8: the owner transfer (4.3); history links and the repair (8.2); relay answers and the relay freeze;
  Amendments 26 to 48, among them digests across rekeys, the reader capsule (10.8), roles and permissions (7.1),
  the admin channel card and the moderator route (7.1a), admin log pages, disputes and the ban set (10.7), the
  rebuild after a void, and late member keys for groups moved onto a tree (18 O-5); suite 2 drafted, not active
  (2.3a); vectors up to V90, some still to make (14).
- Draft 7: the dead-term test applies only at the newest rotation count held (Amendment 22); vectors V41 to V43.
- Draft 6: no start rests on an outranked term, and the void of an owner-signed lost report (Amendments 20 and
  21); vectors V38 to V40.
- Draft 5: a quorum start still counts after a newer rotation, read by position only (Amendment 16).
- Draft 4: lifting a ban and ending a timeout early, growing the tree, clock rules, the notice key carried by the
  keeper, rotating storage tags not in version 1 (Amendments 11 to 15); vectors V36 and V37.
- Draft 3: period correction and notice key (5.5), mention wraps (8.8), the descriptor (11.2), rotating storage
  tags as an option (11.3); vectors V23a and V32 to V35.
- Draft 2: state sets and the checkpoint (9.2, 9.3), the missed-epoch list and cover wraps (9.4), setting ids
  (7.3), the continuity entry (10.3), the dispute (10.7), rebuild seal parts (10.6); vectors V24 to V31.
- Draft 1: first byte-level draft, vectors V1 to V23.

## 0. Reading this

- Every layout is a table: offset, size in bytes, field, rule. Offsets are from the start of the object.
- "Refuse" means: the object is invalid, is not stored, is not applied, and the error carries a code only (LB-1).
- KTK takes random bytes, time and stored state as inputs (outline 0). Where a field says "random", the caller
  supplies the bytes.
- Fields marked (profile) belong to the Kryfo application profile (outline 11). Another application may fill
  them with its own meaning, but their size and position are fixed in version 1.

### 0.1 Byte choices this draft makes that the outline leaves open
- The header carries the body hash, so a signature over the header alone covers the body (2.2, section 12).
- The genesis header's time is zero, so one genesis body has one entry id (4.1).
- An owner start carries, beside T, the succession step and the vote wait as signed fields, so a simulation can
  change those guesses without a new protocol version; and it pins the newest rotation by entry id (6.1).
- Votes, trigger proofs and the later co-signature sit in a trailer outside the entry id (5.2, Amendment 2).
- A vote's index points into the parent owner start's voter list (5.2).
- The certificate names its term (10.4), so old-term certificates can be voided (TK-8).
- The checkpoint is the daily digest's end head, so the digest's window end ER is the checkpoint's (9.3).
- The checkpoint names the previous checkpoint, so deltas chain, and carries the tree capacity as the tree
  depth, as the rekey header does (9.3).
- A voided checkpoint is not restated; the next keeper writes a fresh one (9.3).
- The dispute entry is itself the authority for the removals it lists, where 7.1 otherwise needs an admin
  request; it carries the claimed key's certificate and lists 1 to 4 removed keys (10.7).
- A line head is the first pseudonym key of a continuity line (7.1).
- Missed-epoch list parts use bucket 0xFD, and a parts root orders parts by group first: wraps, voided
  epoch links, cover wraps, the list (8.3, 8.4).
- The digest header's list length counts list entries, not bytes (9.1).
- Running digests end on a whole UTC hour, and the day of a digest is the UTC day (9.1, 9.4).
- Owner-signed profile objects (period correction, notice key) are carried by the keeper in entries of its own
  term, as admin requests are, so the owner key never needs a chain position of its own (5.5).
- The notice key entry takes a type in the skippable range, 0x80, since it changes no core state (5.5).
- The day's mention seed is the mention seed of the epoch reference in force at 00:00 UTC (8.8).
- The descriptor carries the term start chain back to the newest owner start, so a relay can check a quorum
  start's voter set (11.2), and pads before its signature, as a part does.
- An owner transfer starts as a rotation body does, names the head the hand-over rests on in place of a void
  position (the void is one past it, so a relay or joiner can check the pin without the base entry), then the new
  owner's key, chain head and salt. It carries its pin, the new owner's first start, in its trailer, so the pin
  stays outside the transfer's entry id (4.3).
- A lift names line heads, as a ban does; in a checkpoint delta a lifted line is a ban item of kind 0 (7.1, 9.3).
- A grow is rekey kind 4 with one top part of two wraps, and the digest header carries the tree depth at the
  window end, so a member that skipped a grow can renumber (8.9, 9.1).
- Every wrap of a repair rekey is kind 4 with its hint, the wrap under a fresh child key included, so every item
  of a repair part is 56 B (8.2).
- Top part 0 carries a leaf list, one 35 B item per part, so any part is checked with top part 0 alone (8.4).
- The door work hashes the sealed request under its own label, `door sealed` (10.1).
- A join packet is padded inside its seal to one size class (10.5).
- A digest's kind 2 wraps are the window's fresh nodes under their children with a member at the window end (9.1,
  Amendment 26).
- An empty seat in a cover gets a wrap under a throwaway key, so every cover node has one wrap (9.4, Amendment 27).
- A digest's end ER takes the period of the hour the keeper builds it, never the end head's own (9.1, Amendment
  28).
- The read-auth key pair is the first valid secp256k1 key that HKDF with a counter gives from the read-auth seed
  (8.5).
- The reply tag is the first 16 B of a labelled hash of cid and the reply secret (10.2).
- Wraps tied at one (child, key hint) sort by ciphertext, and voided epoch link items by voided epoch id (8.3, 8.5).

### 0.2 Relation to MLS
KTK is close to partial MLS (RFC 9420 with members holding only part of the tree). The shared ideas, by name:

| MLS | KTK |
| :- | :- |
| ratchet tree | the key tree (8): a binary tree in heap order; the keeper holds every node key, a member holds its path |
| epoch and epoch secret | epoch and its root R (1.5); a rekey starts the next epoch |
| key schedule, exporter | keys from the root (8.5): content, log, mention, room and read-auth keys, each under its own label |
| commit with an update path | path rekey (kind 1): every node on the changed paths gets a fresh key, wrapped under its children (8.2) |
| epoch authenticator | KCV (8.1): a member checks its new root against it |
| transcript hash | the chain: every entry names the one before it (5) |
| welcome | join packet (10.5): HPKE to the joiner's X-Wing key, with its path keys, certificate and the state in force, signed by the keeper |
| external commit | the door (10.1, 10.2): the joiner sends a request, the keeper adds it |
| ciphersuite | one fixed suite (1.2): X-Wing in HPKE, Ed25519, HKDF-SHA256, AES-256-GCM |

Where KTK differs, and why. Size alone is a weak reason: partial MLS would also make joins small. The reasons,
in the order they weigh for us:
- **One writer per term.** Only the keeper writes the chain and the rekeys (6). Admins send it signed requests
  (7.1), so two changes at once are put in order by the keeper, not resolved by the relay or by every device.
  When several members may commit, two commits on one epoch have to be settled, and over slow Tor links such
  races get more likely; in KTK they do not arise in normal running. Terms and votes move the role on (6.1 to
  6.7).
- **Small objects, fixed in size or padded to classes.** Joins and rekeys can travel over Tor, and a relay sees
  the size and timing of every object. KTK objects have a fixed size (a 3,584 B door request, a 294 B
  certificate, a 211 B heartbeat) or are padded to the classes of 8.7, and a member fetches one bucket of a
  rekey (8.3), so sizes say less about who joined, who left and who reads what. A fresh node key is wrapped
  under each child key with AES-256-GCM (52 B, 8.2), not sent with HPKE to each copath node. With a
  post-quantum suite that matters: the X-Wing enc alone is 1,120 B, against 32 B for X25519 (2.3). Public key
  work happens only at the join.
  (profile) In Kryfo a community's relays follow each person's own mode: Private through Tor, Fast straight to
  every community server, Kryfo's or anyone else's; only an onion address needs Tor. No
  community picks its own route.
- **Relays hold no keys and decide neither order nor membership.** Relays store ciphertext and carry the chain.
  Order and membership come from the signed chain, which every device checks. Relays do check what they store
  (RL-6), gate door answers and can withhold. Where the admin channel runs through the relays a voter reads, one
  relay that withholds both can make a working keeper look silent; the false takeover repair is the backstop
  (6.2, Amendment 19).
- **Size, last.** Communities reach 100,000 to 200,000 members. The numbers at 200,000 are in the table below.
  Against plain MLS, whose welcome carries the whole tree, the gap is large; against partial MLS it is smaller,
  mostly the symmetric wraps, and not by itself a reason to leave a standard.
- **Shared history.** With history on, each rekey carries a link back, so a new member reads the community's
  earlier posts from its root (8.5).

At 200,000 members (tree depth 18). KTK figures from this spec and the outline; partial MLS has no settled draft,
so its column gives the shape, not bytes:

| | KTK | partial MLS |
| :- | :- | :- |
| keys a member holds | its path: 19 keys (1.5, 2.4) | its direct path secrets, about log2(n) + 1 = 19, plus whatever part of the public tree it keeps: depends on the draft |
| join, what the joiner downloads | 3.3 KB with history on, 5.8 KB with history off (15) | a welcome with two log-size proofs (outline 7.2); bytes depend on the draft and the suite. Plain MLS: about 72 MB (outline 7.2, computed) |
| one removal | 35 wraps, 1.9 KB raw; a member fetches 0.7 KB median, 2.0 KB in the worst bucket (outline 7.3, measured) | one commit with an update path: at least log2(n) = 18 HPKE ciphertexts, more where the tree has blanks, each with the suite's enc (1,120 B for X-Wing, 2.3); a member decrypts one. What a member downloads depends on the draft |
| who can commit | the keeper of the term only (6) | any member the group's policy allows; two commits on one epoch need a rule to pick one |

What KTK gives up:
- **Members do not commit, and a path rekey alone does not heal.** A path rekey wraps each fresh key under its
  child keys (8.2), so whoever holds a member's path opens it as the member does. A member heals only when it
  gets a fresh leaf key sealed to a fresh public key: today that is a rollover (10.3), which the member asks for
  and the keeper lands with its next rekey, not on demand. A rebuild (10.6) seals to the rebuild key kept since
  the last join or rollover, so it heals a leaked path but not a device whose keys were taken. With history off
  every key ticks each period (1.5), which gives forward secrecy over time, but a tick heals nothing: whoever
  holds a path can tick it too.
- **Shared history reaches back.** A community that turns history on (fixed in the genesis, 4.1) lets a new
  member read earlier posts, by design (8.5). Forward secrecy against later members is given up there.
- **The keeper is a trust point for its term.** It holds every node key and makes every fresh one, so while it
  holds the term it can read every post and could pass keys to someone outside the chain. The chain makes its
  writes visible and fork evidence catches two histories (12), but nothing stops a keeper from reading. A stolen
  keeper reads until a takeover and the rebuild after it (outline TK-8, TK-9).
- **No standard behind it.** MLS has years of published analysis; KTK has its own models and an outside review
  still to come.

## 1. Conventions

### 1.1 Encoding
- Integers are unsigned, big-endian: u8, u16, u32, u64. Ed25519 and X25519 values keep their own little-endian
  encodings (RFC 8032, RFC 7748).
- Every object is a fixed sequence of fields. A variable part always has its length in a field before it. No
  object has optional fields except where a layout names a length or a count that may be zero.
- Text is UTF-8 in Unicode NFC, zero-padded to its fixed size. It must not contain a zero byte before the
  padding, and the padding must be all zero. NFC is checked against Unicode 16.0.0 (UAX #15 with the 16.0.0
  character data) by every implementation that reads text. A relay reads no text in version 1; one that later
  does checks it the same way, with 16.0.0 tables of its own. A later protocol
  version may name a later Unicode version.
- Booleans are one byte, 0 or 1. Reserved bytes and unused flag bits are zero.
- Lists of keys inside one action (bans, lifts, removals) are sorted ascending by bytes, with no repeats. Votes in a
  trailer are sorted by voter index, with no repeats. So one meaning has one encoding.
- A parser refuses any object that breaks one of these rules, has bytes left over, or is shorter than its
  lengths say. There is no "be liberal in what you accept".

### 1.2 Primitives
| name | definition |
| :- | :- |
| H(x) | SHA-256 (FIPS 180-4), 32 B |
| HKDF(ikm, salt, info) | HKDF-SHA256 (RFC 5869), 32 B output unless a layout says otherwise; an empty salt is the RFC's zero-length salt |
| HMAC(k, x) | HMAC-SHA256 (RFC 2104) |
| AEAD | AES-256-GCM, 12 B nonce, 16 B tag. Every KTK AEAD key is used for one plaintext only, so the nonce is 12 zero bytes |
| Sig | Ed25519 (RFC 8032, pure, not Ed25519ph or Ed25519ctx), verified only under 2.1 |
| KEM and HPKE | X-Wing in HPKE base mode, 2.3 |

### 1.3 Labels
`LBL(name)` is the ASCII string `ktk/1 ` followed by `name` and one zero byte. Example: `LBL("entry")` is the 12
bytes `6b746b2f3120656e74727900`. Every hash input, HKDF info, HMAC input and signed message starts with a label
(outline 2). The full list is section 3.

`Sign(key, name, bytes)` signs `LBL(name) || bytes`. Nothing is ever signed without a label.

### 1.4 Small composite fields
| field | size | layout |
| :- | -: | :- |
| kid(pub) | 8 | first 8 B of `H(LBL("key id") || pub)`. A lookup by kid is always confirmed against the full key |
| pos | 14 | rotations u16, term u32, seq u64: a chain position (outline 5.2) |
| head | 46 | pos (14) then the entry id (32) of the entry at that position |
| ER (epoch reference) | 36 | epoch id (32) then period u32. History on: period is always 0. History off: the clock period number `floor(t / P)`, P from the genesis (4.1) |
| cid | 32 | community id, 4.1 |
| role code | 1 | 1 member, 2 poster, 3 moderator, 4 admin, 5 keeper-capable admin. The owner is not a role: it is the owner key of the newest count on the owner line (4.3). With role definitions (Amendment 38, drafted in 7.1) codes 2 to 4 are a seat derived from a key's roles |

Positions are ordered by (rotations, term, seq), as numbers, in that order (outline 5.2 point 4).

### 1.5 Epochs (EP-1)
- An epoch is created only by a rekey header entry (type 0x0A, section 8). Its epoch id is that entry's entry id.
- Before the first rekey of a community there is no epoch. The epoch id field then holds 32 zero bytes, and no
  sealed entry, post or key exists.
- History off: at each clock boundary every key ticks: `k' = H(LBL("tick") || cid || k)`. From period p to period
  p + n, n ticks. The root of epoch E at period p is `R(E, p)`.
- Ticks in one step (2.4, guess): a device moves a member's path (up to 19 keys) at most 2^15 = 32,768 periods
  in one step, about 113 days at P = 300 s, 341 days at 900 s and 3.7 years at 3,600 s; one key (the keeper's own,
  an epoch root kept since its rekey, a listed root) at most 2^20. A rekey, repair or digest whose period is more
  than 2^15 after the member's own is refused with Period (20) before any tick. That refusal is about this device,
  not the entry: the entry stays valid and on the chain, other members take it as usual, and nothing is skipped
  (5.6). The member moves its path forward in steps of at most 2^15 periods, each kept as the tick at a
  clock boundary is, then takes the entry; for a digest it steps no further than the start period, and when the
  window itself is longer than 2^15 periods it replays the window's rekeys (9.4). Why a cap on the step and not
  on the gap: a present member ticks every period, so its gap at a rekey is one period plus at most D/P (5.6),
  and a digest window is one day unless the keeper missed days; but nothing bounds how long a member is away or
  how long a community goes without a rekey, so a returning member's gap is legitimate at any length. Without a
  step cap one signed rekey far ahead could make a device do 19 x 2^20 hashes in one call.
- Period (20) also comes for an entry below the member's own period (5.6), and stepping never helps there.
  (profile, Amendment 41) On Period (20) from member apply, a device steps its path only when the entry's period is
  above its own; an entry below it is not retried: it is reported and the device takes the rebuild path (7.4).
- The display epoch number (u32 in the rekey header) counts rekeys for people to read. It is never an input to
  any key, hash or order.

## 2. Building blocks

### 2.1 Ed25519 under one rule (SIG-1)
A verifier is given a public key A (32 B), a message M (the labelled bytes) and a signature R || S (64 B). It
accepts only if all of these hold, in this order:

1. A and R decode under RFC 8032 section 5.1.3, and their y coordinate, read as the low 255 bits, is below
   p = 2^255 - 19. RFC 8032 already refuses x = 0 with the sign bit set. Otherwise refuse.
2. Neither A nor R is one of the eight points of small order. Their canonical encodings are (hex, computed and
   checked by [8]T = identity in vectors/vectors.py):
   `0100000000000000000000000000000000000000000000000000000000000000` (identity),
   `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (order 2),
   `0000000000000000000000000000000000000000000000000000000000000000`,
   `0000000000000000000000000000000000000000000000000000000000000080` (order 4),
   `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`,
   `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85`,
   `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`,
   `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa` (order 8).
   The six non-canonical encodings of small-order points are already refused by step 1:
   `0100...0080`, `ecff...ffff`, `edff...ff7f`, `edff...ffff`, `eeff...ff7f`, `eeff...ffff` (full values in
   vectors-0.2.json, `ed25519_small_order_noncanonical`).
3. S, read as a 256-bit little-endian integer, is below L = 2^252 + 27742317777372353535851937790883648493.
4. `[S]B = R + [k]A` as group elements, with `k = SHA-512(R || A || M) mod L`, checked without multiplying by
   the cofactor.

At issue: a certificate, grant request, owner start voter list, term key, keeper admin key or owner key that
fails step 1 or 2 is refused. A mixed-order key (a valid point plus a small-order part) passes steps 1 and 2 and
is refused only by step 4 for most messages; that is intended and is in the vectors (14, V14).

This rule is stricter than ZIP 215 and differs from the cofactored rule of RFC 8032 section 5.1.7. A library
that implements either of those is not used as it is. ZIP 215 (Zcash, status Final, retrieved 2026-11-27) accepts
non-canonical A and R (y may be unreduced), keeps S < L, does not refuse small-order points and requires the
cofactored equation `[8][S]B = [8]R + [8][k]A` ("[S]B = R + [k]A MUST NOT be used"); the CCTV README
states that ZIP 215 accepts every CCTV vector. The README of ed25519-speccheck, the vectors of
"Taming the many EdDSAs" (Chalkias, Garillot, Nikolaenko, SSR 2020, ePrint 2020/1244), names
`[8](R + [k]A) = [8][S]B` as the recommended form of the cofactored equation. 2.1 keeps the cofactorless
equation (outline 2.1); with small-order A and R refused, the two differ only for
mixed-order points (V14). Batch verification needs the cofactored equation, so it is not used. Cited from the
ePrint abstract and the speccheck README.

The C2SP CCTV Ed25519 vectors (commit b88c4b20, 914 vectors) and the 12 speccheck vectors now decide disputes
between libraries (outline 2.1). Under 2.1, a CCTV vector is accepted exactly when its flags are a subset of
{low_order_component_A, low_order_component_R}: 43 of 914 (V15). What each library does, run on 2026-11-27:

| verifier | accepted (of 929) | differs from 2.1 on |
| :- | :- | :- |
| a direct implementation of 2.1 in the vector scripts | 45 | reference |
| Go 1.26.9 crypto/ed25519.Verify, as it is | 214 | 169: accepts small-order A or R (every low_order_A or low_order_R vector whose equation holds), and non-canonical A of small-order points (36, 10 of them reencoded_k); refuses every non-canonical R |
| Go: re-encode A and R (filippo.io/edwards25519 SetBytes then Bytes equal), refuse the 8 small-order encodings, then Verify | 45 | none |
| ed25519-dalek 3.0.0 verify | 214 | the same 169 as Go's Verify, vector for vector |
| ed25519-dalek 3.0.0 verify_strict, as it is | 45 | none |
| Rust: re-encode A and R (curve25519-dalek 5.0.0), then verify_strict | 45 | none |

The set is 914 CCTV, the 3 V14 signature cases and the 12 speccheck vectors. No CCTV vector has a non-canonical
encoding (y >= p) of a point that is not small order; those exist only for y in 2..18 (20 encodings, all mixed
order, in vectors/ed25519/ed-inputs.json `keys`). Nobody knows a discrete log for them, so no valid signature can
be made; they are checked as keys at issue: Go's SetBytes and ed25519-dalek's VerifyingKey::from_bytes accept
all 20 (is_weak is false for all), step 1 refuses all 20.

So the wrappers are: Go, re-encode A and R and refuse the 8 small-order encodings before Verify (a list check
on the raw bytes alone would miss the 6 non-canonical small-order encodings, which Go accepts as A); Rust,
verify_strict, plus the re-encode check of each key at issue. The re-encode check of A and R at verify time
changes no answer in this set and stays as the written rule.

### 2.2 Identity without signatures (SIG-2)
- `body hash = H(LBL("body") || body)`, carried in every entry header (5.1).
- `entry id = H(LBL("entry") || header || body)`, the outline's formula, over the 169 B header and the body. The
  signature and the trailer (5.2) are not in it.
- The entry signature is `Sign(signer, "entry sig", header)`. It covers the body through the body hash, so a
  signature can be checked from the 169 B header alone. That is what keeps fork evidence small (section 12).
- Two entries are the same entry when their headers and bodies are equal, their signatures verify, and their
  trailers are valid for that entry type. Signature and trailer bytes may differ (Amendment 2).
- Evidence needs two different headers at one position under one signing key. Since the header holds the body
  hash, a different body is a different header.

### 2.3 The X-Wing suite (XW-1)
| item | value |
| :- | :- |
| HPKE | RFC 9180, mode base (0x00) |
| KEM | MLKEM768-X25519, also called X-Wing, id 0x647a (draft-ietf-hpke-pq-05; X-Wing itself is draft-connolly-cfrg-xwing-kem-11, not an RFC) |
| KDF | HKDF-SHA256, id 0x0001 |
| AEAD | AES-256-GCM, id 0x0002 |
| private key | the 32 B seed. SHAKE256(seed) gives the 64 B ML-KEM-768 seed (d, z), then the 32 B X25519 private key (as filippo.io/hpke v0.4.0 and the hpke-pq draft) |
| public key | 1,216 B: ML-KEM-768 encapsulation key (1,184) then X25519 public key (32) |
| enc | 1,120 B: ML-KEM-768 ciphertext (1,088) then the X25519 ephemeral public key (32) |
| shared secret | `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`, 32 B |
| encapsulation randomness | 64 B: the first 32 B are the ML-KEM message, the last 32 B the X25519 ephemeral private key. Go's crypto/hpke test hook and the Rust `hpke` crate split them the same way; the crate draws all 64 B in one call to the given RNG, so with a fixed RNG its enc and ciphertext are byte-equal to Go's (V20). Encapsulation vectors are still rechecked at every library bump (outline 2.3) |
| all-zero X25519 share | refused on open: an enc whose last 32 B give an all-zero X25519 output is an error. That is every u of small order (0, 1, p - 1, the two order-8 values), their encodings p and p + 1, and all of these with bit 255 set: 14 encodings, refused by Go ("bad X25519 remote ECDH input: low order point"), OpenSSL 3.5.5 and Rust `XWingRejectNonContrib` (`hpke` 0.15.2 or later). The crate's plain `XWing` type accepts all 14 and is never used |
| never used | DeriveKeyPair, PSK and auth modes, the export interface, any second Seal on one context |

Every KTK use of HPKE is one Seal with an empty AAD; the context binding is in the info string:

| use | recipient key | info |
| :- | :- | :- |
| door request | the door key of the day | `LBL("door") || cid || door key id (8) || day u32` |
| join packet, rollover answer | the X-Wing key in the request | `LBL("join packet") || cid || request hash (32)` |
| rebuild seal | the member's rebuild key (its last join or rollover X-Wing key) | `LBL("rebuild") || cid || prev of the rebuild rekey (32) || leaf u32` |
| mention wrap (profile, 8.8) | the member's mention key | `LBL("mention wrap") || cid || mention address (16) || day u32` |
| test vectors only | X25519 classical, KEM 0x0020 | same infos |

Gate (outline 2.3): no format freezes until Go's crypto/hpke and the Rust `hpke` crate give the same bytes for
this suite, both ways, including the all-zero share. Met on 2026-11-27 for these versions (V20): Go 1.26.9
crypto/hpke; Rust `hpke` 0.15.2 `XWingRejectNonContrib` (x-wing 0.1.1, ml-kem 0.3.4, x25519-dalek 3.0.0, aes-gcm
0.11.1, Rust 1.97.0); and two more paths, X-Wing composed from Go's crypto/mlkem, crypto/ecdh, crypto/sha3 and
crypto/hkdf, and X-Wing composed from OpenSSL 3.5.5's ML-KEM-768 and X25519 (an ML-KEM independent of Go's and
RustCrypto's). For one seed and the four infos (V18's and the three of the table above), all four give the same
public key, enc, KEM shared secret and ciphertext; the two composed paths also give the same HPKE key and base
nonce; each opens the 16 random seals of all four; all four refuse the 14 non-contributory shares. The gate is
rerun at every bump of any of these.

### 2.3a Suite 2: X-Wing plus HQC-128 (XW-2, Amendment 34, drafted, not active)

Why: every KEM use in KTK is a seal in this section (door request, join packet, rollover answer, rebuild seal,
mention wrap); everything after a join is symmetric (1.2). A recorded seal is what a future attacker keeps. Suite 1
leans on one lattice KEM plus X25519; suite 2 adds a code-based KEM, so opening a recorded seal needs a break of
ML-KEM and of HQC (and a quantum computer for X25519).

| item | value |
| :- | :- |
| KEM | XW-2: X-Wing (2.3) and HQC-128 (the NIST code-based selection of 2025; pinned to its final FIPS text when published) |
| kem id in descriptors and requests | 0x6b32 (a private value of KTK's own, not an IANA HPKE codepoint) |
| private key | the 32 B seed. `SHAKE256(LBL("xw2 seed") || seed)` gives 64 B: the first 32 B are the X-Wing seed (2.3), the last 32 B the HQC-128 key-generation seed |
| public key | X-Wing public key (1,216 B) then the HQC-128 public key (2,249 B in the current parameter set): 3,465 B |
| enc | X-Wing enc (1,120 B) then the HQC-128 ciphertext (4,433 B in the current parameter set): 5,553 B |
| shared secret | `SHA3-256(ss_XW || ss_H || ct_H || pk_H || LBL("xw2"))`, 32 B, where ss_XW is the X-Wing shared secret (2.3) |
| KDF, AEAD, HPKE mode, infos | as suite 1 (2.3): HKDF-SHA256, AES-256-GCM, base mode, the same info strings |
| refusals | every suite 1 refusal (the all-zero X25519 share), plus an HQC ciphertext of the wrong length; HQC decapsulation is implicit-rejection, so a bad HQC ciphertext gives a wrong secret and the AEAD refuses |

Rules: a community runs one suite at a time, named in its door key descriptor (kem field) and in every request; a
member's request names the suite of the key it carries, and a keeper refuses a request whose suite is not the
community's. A switch from suite 1 to suite 2 is a keeper act at a day boundary: the next door key is suite 2, joins
and rollovers from then on carry suite 2 keys, and each member's next rollover replaces its rebuild key (no forced
rebuild). Relays check only lengths for the kem id (8.x checker tables gain the two sizes).

Cost: a seal grows by about 4.4 KB (a rebuild of a 500-member community by about 2.2 MB); a door key descriptor by
about 2.2 KB a day; a join request by about 2.2 KB. Tree rekeys, wraps, digests and checkpoints do not change.

Gate before suite 2 can be switched on: two independent HQC-128 implementations give the same bytes for one seed
(public key, enc, shared secret), a constant-time review of the one KTK ships, vectors V53 (suite 2 seal, open,
refusals) from the Python model, and the Go checker's length tables. Until a break of ML-KEM is confirmed, only the
spec text and the model exist; no Rust HQC code is written.

### 2.4 Limits at the boundary (LB-1)
Every length below is a hard cap: a parser checks the length field against the cap before it reads or
allocates.

| object | cap |
| :- | -: |
| entry body | 32,768 B |
| entry trailer | 1,024 B |
| one admin request | 8,192 B |
| requests in one requests entry | 64 |
| keys in one ban, lift or remove action | 200 |
| voters in a voter set | 4 |
| owner steps (rotations and transfers) | 64; a transfer at count 64 is refused |
| part (whole event content, before transport encoding) | 65,536 B |
| join packet plaintext | 16,384 B before padding (10.5) |
| state section of a join packet | 8,192 B (guess) |
| post keys in a join packet | 50 |
| door request plaintext | 2,080 B (fits the 3,584 B class with a token) |
| note in a join request | 256 B |
| fork evidence | 2 x 4,096 B |
| descriptor | 65,536 B |
| term starts in a descriptor | 5 (one owner start and at most four quorum starts, 11.2) |
| entitlement in a descriptor | 512 B |
| mention wrap content | 1,280 B (8.8) |
| keeper stream list (relay profile, 11.3) | 4,915 B: at most 300 stream ids |
| outside object signed by an owner key (profile, 11.4) | 65,536 B before the signature (pending) |
| reader capsule | 4,455 B, one size; at most 8 rooms, 8 issuers (guess, looked at again after the beta) and 50 post keys inside (10.8) |
| signal card in an admin channel card | 8,192 B, at least 1 B (7.1a) |
| entries in one admin log page | 8; entries length at most 692 B, reason at most 160 B, text at most 64 B (7.1a point 10, guess) |
| tree depth | 18 (capacity 262,144 leaves); a grow at depth 18 is refused (8.9) |
| ticks in one step | a member's path 2^15 periods, one key 2^20 (1.5, guess); more is Period (20) |
| stored state blob read back | 64 MB on a member, set by the application on a keeper |

Errors carry a code only. Every stored state blob starts with version u8, cid (32), blob type u8, and is refused
when opened for another cid.

### 2.5 Error codes
A refusal carries one of these codes and nothing else (LB-1). Codes are stable within version 1 and carry no
data. Each refusal vector names its code, and an implementation passes it only with that code. For other inputs
accept or refuse must agree, and the code should. The check order is the core's until this text writes it down.

| code | name | meaning |
| -: | :- | :- |
| 1 | Truncated | shorter than its lengths say |
| 2 | Trailing | bytes left over after the last field |
| 3 | Cap | a length or count above its cap (2.4) |
| 4 | Version | unknown version byte |
| 5 | Reserved | a reserved byte or unused flag bit is not zero |
| 6 | Value | a field holds a value its rule does not allow |
| 7 | Text | text that is not zero-padded or holds a zero before the padding |
| 8 | Order | a list that is not sorted ascending or has a repeat |
| 9 | Tag | an unknown trailer tag, a tag twice or out of order |
| 10 | RefusedType | an entry type a version 1 device must refuse |
| 11 | UnknownType | an entry type below 0x80 this version does not know: stop, update needed |
| 12 | Cid | community id does not match |
| 13 | Body | body length or body hash does not match the body |
| 14 | Signature | the signature does not verify under SIG-1 |
| 15 | KeyAtIssue | a key at issue is not canonical or of small order (2.1) |
| 16 | Signer | the signer kid names the wrong key |
| 17 | Position | position not allowed for this type, or not after its prev |
| 18 | Prev | prev does not name the entry it must |
| 19 | Epoch | epoch id is not the epoch in force after prev |
| 20 | Period | period field does not follow the clock rules (5.6, 4.1) |
| 21 | Commitment | owner chain commitment does not match; for an admin channel card, the grant does not carry the card hash its seat needs (7.1a) |
| 22 | Predecessor | predecessor id does not match the held rotation |
| 23 | TermStart | a term start that is not valid by FK-0 |
| 24 | Votes | votes missing, invalid or below a strict majority |
| 25 | Trigger | trigger proof missing, invalid or not allowed for this reason |
| 26 | Trailer | trailer item not allowed on this entry |
| 27 | Padding | padding is not zero or the object is not one size class |
| 28 | Aead | aead open failed |
| 29 | NotHeld | object needs something the caller has not given or the store does not hold |
| 30 | Unsupported | a feature this version does not use (co-signatures) |
| 31 | Evidence | fork evidence that does not show a fork |
| 32 | Blob | state blob for another community, another type or another version |
| 33 | NotNewer | descriptor not newer than the one held |
| 34 | Kcv | the root a member derived does not match the key check value |
| 35 | Kem | the X-Wing decapsulation refused the enc (a non-contributory X25519 share) |

Library codes (profile). The Kryfo library has refusals of its own beside this table,
such as 94 Signed (a keeper sealed entry at a position its term key already signed, 5.6). They are library codes,
not 2.5 codes, and no vector names them.
Library code 95 LiveRoot (profile): `ktk_late_list` found a node that still
holds a root the list would carry (18 O-5 b, fail closed). The keeper sends no list and the join stays a normal
one; the code only lets the app tell this refusal from the keeper's others (the core's own check gives Value 6).

## 3. Labels

Every label is `ktk/1 <name>` and one zero byte (1.3). Inputs follow the label in the order written.

| name | used for | inputs after the label |
| :- | :- | :- |
| `key id` | kid | public key |
| `body` | body hash | body |
| `entry` | entry id | header, body |
| `entry sig` | entry signature | header |
| `entry cosig` | optional second signature (5.2) | header |
| `genesis` | cid | genesis body |
| `owner key` | HKDF info for s_k | k u32 |
| `owner chain` | c_k | O_k, r_k, c_k+1 |
| `owner pq key` | HKDF info for the post-quantum seed q_k, from s_k | none |
| `owner pq` | r_k | ML-DSA-65 public key |
| `vote` | vote signature | 6.4 |
| `hand-off` | hand-off signature | 6.5 |
| `keeper lost` | keeper lost report signature | 6.6 |
| `request` | admin request signature | 7.1 |
| `role line` | line signature in a grant or add role (7.1, role key to line; BYTES DRAFT, not built) | cid, role key, line head, live key |
| `moderator answer` | moderator answer signature (profile, 7.1a) | answer bytes 0 to 144 |
| `admin channel card` | admin channel card signature, and the card hash (profile, 7.1a) | signature: the card's bytes before the signature; hash: the whole card |
| `admin log request` | admin log page request signature (profile, 7.1a point 10; bytes draft) | request bytes 0 to 1,370 |
| `admin log page` | admin log page signature (profile, 7.1a point 10; bytes draft) | page bytes before the signature |
| `log entry` | HKDF info, sealed entry key | cid, pos |
| `content`, `log`, `mention` | HKDF info, epoch keys | ER |
| `room` | HKDF info, room key | room id (16), ER |
| `read-auth` | HKDF info, read-auth seed (profile) | cid |
| `read-auth key` | HKDF info, the read-auth signing key from the seed (profile, 8.5) | counter u8 |
| `root check` | KCV | cid, period u32 |
| `history` | HKDF info, history secret | cid, prev |
| `voided link` | HKDF info, voided epoch link key | cid, voided epoch id |
| `rekey salt` | HKDF info, a rekey's salt S (8.1) | none |
| `fresh key` | HKDF info, a node's key from the keeper's draw (keeper only) | cid, kind u8, prev, node u32, op |
| `rekey op` | op, what a fresh key is bound to (keeper only) | depth u8, taken leaves (bit map), removed count u32, removed leaves u32, joined count u32, per joined leaf u32 and its draw (32), period u32, held count u32, per held wrap key its child u32 and the key (32), ascending by child; for kind 2 the held keys are every version a repair wrap goes under (8.2), ascending by child then key, and after them the fresh node count u32 and the fresh nodes u32, ascending (node 1 first); for kind 2 the joined count is 0: a repair's newcomers are shut out, not joined (8.2) |
| `tick` | clock tick | cid, key |
| `wrap` | HKDF info, wrap key | cid, wrap kind u8, context (32), child u32 |
| `key hint` | repair wrap hint | wrapping key |
| `part` | part signature | 8.4 |
| `digest`, `digest id` | digest signature, digest id | 9.1 |
| `digest extra` | HKDF info, digest extras key | cid, ER of the window end |
| `post`, `post sig`, `commit` | post key, post signature, key commitment | 8.6 |
| `certificate hash` | the hash a post names instead of its certificate (8.6) | the certificate (294) |
| `certificate` | certificate signature | 10.4 |
| `join request`, `rollover`, `continuity` | door request signatures, continuity entry | 10.2, 10.3 |
| `door`, `join packet`, `rebuild` | HPKE info | 2.3 |
| `join packet sig` | keeper signature inside the join packet | 10.5 |
| `late list` | HKDF info, late list key LT (profile, 18 O-5 d) | ER of the join packet (36), request hash |
| `late list sig` | `tl` signature by the term key (profile, 18 O-5 d) | the `tl` bytes before the signature |
| `door request` | request hash | the request plaintext without padding |
| `door pow` | proof of work (profile) | cid, door key id, day u32, H(LBL("door sealed") || enc || ciphertext), nonce (10.1) |
| `door sealed` | hash of the sealed request in the door work (profile) | enc, HPKE ciphertext (10.1) |
| `reply` | reply tag (profile, 10.2) | cid, reply secret |
| `stream` | stream ids (profile) | cid, name |
| `stream list` | keeper stream list signature (relay profile, 11.3) | 11.3 |
| `heartbeat`, `descriptor` | signatures | 11.1, 11.2 |
| `set root` | root of a state set (9.2) | set kind u8, item count u32, RFC 6962 tree hash of the items |
| `missed` | HKDF info, missed-epoch list key (9.4) | cid, window start ER, window end ER, end head entry id, part index u16 |
| `stream seed`, `stream tag`, `alias table` | reserved: rotating tags (MD-3, an option not in force, 11.3) | 11.3 |
| `mention key` | mention key commitment (8.8) | mention public key (1,216) |
| `mention address` | daily mention address (profile, 8.8) | cid, day mention seed, Mc |
| `mention wrap` | HPKE info (profile, 8.8) | 2.3 |
| `notice key`, `notice sig` | notice key certificate and the second post signature (profile, 5.5) | 5.5 |
| `period correction` | period correction signature (5.5, reserved) | 5.5 |
| `door key` | door key signature in the descriptor (profile) | cid, day u32, KEM id u16, public key |
| `entitlement` | entitlement signature (Kryfo profile, 11.2) | 11.2 |
| `reader` | HKDF info, reader capsule key KR (10.8) | cid, ER, capsule sequence u32 |
| `reader capsule` | reader capsule signature (10.8) | bytes 0 to 4,390 of the capsule |
| `local ban` | HMAC, the app's local ban record (profile, 10.8); not the ban set's record of 7.1 | cid |
| `discover listing` | Discover listing signature by the owner key O(r) (Kryfo profile, 11.4) | the listing's bytes before the signature |
| `discover withdraw` | Discover withdraw signature by the owner key O(r) (Kryfo profile, 11.4) | the withdraw's bytes before the signature |

A transfer's new chain uses `owner key`, `owner pq key`, `owner pq` and `owner chain` as they are (4.3).

## 4. Community identity and the owner chain

### 4.1 Genesis (entry type 0x01, clear)
Body, 115 B:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 32 | owner key O_0 | Ed25519, checked at issue (2.1) |
| 32 | 32 | owner chain head c_1 | never zero (OW-2) |
| 64 | 16 | genesis salt | random |
| 80 | 1 | community type | 1 private tree, 2 public, 3 official |
| 81 | 1 | protocol version | 1 |
| 82 | 1 | history mode | 0 off, 1 on; fixed for life |
| 83 | 2 | clock period P, seconds | history off: 300, 900 or 3,600 (5, 15 or 60 minutes), fixed for life (Amendments 8 and 13); history on: 0. Any other value is refused |
| 85 | 30 | reserved | zero |

`cid = H(LBL("genesis") || genesis body)`. P is in the genesis and not a setting because a later P would make
period numbers in every ER go backwards; setting id 0x0005 stays reserved (7.3). With history on the field is
zero. The genesis header (5.1) has cid, rotations, term, seq, prev, time,
epoch id and period all zero, and signer kid(O_0). So one genesis body gives exactly one genesis entry id; the
owner cannot make a second version by changing a time.

The set of periods is fixed (Amendment 13). Each value divides 3 hours and a day, as 9.1 and 9.4 need. A later
version may widen the set, and older devices then refuse the new communities; it never narrows. The Kryfo
profile creates history-off communities with P = 900 s (guess), until a simulation measures the cost of ticks
against how long a removed member keeps a key.

### 4.2 Owner chain and rotation k (entry type 0x02, clear)
The pinned chain with the post-quantum reserve (outline 4.1 to 4.4, with r_k taken; Amendment 5):
- `s_k = HKDF(ikm = S, salt = genesis salt || O_0, info = LBL("owner key") || u32 k)`, k = 1..64, used as the
  RFC 8032 seed of O_k (OW-1).
- `q_k = HKDF(ikm = s_k, salt = empty, info = LBL("owner pq key"))`, the 32 B seed ξ of an ML-DSA-65 key pair:
  `(pk_k, sk_k) = ML-DSA.KeyGen_internal(q_k)` (FIPS 204, Algorithm 6). `r_k = H(LBL("owner pq") || pk_k)`,
  with pk_k the 1,952 B public key (FIPS 204, Table 2).
- `c_65 = 32 zero bytes`; `c_k = H(LBL("owner chain") || O_k || r_k || c_k+1)` for k = 64 down to 1.
- In version 1 the ML-DSA key signs nothing. Its hash is pinned so that a later version can require a
  post-quantum signature on every rotation without a new genesis. Like s_k, q_k and the ML-DSA private key
  exist only in the process that makes or restores the chain (OW-4); pk_k is needed there only to compute r_k.

FIPS 204 facts used here, read in the standard's text (FIPS 204; the date 2024-08-13 is from NIST's landing
page): section 5.1 and
Algorithm 1 draw a 256-bit (32-byte) seed ξ and call ML-DSA.KeyGen_internal (Algorithm 6); section 6.1 says
KeyGen_internal "takes a 32-byte random seed as input" and expands it with SHAKE256 together with single-byte
encodings of k and ℓ; Table 2 gives ML-DSA-65 sizes of 4,032 B (private key), 1,952 B (public key) and
3,309 B (signature); section 4, beside Table 2, allows storing "only the 32-byte seed ξ" in place of the
private key. KTK departs from FIPS 204 in one point, on purpose: section 3.6.1 says ξ "shall be a fresh (i.e., not
previously used) random value generated using an approved RBG", and section 6 says the internal key generation
interface should not be offered to applications outside testing. KTK feeds an HKDF output to KeyGen_internal so
that the key can be derived again from S. The key is a FIPS 204 key by its bytes, not by an approved key
generation. Three implementations give the same 64 public keys from the same q_k (V3).

Creating a genesis needs the 64 public keys pk_k only to compute r_k; an implementation that has no ML-DSA key
generation takes them from one that has, and checks all 64 against V3 first. No placeholder r_k is allowed: a
restore from S recomputes every r_k and c_k, and the cid hashes c_1, so a wrong pk_k stays in the genesis for good.
(profile) The Kryfo library's genesis call
takes the O_0 seed, S, the salt, the type, history, P and the 64 public keys, computes r_k and c_k itself, and checks
the genesis it made before handing it out (V5 byte for byte). The ML-DSA crate is RustCrypto ml-dsa 0.1.2,
used only at creation and restore.
(profile) The owner's ML-DSA-65 keys come from S inside the library, so the app holds no ML-DSA code and
passes no public keys it made itself. The call `ktk_owner_pq_keys` takes S (32), the genesis salt (16) and the O_0
public key (32), derives q_k as above for k = 1 to 64 and runs KeyGen_internal(q_k) (ml-dsa SigningKey::from_seed);
only the public halves leave the call. Out: pk_1 to pk_64 as one field of 64 x 1,952 = 124,928 B, which is the last
input field of the genesis call as it is, and r_1 to r_64 as one field of 64 x 32 = 2,048 B, which is the input of
`ktk_owner_chain`. At creation the app calls `ktk_owner_pq_keys`, then `ktk_genesis` (unchanged); a restore from S
feeds the r field to `ktk_owner_chain`. The crate is pinned at ml-dsa =0.1.2 with default features off and only
`alloc` (the expanded signing key, about 50 KB, is boxed off the stack) and `zeroize` (the signing key is wiped on
drop); it is optional in the core behind the feature `owner-pq` and turned on by the ffi crate. Checked: all 64 V3
public keys byte-equal from q_k, and from the V2 seeds alone the 64 public keys, c_1 of V2 and V5 (wire, cid, entry
id) byte for byte through the genesis call.

Alternatives considered and not taken, in one line each: the pinned chain with a zero reserve (zero bytes cannot later
commit to a post-quantum key), the pinned chain without the reserve (no post-quantum room, for a saving of
32 B per rotation), and a one-step "next owner" commitment (a revealed owner key could fork the chain).

Rotation body, 140 B:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 32 | revealed owner key O_k | must match the commitment |
| 32 | 32 | r_k | |
| 64 | 32 | next commitment c_k+1 | zero for the last key of a chain, O_64 of the genesis chain; after a transfer the count stops at 64 first (4.3) |
| 96 | 4 | void term | with the void seq: the position (k-1, term, seq) from which objects signed by O_k-1 are void (OW-3; Amendment 3) |
| 100 | 8 | void seq | |
| 108 | 32 | predecessor id | entry id of rotation k-1, or of the genesis for k = 1 (2.2) |

Rotation header: type 0x02, cid, rotations = k, term 0, seq 0, prev = the predecessor id (must equal the body
field), time = the signer's time, epoch id and period zero, signer kid(O_k).

Accepted only if: the header and body rules hold; `H(LBL("owner chain") || O_k || r_k || c_k+1) = c_k`; the
predecessor id matches the held step k-1 (or genesis); the signature verifies under O_k; k is the count of the
step and is at most 64 (4.3); after a transfer the commitment in force is the new chain's (4.3).
Two versions of the newest rotation are handled by OW-3 (the later void position counts until pinned). The owner
publishes a rotation together with an owner start at the new count, and its void position also voids owner-signed
keeper lost reports in quorum starts (6.6, Amendment 21). The owner's tooling puts the void position of rotation k
at or below the position of the newest start at count k-1 the owner's device holds, whatever its kind, and warns
when that voids one of the owner's own owner starts, a quorum start whose only report is owner-signed, or a grant
O_k-1 made at or after it (7.1). A voided start takes its term with it: the entries of that term and of the terms
that rest on it are repaired (outline 8.6), so the owner start at count k rests at or below the voided start's
base, and the requests of those terms are restated after it (FK-5) (Amendment 23). A rotation with a later void position is still
valid: the rule is the tooling's, members and relays check nothing new.

A rotation entry is 375 B; 64 rotations add 24,000 B to a descriptor (computed). Creation needs one more
dependency than the rest of KTK, an ML-DSA-65 key generator that takes a 32 B seed; nothing else in version 1
uses it.

### 4.3 Owner transfer (entry type 0x08, clear; Amendment 24)
An owner step is a rotation (4.2) or a transfer. The rotations field of a header counts steps, at most 64 in a
community's life. The owner key of count r, O(r), is O_0 at r = 0, the key a rotation at r reveals, or the new
owner key a transfer at r names. The key a transfer reveals is the owner key of no count and signs nothing but
that transfer.

New chain. The new owner's device draws O'_0 at random, then S' (32 B) and the new salt (16 B):
`s'_j = HKDF(ikm = S', salt = new salt || O'_0, info = LBL("owner key") || u32 j)`, j = 1..64, and q'_j, r'_j,
c'_65 = 32 zero bytes and c'_j as 4.2 gives them. S' lives as S does (OW-4), in the new owner's recovery file,
which names the cid and the transfer's count; its check derives c'_1 and compares it with the transfer's. The
chain in force is that of the newest transfer on the line, or the genesis chain. A rotation at count n + j after a
transfer at count n reveals O'_j and is checked against c'_j (c'_1 from the transfer, then each rotation's next
commitment). The index j restarts at each transfer; the count still stops at 64.

Transfer body, 254 B:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 32 | revealed key O_n | must match the commitment in force |
| 32 | 32 | r_n | |
| 64 | 32 | next commitment of the old chain | used only to check c_n; never zero, since n is at most 63 |
| 96 | 46 | base head | pos and entry id of the entry the pin rests on; its rotations are n-1. Objects signed by O(n-1) at a position after it are void (OW-3): the void position is (n-1, its term, its seq + 1) |
| 142 | 32 | predecessor id | entry id of the step at count n-1, or of the genesis for n = 1 |
| 174 | 32 | new owner key O'_0 | checked at issue (2.1); not equal to O_n or O(n-1) |
| 206 | 32 | new chain head c'_1 | never zero |
| 238 | 16 | new chain salt | random |

Header: type 0x08, cid, rotations = n, term 0, seq 0, prev = the predecessor id (must equal the body field),
time = the signer's time, epoch id and period zero, signer kid(O_n). 489 B on the wire with an empty trailer
(computed).

Accepted only if: the header and body rules hold; n is at most 63; the base head's rotations are n-1, and its term
is above 0 unless n is 1 (only the genesis is a base at term 0); its seq is below 2^64 - 1;
`H(LBL("owner chain") || O_n || r_n || next commitment) = c_n`, the commitment in force on the line's step at count
n-1; the predecessor id matches that step; the signature verifies under O_n; and the transfer carries its pin.

The pin. A valid owner start (6.1) at count n, signed by O'_0, whose pinned step is the transfer's entry id and
whose prev is the base head's entry id. On the control stream it is carried in the transfer's trailer (tag 4, 5.2),
and a transfer without it is refused. A device that holds the base checks that its position is the base head's; one
that does not yet waits, as for any gap (outline 5.2 point 2): the transfer is on the line and its void holds, the
count below runs as before, and the base is fetched. A base held at another position than the transfer names only
means the pin never counts; the transfer is still a step. In a descriptor the transfer has an empty trailer and
is pinned as 11.2 says. Pinning reads the start's signature, prev and pinned field; a later void of that start
(OW-3) does not unpin the transfer. The new owner computes the transfer's entry id from its unsigned bytes and signs
the pin first; the old owner signs the transfer once it holds the pin.

The owner line. Devices and relays read the steps they hold from the genesis up, before any start. At count k they
take the valid steps whose predecessor is the line's step at k-1, versions of one rotation counting as one step:
1. Only versions of one rotation: that rotation, as 4.2 and OW-3 say.
2. One transfer with its pin and no other step: that transfer.
3. A transfer and any other step with a different entry id, a rotation or a second transfer: owner dispute.
Steps above k count only on the line's step k. FK-1 step 1 takes the highest (rotations, term) start on the line; a
start at a count off the line does not count. A rotation and a transfer are never the same step: a transfer is
compared by entry id only.

Owner dispute. The community is frozen for good: no term start counts, at any count, so no entry, rekey, join or
post is accepted from then on. Members keep the keys they hold and read what they can, and do not send (FK-10).
Kryfo shows "This community is paused. You can still read messages." Two steps of the dispute are fork evidence
kind 3 (12); a transfer in it may be without its pin, as a descriptor carries it, and then counts as a step of the
dispute only. Frozen needs only that two such steps are held, whichever two. The core's state of a frozen community is the genesis
alone, with two of its steps as its evidence; a device keeps the two steps of the evidence, the owner line below them (the steps at the lower counts, which make the pair checkable, section 12) and up to two more steps at that count (the lowest entry ids), and holds any further step there only within its budget for objects it cannot use (any two steps freeze, so dropping one never unfreezes). No rank between the steps is taken:
one seed signs both, and a rank that let a transfer win would let an old seed sign a transfer at a count it
already rotated and take the community back.

Owner tooling. The old owner signs at most one transfer per count, only at the count after the newest step its
device holds, and never at a count where it holds or signed a rotation; it stores the transfer before publishing
(AO-4). Since the void is one past the base, its term up to the hand-over stays: an honest transfer comes with a
pin whose base the owner holds, so the window Amendment 23's placement guards against does not open. In the window
of Amendment 16 (rotation n-1 held, no start at count n-1) the owner first signs an owner start at count n-1 and
names it, or an entry after it, as the base; a rotation is no base. With fork evidence in its
term it names a base at or below the last entry before the fork. The new owner signs one pin per count. Before the
transfer, a device that holds the keeper tree sends it over the admin channel to a new keeper that lacks it (I12).
After the hand-over Kryfo tells the old owner "You can delete your old recovery file now."

Where S lives (Kryfo profile). Communities keep S in the recovery file only, so a hand-over needs that file; without
it the owner can still leave and the community runs on with no owner. Groups of up to 1,000 members also keep S on
the owner's phone, in the encrypted database and never in backups, so a leaving owner can always hand over
(outline Amendment 24, OW-4 and AO-2).

Not done by a transfer: no tree key, epoch or history mode changes. The pin is a planned new term, with no rebuild
of its own (TK-9). A departing owner whose devices held the tree is a removal of a keeper-capable admin (7.4).

Relay checker: the relay's Go checker keeps the owner line, not a list of rotations, with O(r) per count and the
commitment in force; checks the pin as an owner start under O'_0 with its prev equal to the base head id; takes
no door answer under the write key of a start off the line and, after an owner dispute, under any start of the
community (Amendment 25); takes kind 3 with a transfer without its pin as a device does (12); and keeps and serves
the two steps of a dispute and up to two more, four per count, as a device does (RL-7).

Relay freeze (relay profile; built in Kryfo's relay, not released yet: the refusal of door answers, new
descriptors and the stream list, kind 4319 and the relay-made evidence; not built yet: the refusal of packs,
parts, heartbeats and door requests). Once a relay holds
owner dispute evidence for a community (kind 3, section 12) it refuses for that community: control packs (4311),
rekey and digest parts (4312 to 4314), heartbeats (4315), door requests (4316) and door answers (4317) under any key,
every new descriptor, and the keeper stream list (11.3). The minimum door rate (7.1a) does not apply to a frozen
community: no moderator request, rollover or join is answered there. Everything it stored before the freeze stays
served; a descriptor it held for the clock (5.6) is let go, never learned. Posts (4310) are not refused: the relay
cannot tie a room stream to a community. The relay keeps the evidence as relay kind 4319 on the control stream (one
`s` tag, any outer key, no read-auth), at most 8 per community, kept for good like descriptors, and serves it to any
reader, so a reader sees the freeze beside the descriptor in one request. When a descriptor offered beside the one it
holds splits from it at a transfer (11.2), the relay refuses the descriptor and makes the kind 3 itself from the two
steps as the descriptors carry them (the transfer without its pin), runs it through the same checks and stores it.

A transfer on the control stream is 960 B with a pin of three voters, 992 B with four (computed).

## 5. The chain entry

### 5.1 Header (169 B)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | type | 5.4; 0x00-0x7F must be understood, 0x80-0xFF may be skipped (outline 12) |
| 2 | 1 | flags | bit 0: a co-signature is required (5.2); other bits zero |
| 3 | 32 | cid | zero in the genesis |
| 35 | 2 | rotations | owner rotations in force |
| 37 | 4 | term | |
| 41 | 8 | seq | 0 for a term start |
| 49 | 32 | prev | entry id of the previous entry; for a term start, its base; for a rotation, its predecessor; zero in the genesis |
| 81 | 8 | time | the signer's corrected clock, Unix seconds; a term start in a history-off community may be stamped forward to its base's period (5.6) |
| 89 | 32 | epoch id | the epoch in force after prev, zero before the first rekey; for a rekey, the epoch it replaces |
| 121 | 4 | period | history off: the clock period of `time`; history on: 0 |
| 125 | 8 | signer | kid of the signing key |
| 133 | 4 | body length | at most 32,768 |
| 137 | 32 | body hash | `H(LBL("body") || body)` |

The first 133 bytes are the **header prefix**: they do not depend on the body, and they are the AAD of a sealed
body (5.3).

Checks before anything else: version 1; flags known; cid equal to the community's (zero only for type 0x01);
the epoch id equal to the epoch in force after prev (for type 0x01, 0x02, 0x08 and before the first rekey, zero);
body length and body hash match the body; the signer kid names a key with the right to sign this type at this
position (RO-1); the signature verifies under 2.1.

### 5.2 Wire form and trailer
`entry = header (169) || body (n) || signature (64) || trailer length u16 || trailer`. Overhead 235 B with an
empty trailer (computed).

The trailer holds signed objects that prove an entry valid but are not part of what it says: votes, a hand-off or
lost report, a co-signature. It is a list of items, each `tag u8 || length u16 || value`, in ascending tag order,
each tag at most once, at most 1,024 B in all. An unknown tag is refused.

| tag | value | allowed on |
| -: | :- | :- |
| 1 | co-signature: kid (8), signature (64) by `Sign(cosigner, "entry cosig", header)` | any type, only when flags bit 0 is set; required then. Not used in 0.x (outline 14 item 6) |
| 2 | votes: count u8 (1 to 4), then per vote: voter index u8, signature (64). The index is the voter's place in the voter list of the parent owner start (0 to 3), never in a reduced set; that voter must still be in the set in force | quorum term start |
| 3 | trigger proof: kind u8 (1 hand-off, 2 keeper lost report), then the value 6.5 or 6.6 gives for a trailer (for a lost report, bytes 39 to 118 of the standalone report) | quorum term start with reason 3 or 4 |
| 4 | pin: the wire form, with its empty trailer, of the owner start at the transfer's count signed by its new owner key (4.3), 372 to 500 B | owner transfer only; required there |

Because the trailer is outside the entry id, a quorum start carried with votes {B, C} and the same start carried
with votes {A, B, C} are one entry (Amendment 2).

Relay checker: the relay's Go checker parses tag 3 exactly as 6.5 and 6.6 give it, with time before signer kid in
a lost report, and refuses repeated or unsorted vote indices as 1.1 says.

Control pack (relay profile): chain entries go to relays in control packs (relay kind 4311),
`count u16 || count x (length u32 || wire entry)`, at most 64 entries and at most 64 KB.

### 5.3 Sealed bodies
`body = salt (16, random) || AEAD ciphertext`.
- `key = HKDF(ikm = LK(E, p), salt = salt, info = LBL("log entry") || cid || pos)`, with E and p the header's
  epoch id and period and pos its (rotations, term, seq).
- AAD = the header prefix (133 B). Nonce zero.
- The salt is drawn when the entry is built. Two entries at one position (a restore, a fork) never share a key.

### 5.4 Entry types
| type | name | body | clear or sealed | signer |
| :- | :- | :- | :- | :- |
| 0x01 | genesis | 4.1 | clear | O_0 |
| 0x02 | owner rotation | 4.2 | clear | O_k |
| 0x03 | term start | 6.1 | clear | the owner key of its rotation count, or the candidate's admin key |
| 0x04 | requests | 7.2 | sealed | term key |
| 0x05 | checkpoint | 9.3 | sealed | term key |
| 0x06 | continuity | 10.3 | sealed | term key |
| 0x07 | dispute | 10.7 | sealed | term key |
| 0x08 | owner transfer | 4.3 | clear | the key it reveals, O_n; the new owner signs its pin |
| 0x0A | rekey header | 8.1 | clear | term key |
| 0x0D | owner void | reserved and refused in version 1 (Amendment 6) | | |
| 0x0E | period correction | 5.5; reserved and refused in version 1 (Amendment 13) | clear | term key, carrying an object signed by the newest owner key |
| 0x0F | reserved and refused (5.5) | | | |
| 0x80 | notice key (profile, official type only) | 5.5 (Amendment 14) | clear | term key, carrying an object signed by the newest owner key |

A term key signs entries only in its own term, at seq 1 and up. A rotation or genesis is never at a term
position; term starts are seq 0.

A relay keeps and serves an entry of an unknown type below 0x80 when its signature verifies under the term key
of a valid start at its position, and judges no start that rests on it. It does not refuse it for its type.

Owner voids (outline 3, 5.1) are not entries of their own in version 1 (Amendment 6). Every void the owner needs
is already a signed object with a place in the order: an owner term start whose base is below the head voids
every entry after the base (FK-0, FK-1); a rotation's void position voids the objects signed by O_k-1 from that
position (OW-3, Amendment 3); a transfer voids what O(n-1) signs after the head it names (4.3); old-term certificates after the base, heartbeats and door keys are fenced by TK-8.
Type 0x0D is below 0x80, so a device never skips it: an entry of type 0x0D is refused. A later version may give
it a layout.

### 5.5 Period correction and notice key (profile; Amendments 13 and 14)
Both are signed by the newest owner key, and the owner key has no chain position of its own after the genesis
and rotations: term positions at seq 1 and up belong to the term key (5.4). So each is a standalone object signed
by the owner, handed to the keeper over the admin channel and written by the keeper as the whole body of a clear
entry in its own term, as a requests entry carries signed requests (7.2). The entry signature is the term key's;
the authority is the owner signature inside. A restated copy after a void (FK-5) keeps the object's bytes.

Period correction object (128 B), entry type 0x0E:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | cid | history off only; a history-on community refuses it |
| 33 | 2 | rotations | the signer's rotation count |
| 35 | 4 | term | the term whose keeper writes it |
| 39 | 4 | highest period seen | the wrong period being corrected |
| 43 | 4 | new period floor | below the highest period seen; at least `floor(time / P) - 1` |
| 47 | 1 | reason | 1 a keeper clock ahead; other values refused |
| 48 | 8 | time | the owner's corrected clock |
| 56 | 8 | signer kid | the newest owner key |
| 64 | 64 | signature | `Sign(owner, "period correction", bytes 1 to 63)` |

Rules, for a later version: the entry's header period is the new floor; the next entry of the term must be a
rekey of kind 3 (a rebuild, 10.6) whose header period is the new floor, and until it is held the correction is
not applied. A member accepts a period lower than one it has seen only for entries after a held correction and
its rebuild. Keys never repeat across the correction, since the rebuild makes a new epoch id and every ER holds
the epoch id. Entries are 363 B on the wire (computed).

In version 1 type 0x0E is refused, as 0x0D is: with P fixed in the genesis (4.1) and the clock rules of 5.6, no
community needs it (Amendment 13). The layout is kept so a later version can add it without a new format.

Notice key certificate (159 B), entry type 0x80, official communities (genesis type 3) only:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | cid | |
| 33 | 2 | rotations | the signer's rotation count |
| 35 | 4 | serial | u32, one higher than the previous certificate; a lower or equal serial is refused unless the bytes are the same |
| 39 | 32 | notice key | Ed25519, checked at issue (2.1); 32 zero bytes revoke the previous key without a successor |
| 71 | 8 | not before | Unix seconds |
| 79 | 8 | expiry | after not before, at most 366 days later (guess) |
| 87 | 8 | signer kid | the newest owner key |
| 95 | 64 | signature | `Sign(owner, "notice key", bytes 1 to 94)` |

- The newest held certificate (highest serial) is the one in force. A certificate signed by O(k-1) stops counting
  once step k, a rotation or a transfer, is held, whatever its serial: a stolen owner key that issued a notice
  key loses it at the rotation, and the owner issues a fresh one under O(k).
- A post shows the "Security notice" label (profile) only if its plaintext carries a second signature by the
  notice key in force at the post's time (8.6, flags bit 2): `Sign(notice key, "notice sig", the same bytes as
  the post signature)`.
- The entry is 394 B on the wire (computed). A device that does not use notice keys skips the type (0x80 and up,
  outline 12), which is why it is not 0x0F: a notice key changes no key, role or member, and a non-Kryfo
  application should not stop with "Update needed" because of one. Type 0x0F stays reserved and refused.
- Where these entries sit in an official community depends on the shape of its chain, which the outline leaves
  open (outline 14, still open item 5): with a keeper and terms, as here; without a keeper, a later layout.

### 5.6 Clock rules (Amendment 13)
KTK has no clock of its own (outline 0): the caller passes its corrected clock. These rules bound what a wrong
clock can do, which is why version 1 needs no period correction (5.5).
- A member holds, rather than applies, an entry whose header time is more than D = 3 hours (guess) after its own
  corrected clock. A held entry is applied once the member's corrected clock is within D of its time. Every entry
  after it in the chain waits with it: a gap means wait or fetch, never skip (outline 5.2). Holding changes no
  state.
- A member's period never goes back, along the chain and across a term start: a term start's period is at least
  its base's.
- A keeper never signs a lower period than one it signed before, in an entry, a digest (its end ER's period, 9.1)
  or a heartbeat (its ER's period, 11.1) (Amendment 30). (profile) It keeps the highest period it signed with its
  term key on its own phone, so whatever restores the key restores the record.
  Two tasks: the floor stored beside the key orders the signatures of one signing task. Two signing tasks for one
  community that each read the stored floor before either signs can still make a signature at a lower period than
  the other's; what keeps the chain monotone then is the commit: a keeper stores (and only then sends) an object
  only while the floor it read is still the stored one, so it never stores or sends a lower period than one it
  stored before. (profile) Kryfo's keeper signs for one community one step at a time, in one cycle per database,
  and checks the floor it read at the commit.
- Parts: a part carries no period of its own and sits under a parts root its rekey entry
  already committed to. The keeper signs the parts of a stored rekey whose period is at or below the highest period
  it has recorded (above), and refuses one whose period is above it. Equality, as for entries, would strand a
  stored rekey once the keeper recorded the next period, and the seal pages of a big rebuild take a while.
- A member holds a digest or a heartbeat as relays do, with the same D (Amendment 30): one whose time is more than
  D after its corrected clock is kept but not used, and replaces no digest or heartbeat the member keeps as
  newest, until the clock is within D of its time. A digest's time is its window end time, a heartbeat's its time field; with
  history off, the start of the end ER's (for a heartbeat, the ER's) period, P x period, counts too, whichever is
  later. So one object dated far ahead cannot block every real one for good.
- A member or a joiner holds a descriptor the
  same way: one whose time (11.2) is more than D after its corrected clock is kept but not used, and replaces no
  descriptor it keeps, also when it keeps none yet, so a far-ahead first descriptor is not taken at once. Clock
  values passed to KTK are unix seconds, as every time field is.
- Ties and order (same source). A heartbeat or a running digest replaces the kept one only when it is strictly
  later (a heartbeat by its time, a digest by its window end); at equal time the kept one stays. Among several
  offered at one time, or several descriptors offered at once, a reader's pick must not depend on the order it
  fetched them in (profile: the smaller bytes win a tie; a descriptor is followed from the kept one, step by step,
  to the due one highest in the 11.2 order, and the kept one stays on a tie or an owner dispute).
- Digests: the member bullet above covers every digest. A daily digest is built after its window end, so an honest
  one is never ahead; the Kryfo library's newest pick holds running digests and counts daily ones as no pick
  (profile, same source).
- History off: the signer of a term start, the owner or a quorum's candidate, stamps
  `time = max(its corrected clock, P x the base's period)`. A signer whose clock is behind the old keeper's can
  then still sign a valid start at once, so a slower clock never stalls a takeover or an owner start. When the
  stamp raises the time, the result is never later than the base's own time, so a stamped start is held only
  when its base is. With history on the period is 0 and the time is the signer's clock as it is.
  A term start's period is the period of its stamped time, `floor(time / P)`, not the base's period (4.1: a library that
  kept the base's period would refuse every history-off start made in a later period).
- History off: the new keeper stamps its later entries in its term the same way,
  `time = max(its corrected clock, P x the start's period)`, so it can sign at once after its start, not only
  once its own clock passes the start's period.
- After a repair (8.2) stamped above the keeper's clock (Amendment 41), the keeper stamps its later entries in that
  term `time = max(its corrected clock, P x the repair's period)`, so it signs at once instead of waiting up to D for
  its clock to pass the repair's period (Amendment 46; built as the repair
  period of the keeper's tick).
- (profile) A keeper writes a sealed entry (requests, continuity,
  dispute) only where its own store holds no entry its term key signed at that position or later in its term: it
  stores before it publishes (AO-4), so a second signature at one position, which would fork the chain (12), is
  refused (library code 94, 2.5), and the stored entry is published instead. A crash before the store signs again:
  nothing left the device.
- A held entry counts as fork evidence (12) as soon as it is held, before it is applied.
- A relay passes its own corrected clock and holds as members do: an object more than D after it is kept and
  served within the community's budget but not judged, and it replaces no descriptor, heartbeat or running
  digest the relay keeps as newest until the relay's clock is within D of its time. A relay takes a digest's and a
  heartbeat's time as members do, except that it may judge a running digest by its window end alone (only top part
  0 carries the header, so the parts of one digest never split between held and due); a reader that also counts the
  end ER's period still holds such a digest itself.
- Held objects at a relay (relay profile: 7-day far bound, earliest due held, the
  descriptor and digest holds as built in Kryfo's relay). A relay keeps at most
  one held heartbeat per signer kid, one held descriptor per community and one held running digest per bucket, each
  the one due first: an earlier held one replaces a later one, a later one is refused (newest-wins would starve a
  keeper whose clock runs steadily ahead). An object more than 7 days after the relay's clock is refused. A first
  descriptor held for the clock is not learned: until it comes due the relay acts on nothing in it. A held object
  never pushes out a due one or another signer's.

Relay checker: the relay's Go checker must not refuse a start stamped forward in this way, and where it compares
periods it applies the same rule across a start.

## 6. Term start, vote, hand-off, keeper lost report

### 6.1 Term start (entry type 0x03, clear)
Header: rotations in force, the new term, seq 0, prev = the base entry id, signer = kid of the owner key of that
rotation count, O(r) with r the header's rotations (owner start; 4.3), or of the candidate's admin key (quorum start).

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | start kind | 1 owner, 2 quorum |
| 1 | 1 | reason | 0 owner decision, 1 silence, 2 fork evidence, 3 keeper lost report, 4 hand-off. An owner start uses 0 |
| 2 | 32 | keeper admin key | the admin key of the device that will hold the term; a quorum start: the candidate's |
| 34 | 32 | term key | fresh Ed25519 key, made on that device, never exported (AO-3); checked at issue |
| 66 | 32 | relay write key | (profile) x-only secp256k1 key the relay gates door answers on (TK-8, Amendment 25); fresh for each start, made on the device that will hold the term |
| 98 | | end of a quorum start body (98 B) | a quorum start inherits everything below from its parent owner start (FK-0) |
| 98 | 32 | pinned step | entry id of the step at the start's count on the owner line (a rotation or a transfer), or the genesis entry id at count 0; it must name a held, valid version, and it pins that version (OW-3, 4.3) |
| 130 | 2 | silence timeout T, minutes | 60 to 4,320; default 360 (decided default, guess) |
| 132 | 2 | succession step, minutes | default 20 (decided default, guess) |
| 134 | 2 | vote wait, seconds | default 120 (decided default, guess) |
| 136 | 1 | voter count v | 0 to 4 |
| 137 | 32 x v | voter admin keys | in succession order; each checked at issue; none equal to the keeper admin key; no two equal, since one key listed twice would count twice toward the majority |

An owner start with three voters is 468 B on the wire; a quorum start with three votes is 532 B, with a hand-off
proof 600 B (computed).

Valid (FK-0), checked by members and relays alike (RL-6):
- Owner start: signed by O(r), r its rotations field (4.3), at a count on the owner line, and not void by the
  next step's void position (OW-3); term above the base's term and at most 1,000 above; base held and valid,
  so the start of the base's term is the genesis or a valid start (vector V42); no trailer except tag 1.
- Quorum start: term exactly one above the base's term; the voter set is that of the start of the base's term
  (an owner start's own list; a quorum start's parent list minus its candidate); the same rotation count as that
  parent owner start; the candidate key is in that set; the trailer holds votes from a strict majority of that
  set, each a valid signature on the vote message of 6.4 rebuilt from this start, from distinct voters (1.1). The
  candidate's own entry signature is not a vote; if its vote counts, it is in the trailer like any other.
- Reasons 3 and 4 also need the trigger proof (trailer tag 3) for this start. Reasons 1 and 2 carry none: silence
  cannot be proven, and evidence travels on its own (section 12).
- Both kinds: the base's term is not dead (Amendment 20, below).

Positions only (Amendment 16). Validity never depends on what a device held when a start was signed or arrived. A
rotation k stops new grants under O_k-1: an owner start signed by O_k-1 after rotation k's void position is void,
with its voter set and every quorum start that rests on it. An owner start at or before the void position stands,
and a quorum start from it at its rotation count stays valid after rotation k is held. It counts until a start at
rotation count k outranks it (outline 5.2 point 4).

Rank at one term (Amendment 17). At one (rotations, term):
1. One valid owner start is the term's start, whatever quorum starts exist at that term. Those quorum starts are
   outranked and do not count. Entries written in their term are repaired like voided entries (outline 8.6).
2. Two or more valid owner starts: none counts; the state is the longest common prefix of the owner starts'
   bases (outline FK-1 step 3). The quorum starts at that term stay outranked.
3. No owner start and two or more valid quorum starts: none counts; the state is the longest common prefix of
   their bases.
The rank applies only among the starts of the term that FK-1 step 1 picks. A higher term with a valid start still
wins (outline 5.2 point 4), and finality (FK-3) is unchanged except as "Dead terms" below says.
Without a fault, case 2 needs the owner key to sign twice and case 3 needs a voter that signed two votes for the
term (6.2). Case 1 is no fault: it is the race of the owner and a quorum at one moment, and it is not fork evidence
(section 12).

Dead terms (Amendments 20 and 22). A quorum start at the newest rotation count held is outranked when a valid
owner start is held at its (rotations, term), and its term is then dead: the start and every entry of its term. A
start of either kind whose base is in a dead term is not valid, at any higher term, and neither is any start that
rests on it. The test reads only the start of the base's term, the owner starts held at that start's (rotations,
term) and the newest rotation count held. A start's base term counts when its start is not outranked there; a
term in dispute (Rank at one term, cases 2 and 3) is not dead. While the term is in dispute no start there
counts and the relay takes door answers under neither write key. A step r+1 that voids the owner-signed lost
report of one of two quorum starts leaves the other alone at that term, and it counts. A rotation whose void position voids the
outranking owner start (OW-3) is rotation r+1 for that count, and once it is held count r is no longer the newest,
so the term counts again whatever the void position (Amendment 22): the revival of Amendment 20 needs no test of
its own. So an owner start at the term
of a quorum start also undoes every start that rests on that quorum start's term, and the settled line (outline
5.3) can move back across several terms, to the owner start's base; it still moves only through a start.

Only at the newest count (Amendment 22). Once rotation r+1 is held, no term at count r is dead: an owner start at
count r still outranks a quorum start at its own (rotations, term), but the starts that rest on that quorum
start's term stay valid. A void position voids only what O_r signed at or after it, so without this the key that
rotation r+1 retires could sign an owner start below the void position, at the term of a quorum start at count r,
and kill every start on that term, the owner's own start at count r+1 included. The owner start at count r+1
outranks every start at count r by position (outline 5.2 point 4). In the window of Amendment 16 (rotation r+1
held, no start at count r+1 yet) a start that colluding voters put on a term the owner outranked at count r
therefore counts again until the count r+1 start arrives; the owner publishes that start with the rotation (6.6).
Vector V41 (section 14) has the backdated owner start one and two terms below the count r+1 start, a count r+1
start below a quorum start at count r, the window, and the same set with no rotation held.

After a transfer (4.3). A start at a count off the owner line does not count, whatever its term. The transfer's pin
outranks every start at the count below it by position, so a takeover race or a split vote at that count ends with
the hand-over. Once the transfer is held, the count below is not the newest and no term there is dead.

Keeping what a rotation revives. A start on a term that is dead at the newest count, and the entries of its term,
count again once rotation r+1 is held, so a member keeps them among the objects it cannot use yet and never ranks
them as of no use: a flood of other objects must not push them out before the rotation lands, and a store at its
size limit drops them after everything else it may drop, though it still drops them rather than refuse the
chain in force. Where a flood or the size limit did drop them, a member's state names the ids missing on the base path of a held owner start at
the newest count, the newest such start first and at most 16, and sync fetches those ids. Only the newest owner
key signs such a start, so junk cannot fill that list.

Relay checker (RL-6). The relay's Go checker must take every reading above the same way as members: an owner
start's term strictly above its base's; no repeated voter key in an owner start and no repeated vote index in a
trailer; a quorum start at a rotation count below the newest rotation the relay holds still valid by position
(Amendment 16), with its lost report checked under the owner key of that count (6.6); both kinds accepted at one
term, both kept and served (RL-7), the owner start ranked first (Amendment 17); a start on a dead term not counted,
the test applied only at the newest rotation count the relay holds (Amendments 20 and 22); an owner-signed lost report voided at the quorum start's own position (6.6, Amendment 21); and
the write key used as TK-8 says (Amendment 25): a relay takes every chain object on its own checks, whoever
sends it (entries, starts with their trailers, owner steps, parts, heartbeats, descriptors, fork evidence; RL-3,
RL-6, RL-7). It keeps what a valid start's term key signed in the term in force, the held term below it and every
term above it at the newest step count, so a start that a later step makes count finds its base at the relay.
Only a start valid by FK-0 counts here: a held start that is not valid fences nothing. The relay write key of
the start in force gates only what the relay cannot check: door answers (profile). A write key named by several
held starts takes the verdict of the one that counts. A start whose base the relay does not hold yet is kept
pending, within a bound per community (the core's: 512 objects, 8 MB), and judged when the base arrives; so is a
transfer whose base head it lacks (4.3). The core gives no list of these keys: the relay keeps, for each start it
holds, the write key and whether the start counts by the rules above; a start
stamped forward to its base's period accepted (5.6); a tag 3 trailer parsed as 5.2 says; the owner line and the
pin of 4.3, and O(r) for every start and lost report. A checker that reads any
of these differently would accept or refuse what members do not, which RL-6 forbids. The shared vectors for this
are still to make (16, item 1).

### 6.2 Who may sign a vote
A vote is valid only from a key in the voter set in force (above), for the term right after the base's term.

- One vote per term (TK-4). When the votes for a term split and no candidate reaches a strict majority, no quorum
  start can be made from that base term: a quorum start claims only the term right after its base's, and every
  voter has signed for that term. There is no retry round. Only an owner start ends the wait (Amendment 18).
- Silence (reason 1) is TK-3's: nothing from the keeper for T on the admin channel and on every relay the voter
  reads. Relay silence alone never counts only while the admin channel does not run through the relays the voter
  reads; where it does, one relay that withholds both can make a working keeper look silent, and the false
  takeover repair (outline 8.4, 8.6) is the backstop. A cut admin channel alone gives no takeover while the voter
  still sees the keeper on a relay (Amendment 19).

### 6.3 Base rule
Not a byte rule; TK-5 as written. A voter checks it against its own held head before signing.

Readings (the keeper's interface): a voter signs only when the proposal's base is its own
resolved head, so its one vote per term is never spent on fields the candidate cannot use; a candidate whose base
extends the voter's head sends that chain first. With fork evidence in the newest term, a head at or past the fork
is refused. A term start takes its base's period and the signer's clock as its time, with history off stamped as
5.6 says; an owner start's rotations is the newest owner count. A capsule's or a descriptor's sequence is the last
one stored for the term plus one.

### 6.4 Vote (standalone, 208 B)
Sent over the admin channel, stored by the voter before sending (TK-4), and used in evidence. In a term start
only the voter index and the signature travel (trailer tag 2); the rest is rebuilt from the start.

Votes, hand-offs (6.5) and keeper lost reports (6.6) have no relay kind of their own. They go
over the admin channel only, which may run through the community relays inside its own wraps (16 item 12). On
relays they appear only inside the term start that uses them (trailer tags 2 and 3, 5.2) or, for votes, as items of
fork evidence (12), so a relay learns of a takeover in progress only from a published start or from evidence of a
double vote.

| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 32 | cid |
| 33 | 2 | rotations |
| 35 | 4 | new term |
| 39 | 32 | candidate admin key |
| 71 | 32 | new term key |
| 103 | 32 | base entry id |
| 135 | 1 | reason |
| 136 | 8 | voter kid |
| 144 | 64 | signature: `Sign(voter, "vote", bytes 1 to 135)` |

### 6.5 Hand-off (trigger proof kind 1)
Signed by the current keeper's term key: `Sign(old term key, "hand-off", cid || rotations u16 || old term u32 ||
base (32) || candidate admin key (32) || new term key (32))`. In a trailer the value is kind 1 then the 64 B
signature; the fields are rebuilt from the start (old term = the base's term).

### 6.6 Keeper lost report (119 B standalone; trigger proof kind 2)
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 32 | cid |
| 33 | 2 | rotations |
| 35 | 4 | the term whose keeper is lost |
| 39 | 8 | time |
| 47 | 8 | signer kid: the owner key of the report's count (O(r), r = the rotations field, 4.3), or the admin key that runs the lost keeper |
| 55 | 64 | `Sign(signer, "keeper lost", bytes 1 to 54)` |

In a trailer the value is kind 2, then bytes 39 to 118 of the standalone report: time, signer kid and signature
(81 B with the kind). cid, rotations and term are rebuilt from the start (rotations = the start's, term = the base's
term), so the trailer value is a plain slice of the standalone report and the two forms cannot disagree on field
order. A report on a quorum start whose rotation count is below the newest rotation is checked under the owner key
of the start's rotation count, never under the newest owner key; the start stands or falls by its position
(Amendment 16). Vector V38 (section 14) fixes these bytes.

Void of a report (Amendment 21, OW-3). A report signed by O_r, with r the quorum start's rotation count, sits at the
quorum start's own position (r, term, 0). It is void when that position is at or after the void position of
step r+1, a rotation or a transfer (4.2, 4.3), whatever the start's base, and the start then has no trigger proof and is not valid. A report
signed by the admin key that runs the lost keeper is never voided by a rotation; of two copies of one start that
differ only in the report, a member keeps the one with that report. Two rules for the owner go with it:
- The owner publishes a rotation together with an owner start at the new count, so a quorum start the void
  position voids is replaced at once, and the lost keeper's term key gets no writes back.
- The owner's tooling warns before it publishes a rotation whose void position voids a held quorum start whose only
  report is owner-signed, and while the owner's device lags behind the head the other admins hold, since it then
  cannot see which starts the void position reaches.
- The owner's tooling puts the void position at or below the position of the newest start at the old count its
  device holds (Amendment 23), so an owner start the retired key signs at that start's term or above is void, and
  one below it is below a start that counts. When the newest start of the old count is the owner's own, or a
  quorum start that rests on the owner's own report, the void position voids it and its term with it; the warning
  above then applies, and the owner start at the new count, on that start's base or below, replaces it.
Vector V40 (section 14) has the void position between the base and the start, at the start and one above it, and
a report by the lost keeper's admin key.

### 6.7 While the keeper is away
Not a byte rule; what the rules above and the key schedule give. Members keep posting, reading, editing and
reacting while the keeper is offline. A post needs only the content key of the epoch in force (8.5, 8.6), and with
history off every member ticks its own path at each clock boundary (1.5), so all members reach the same root and
the same content key with no new entry, rekey or heartbeat. The library test `tests/no_keeper.rs` shows this key
side; relays and the app are not in it. One limit sits in the app: the freshness gate (outline AO-7, setting
0x0002 in 7.3). A member stops sending, and says so, when no keeper-capable device has been heard from for F,
default 180 minutes (60 to 720, a guess); reading goes on. Voters may sign heartbeats (11.1), so with the keeper
down and one voter online, sending goes on through the whole outage. With every keeper-capable device down,
sending stops after F, which by default comes before T.

What waits is everything that needs a chain entry or a rekey: joins (no join packet, 10.5), removals, leaves, bans
and their lifting, timeouts, role and setting changes, deleting a post (request action 8, also for one's own
post), rollovers, and every rekey. So a member being removed keeps reading until a keeper rekeys. A request is
signed by its admin and does not depend on the keeper that receives it (7.1), so it can be sent again to the next
keeper, which applies it or refuses it by the usual rules (a lapsed join, a request made at a head too old, 7.1a).

How long it waits, with the defaults of the owner start (6.1, all guesses): a voter may vote once the keeper has
been silent for T = 360 minutes (60 to 4,320) on the admin channel and on every relay the voter reads (6.2).
Successor i in the succession order, the first counted as 0 (as the simulator does), proposes after T plus i
succession steps of 20 minutes, and voters wait the
vote wait, 120 seconds, after the first proposal they see (outline TK-6). With the first successor online a new
term starts about T plus the vote wait after the keeper went quiet, one succession step later for each successor
ahead of the proposer that is offline. A keeper lost report (6.6, reason 3), signed by the owner key or by the
admin key that runs the lost keeper from another of its devices, or a hand-off (6.5, reason 4) skips T: the
candidate proposes at once and only the vote wait is left. The owner can end an outage at any time with an owner
start, and only the owner can when no majority of voters is online, when the votes for a term split (6.2), or
when the start lists no voters. A takeover other than a planned hand-off is followed by a rebuild (10.6, outline
TK-9).

## 7. Admin requests

### 7.1 Request (178 B plus the action body)
Signed by the acting admin's own key (or, for a leave, the member's pseudonym), carried whole inside the
requests entry that applies it (outline 8.1), and applied again by a later keeper if that entry is voided (FK-5).

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | action | table below |
| 2 | 32 | cid | |
| 34 | 46 | made at | the head the signer held; roles are checked at this position (RO-1) |
| 80 | 8 | signer kid | |
| 88 | 8 | time | |
| 96 | 16 | request id | random; a restated request keeps its bytes, so its id |
| 112 | 2 | body length | |
| 114 | n | action body | |
| 114 + n | 64 | signature | `Sign(signer, "request", bytes 0 to 113 + n)` |

| action | name | body | may sign |
| -: | :- | :- | :- |
| 1 | grant role | target key (32), role u8 (1.4), admin channel card hash (32, zero below admin) (outline 9) | owner; an admin for poster and moderator |
| 2 | revoke role | target key (32) | owner; admin below its rank |
| 3 | setting | field id u16, value length u16, value (at most 512 B; length 0 unsets the field) | admin |
| 4 | ban | delete-all u8, count u8, line heads (32 each, sorted) | admin; a moderator, on lines that hold no role above member (Amendment 38) |
| 5 | timeout | target key (32), end time u64; an end time at or before the request's time ends a running timeout early (Amendment 11) | admin, moderator |
| 6 | remove | count u8, pseudonym keys (32 each, sorted) | admin; a moderator, on members only (Amendment 38) |
| 7 | approve join | join request hash (32) | admin, moderator (a moderator answers join requests: approve here, decline by letting it lapse) |
| 8 | delete post | stream id (16), post id (16) | admin, moderator, the post's own sender |
| 9 | leave | empty | the member itself |
| 10 | lift ban | count u8 (1 to 200), line heads (32 each, sorted) | admin |

Roles and permissions (Amendment 38, Discord-style; replaces an earlier fixed rank
list). A role is a ranked bundle of permission switches, kept in the signed roles log. A member may hold several
roles and their permissions add up. Every member has the default role "everyone" (lowest rank). The owner (the owner
key, 4.3) stands above every role and holds every permission. A new community starts with three preset roles,
member, moderator and admin, which the owner may rename, re-rank or change. Permission switches (the list may grow,
each one bit): kick and approve or decline join requests (one switch), ban, time out, delete messages, manage roles
(create, edit and grant roles ranked below the actor's own highest role only), and admin (all permissions). Rank
rule: an actor may act only on members whose highest role ranks below the actor's highest role; nobody acts on the
owner. Per-channel overrides (communities): a channel may allow or deny single switches for a role. An override may never
widen a moderation power (ban, kick and join answers, time out, delete messages, manage roles, admin): those come only
from the community-level roles, and a channel can only narrow them. An override may allow or deny basic member
actions per channel (send messages, react, attach files), as Discord does: for example only admins post
community-wide, but everyone can chat in the Lobby. Every action is signed by the actor's own key; the keeper
checks the actor's permissions (roles log in force, channel overrides) and the rank rule, and applies it without
any admin's approval. Removing a role from someone, or changing a role's switches, is a roles log change. Roles that
may act but hold no admin channel card (for example moderators) get no admin channel seat (this
replaces an earlier limited seat): only admin seats (7.1a seat 1) sit on the channel. A
moderator (any role without an admin seat) signs its request with its own key and sends it straight to the keeper
over the community's normal channel, sealed to the keeper so only the keeper can read it;
the keeper checks permission and rank (check order below) and applies it, or
answers "refused" to that moderator over the same channel, sealed to that moderator. The bytes (role definition, multi-role grants, the
"everyone" role, channel override objects, the check order) are drafted below, not built; until they are, the request
table above (actions 1-10) is the 0.2 baseline and its "may sign" column reads "holds the matching permission, under
the rank rule".

Roles (Amendment 38): an actor cannot grant a switch it does not hold, by a role it
adds to someone or by a switch it turns on in a role; only the owner grants Admin; send messages, react and attach
files are role switches as well, and where a member's roles disagree in a channel, allow wins (as Discord), while a
role's deny still beats everyone's allow (step 4 below); a Manage
emoji switch joins the list. Wording in the app (profile): "Everyone", "Remove", "Only a higher role can turn this
on.", "Lena's role is above yours.", "Nobody can act on the owner.", and "Same role as
yours." where the target's highest role ranks the same as the viewer's, "Add and remove custom emoji" as the Manage
emoji hint, "Delete {role}?" as the delete confirmation, and a locked switch that is already on keeps its normal hint.

Roles bytes (Amendment 38; not built, no vectors yet). New request actions 11 to 15, three
new state sets (9.2 kinds 6 to 8), and the role code of 1.4 read as a seat. Every member replays the requests entry,
so each object below has one encoding: fixed bit numbers, sorted lists with no repeats, no tie in rank.

Permission bits (u32, bit 0 lowest). Bits 0 to 2 are member actions, bits 3 to 10 moderation powers (mask M =
0x7F8). Bits 11 to 31 are zero: a request that sets one is refused at application; a device that meets one in a
checkpoint or join packet stops as for an unknown type ("Update needed").

| bit | switch | what it allows |
| -: | :- | :- |
| 0 | send messages | posts in a room (8.6) |
| 1 | react | reactions (profile objects inside posts) |
| 2 | attach files | a post that carries a file (profile) |
| 3 | kick and answer join requests | actions 6 (remove) and 7 (approve join); decline by letting it lapse |
| 4 | ban | actions 4 (ban) and 10 (lift) |
| 5 | time out | action 5 |
| 6 | delete messages | action 8 on another member's post (a sender always deletes its own) |
| 7 | manage roles | actions 11 to 15, under the rules below |
| 8 | manage emoji | the profile's custom emoji settings (ids laid out with the emoji feature; until then admins only) |
| 9 | admin | every switch; settings (action 3); an admin seat (7.1a) |
| 10 | view admin log | reading the community's admin log (profile, below) |

Bit 10, view admin log (the log is a role permission, owner always, admin preset on,
moderator preset off, changeable per role). It changes the first roles draft in four numbers: M 0x3F8 becomes 0x7F8, so a channel override never widens it (step 4) and never
allows it (step 7); every bit 0x3FF becomes 0x7FF (step 3); reserved bits start at 11, and the reserved-bit case of
V67 moves to bit 11. The presets keep their bits: moderator bits 0 to 6 (off), admin bit 9 with every other bit
(on). Seat (set kind 1): bit 10 counts as a moderation bit, so a role whose only moderation bit is 10 gives code 3
and its key is a roles-set item (a reading of this edit, still open). A holder without an
admin seat gets the log's pages from the keeper over the moderator route (7.1a point 9), never over the admin
channel.

Role definition (state set kind 6 item, and the body of action 11):

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | role id | 0 the everyone role; 1 to 250; 251 to 255 refused |
| 1 | 1 | rank | everyone 0; any other role 1 to 250, no two roles in force at one rank |
| 2 | 4 | permission bits | the table above |
| 6 | 3 | colour | RGB; 0x000000 the app's default colour |
| 9 | 1 | name length | 1 to 32; 0 for the everyone role (the app shows "Everyone") |
| 10 | n | name | UTF-8 |

10 to 42 B. The everyone role cannot be deleted, renamed or ranked; its bits can change. At creation the keeper
applies the owner's presets in its first requests entry: everyone (0, rank 0, bits 0 to 2), member (1, rank 10, bits
0 to 2), moderator (2, rank 20, bits 0 to 6), admin (3, rank 30, bit 9 with every other bit). The gaps leave free
ranks between the presets, so a holder of manage roles can create a role below its own.
The owner may rename, re-rank or change them like any role.

| action | name | body | size |
| -: | :- | :- | -: |
| 11 | set role | role definition (above): a new id creates the role, an id in force replaces its definition | 188 to 220 B |
| 12 | delete role | role id u8 (1 to 250); the role leaves every member that holds it and every channel override | 179 B |
| 13 | add role | target key (32), role id u8 (1 to 250), admin channel card hash (32; zero unless the role holds bit 9) | 243 B |
| 14 | remove role | target key (32), role id u8 (1 to 250) | 211 B |
| 15 | channel override | room index u8 (the room slot, 7.3), role id u8 (0 to 250), allow bits u32, deny bits u32; both zero removes the override | 188 B |

Member roles (state set kind 7): item target key (32), role id u8 (33 B), one per role a key holds; everyone is
implicit and never an item. At most 16 roles per key (guess). Channel overrides (state set kind 8): item room index
u8, role id u8, allow u32, deny u32 (10 B). At most 64 roles in force (guess). Their roots join the checkpoint and
the join packet's state section; the layout of 9.3 and 10.5 is written with the vectors. Set kind 1 stays: its role
code is the key's seat, derived after each applied request: 5 where the owner granted it (action 1, TK-1, unchanged),
4 where a role it holds has bit 9, 3 where one has another moderation bit (3 to 8 or 10), 2 where a role other than everyone gives it
bit 0, else no item. Actions 1 and 2 remain only for role code 5 (keeper-capable admins and the voter
set, owner only, TK-1): once a community has role definitions, a grant (action 1) of code 2 to 4 is refused, and a
revoke (action 2) takes back only a code 5 grant. A key with code 5 holds every switch, as bit 9 gives (step 3). The room slot's post role (7.3) is read first, as before; overrides then narrow or widen sending in
that room, except in a kind 1 room (Announcements): there only a key whose seat is 4 or 5, or the owner, sends,
and an override never widens sending (16 item 17).

Check order, for a request by actor a at its "made at" position (RO-1), roles in force there:
1. a is the owner key O(r) (4.3): every switch, except where this section says the owner signs nothing (settings, a
   lift). Go to 6.
2. a's roles: everyone and each role kind 7 gives a. A banned line holds no role.
3. B = OR of the bits of a's roles; if B has bit 9, or a holds code 5, B = every bit (0x7FF).
4. In a room (sending, reacting, attaching, deleting there): E = (B & ~D0) | A0, with A0 and D0 everyone's override in
   that room; then E = (E & ~Dr) | Ar, with Ar the OR of the allow bits and Dr the OR of the deny bits of a's other
   roles' overrides there, so between a's own roles an allow wins over a deny, and a role's deny beats everyone's
   allow. Then E = (E & ~M) | (E & B & M): an override never widens a
   moderation power. With bit 9 in B, E = B: an admin is not narrowed. Outside a room, E = B.
5. The action's bit (table) must be in E.
6. Rank rule: an action on a member (6 remove, 4 ban, 5 time out, 8 delete another's post, 13 and 14) needs a's
   highest rank above the target's highest (everyone 0); nobody acts on the owner key.
7. Role actions (11 to 15), unless a is the owner: the role named (and, for 11, its new rank) ranks below a's
   highest role; for 11, the bits that change (old XOR new) lie in B; for 13, the role's bits lie in B; for 15, the
   override's allow and deny bits that change lie in B, and allow & M = 0 and allow & deny = 0 (refused otherwise).
   Bit 9 is the owner's alone: a set role that turns bit 9 on or keeps it while changing anything else, an add role
   or remove role of a role that holds bit 9, and a delete of such a role, need the owner key.
8. Applied requests change the sets in request order (7.2); a refused request is not written and the actor is told
   over the admin channel, or, for an actor without an admin seat, "refused" over the community's normal channel.

TK-1 and RO-1 stand as they are: keeper-capable admins and the voter set come only from the newest owner key, and
roles are read at the request's own position.

A line head is the first pseudonym key of a continuity line: the key a member joined with, which every rollover
(10.3) carries forward. A ban names line heads, so it holds across rollovers.

Role key to line. A role
grant (action 1, and action 13 once the roles bytes are built) carries the grantee's line head, so the keeper and
members map a role key to its line: a ban or dispute that names the line takes every role key granted to it ("a
banned line holds no role" then reaches role keys), and the rank rule can read a target's line. Bytes owed (16 item
20): which field carries it, and whether the line's live key signs the binding so a granter cannot tie a role key to
someone else's line. Until they are drafted and built, the action 1 and 13 layouts and sizes above stand, and the
moderator route keeps its owner-only rules (7.1a point 8 f).

Role key to line, BYTES DRAFT (not built, no vectors; the picks marked "pick" are not decided yet). Until built, the layouts and sizes above stand.
- The line head never moves: a rollover carries it forward (above), so the mapping is keyed on the head and a
  rollover changes nothing in it. Only the line's live key changes, and it matters only for the line signature.
- Action 1 body, 193 B (was 65): target key (32), role u8, admin channel card hash (32), line head (32), live key
  (32), line signature (64); the request is 371 B (was 243). Action 13 body, 193 B: target key (32), role id u8,
  card hash (32), line head, live key, line signature; 371 B (was 243). The new fields follow the card hash, so the
  card hash stays at request bytes 147 to 178 (7.1a).
- Line signature: `Sign(live key, "role line", cid || target key || line head || live key)`, by the line's live
  pseudonym key. A statement of its own, not over the request: the grantee signs it once, and any later grant or
  add role of the same role key may carry the same 128 B again. Why the live key signs (pick): without it a
  granter could tie a role key to someone else's line, so banning the role holder's real line would leave the key
  acting and an innocent line would look like a role holder; the head key may be retired, the live key proves the
  line today, and it travels so any member can check the signature without a roster. The role key does not sign:
  the grant is the granter's authority over it, and an admin seat's card already proves it. A line holder can
  still consent for a key someone else uses; that key then answers to the consenting line.
- Grantee online (profile): the grantee's device already makes the role key (and an admin seat's card), so the
  line signature rides with it: the granter's device sends a role offer, the grantee's app accepts, makes the role
  key, signs the line binding and replies; the granter's device signs the grant when the reply arrives (at its
  next open if offline). An offer lapses after 7 days (guess). Later roles of the same role key reuse the binding.
  The offer and reply are app messages (screen owed with the admin invite screen, mockup first).
- Library checks, in field order: body exactly 193 B (Truncated, Trailing), target key KeyAtIssue (15), role
  Value, card hash Value (non-zero below admin), line head KeyAtIssue (an all-zero head too: every role key needs a
  line), live key KeyAtIssue; then the request signature, then the line signature (Signature, 14). No new 2.5 code.
  The target may be the live key itself.
- Application: a role key already in the roles set keeps its line: a grant naming another head is refused, and a
  reused binding is not checked again for liveness. A first mapping needs a line head not in the ban set (kind 1
  or 2) and (keeper only, from its roster) a live key that is the line's live key and not removed; members take
  the keeper's word for the roster part, as for a ban's removed keys. Several role keys may map to one line.
  Refused on the moderator route with reason 4.
- Use. A ban (action 4) and a dispute freeze (10.7) name line heads: on application every roles item mapped to a
  named head goes out, as a revoke (checkpoint delta code 0), restated ones too (FK-5); a lift brings none back.
  frozen(actor) at the keeper: a role key holds no role while its head is in the ban set or its line is out on the
  roster. Rank (step 6): a target's highest rank is the highest over the role keys of its line, the line being the
  named head (4, 10), the roster line of a live key (5, 6) or a role key's own mapping (2, 13, 14); a code 5 key
  ranks above every role. Delete post (8) names no author and stays as 7.1a point 8 f says. Remove (6) and leave
  (9) name live keys, which a member cannot map to a head without the roster, so they drop nothing from the set
  (pick): neither is refused, the keeper's frozen(actor) makes the line's role keys hold nothing once the line
  is out, and the app sends a revoke beside a remove of a role holder (no order needed, so a restate (FK-5) cannot
  split them); an item left by a leave stays until a revoke, and admin devices offer one. A first mapping is also
  refused (keeper, roster) for a line whose leaf a pending ban's rekey will remove, lifted or not (Amendment 32).
  Open: the join packet state (10.5) lists signed requests, and a role a ban or dispute dropped has no revoke to
  list (a dispute is no request); how a joiner learns that drop is not drafted.
- Sizes: 371 B fits the moderator route frame (179 to 796 B, 7.1a point 2) and 64 of them fit a requests entry
  (23,872 B). The join packet state (8,192 B, guess) holds at most 21 grants of 373 B (33 at 245 B), flagged for
  the roles bytes. No new cap (2.4). Vectors: V65 and V66 remade, V91 proposed (14).

Lift (action 10, Amendment 11): each line head must be in the ban set as kind 1 when the request is applied, or
the request is refused; a line frozen by a dispute (kind 2, 10.7) cannot be lifted. An admin lifts under the
rank rule (outline 3), as it bans; a banned line holds no role, and the owner key signs no lift. A lift takes
the line out of the ban set, and members show its past posts again, except those that delete-all already
turned into tombstones. It does not bring the line back once the ban's rekey has removed its leaf: the line's
live key is then in the removed set (9.2), a rollover needs a live old key (10.3), and the person's app has
wiped the community. The person comes back only through a new invite, as a new line with a new pseudonym, as
any banned person can if an admin sends one. A lift inside the ban window (7.3, setting 0x0003), before that
rekey, does not stop it either (Amendment 32): the rekey removes the leaf of every line a ban named, lifted or
not, and the lift only clears the ban record. So a ban always ends in its rekey, at any size and timing, and a
restated ban and lift, applied in one go with no window between them, give the same result. A request lifting
one line is 211 B, 200 lines 6,579 B (computed).

(profile) Undo of a ban: Kryfo's app holds a new ban on the admin's phone for a short undo time before it signs
and sends it, and an undo inside that time sends nothing. When the admin's phone is the keeper, the keeper applies
the ban only after the undo time. This is app behaviour, not a wire change, and apart from the ban window,
which runs on the keeper after the ban is applied. A mis-tapped ban that went out costs the person a new invite.

A timeout request whose end time is at or before its own time ends the target's running timeout early. It is
218 B, as every timeout request.

Removals need a request of action 6 or 9, except the removals a dispute entry lists (10.7): the dispute is the
authority for those, because the keeper acts on two signed claims, not on its own word.

A request restated after a void (FK-5) keeps its bytes; it is checked against the state at the new term's base,
not at the voided head it names. Removals go first (FK-5). Voided disputes freeze their lines before any restated
ban or lift (10.7, Amendment 45). Then the restated bans and lifts, together, in chain
order: by the position of the voided entry that carried them, and in that entry's order (Amendments 11 and 33).
Then the other requests. So ban, lift, ban stays in that order and the line ends banned, with no special case.
Where two branches hold a ban and a lift of one line head at one position, the lift goes first and the line ends
banned; if the line is not in the ban set when that lift is applied, the lift is refused and its admin is told
over the admin channel (7.2). A wrong ban is then one lift to fix, where a wrong unban would quietly show hidden
posts again. A line a restated ban named loses its leaf as after any ban, lifted or not (Amendment 32).
A restated ban of a line that is no member at the base (a newcomer of the voided branch, FK-7) is applied to the
ban set: its line head is the key it joined with (Amendment 44).
Only that lift moves (Amendment 35): a lift that names a line head more than one branch bans or lifts at its
position goes before the other bans and lifts there. All else at a position goes by branch, then entry order, so
a branch's own ban and lift of a line no other branch names there keep that branch's order. The order is total:
no set of restated requests is refused for its order, and a voided branch cannot stall the restate. Branches go
in the keeper's order; members replay the requests entry the keeper writes, not this sort.

Grants to keeper-capable roles and the voter set come only from the newest owner key (TK-1); which voter sets
stand after a rotation is decided by position (6.1, Amendment 16). "Newest" is read at the request's own position,
as every role is (RO-1): a request signed by an owner key verifies under O(r), r the count of its "made
at" (4.3), and is void when "made at" is at or after the void position of step r+1 (OW-3), the same test 11.2
applies to the starts. So an honest grant O_k-1 made below the void position stands after rotation k, and members
and joiners read it the same way (10.5). The signer picks "made at", and a key that a rotation retires can sign a
grant that names a position below the void position. A keeper that holds step k, a rotation or a transfer with its
pin, therefore applies no new request signed by O(k-1), whatever position it names; the owner signs such a grant
again under O(k). A request signed by the key a transfer reveals is refused. A request
already in the chain below the void position that a void makes the keeper restate (FK-5) is not new: it keeps
its bytes and counts by its own position. Setting field
ids are in 7.3.

### 7.1a Admin channel card (Kryfo profile)
A device on the admin channel (outline 9, 16 item 12) holds, per community, a channel key: an X25519 key that is its
signal identity and the key the channel's 1:1 wraps to it go under. The card binds that key to the role key the
roles log names. Cards are made and checked by the library (ktk_card_sign, ktk_card_check), not by an app's own
Ed25519 code.

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | seat | 1 admin seat, the only one (any other value is refused, Value) |
| 2 | 32 | cid | |
| 34 | 32 | role key | Ed25519: the admin key (the grant's target) |
| 66 | 32 | channel key | X25519: bit 255 clear, u below p, not of small order (the 14 encodings of 2.3 and every other non-canonical one are refused) |
| 98 | 8 | made | the device's clock; not checked |
| 106 | 2 | bundle length | 1 to 8,192 (2.4) |
| 108 | n | bundle | the device's signal card (PQXDH with a last-resort ML-KEM key), opaque to KTK |
| 108 + n | 64 | signature | `Sign(role key, "admin channel card", bytes 0 to 107 + n)` |

172 B plus the bundle. Card hash: `H(LBL("admin channel card") || card)`, over the whole card with its signature.

Seats:
- Admin seat (1), roles 4 and 5. The grant (7.1 action 1) carries the card hash, and a device takes the card only
  while the grant in force for its role key carries that hash. A new channel key needs a new grant. Owner devices sit
  on the channel the same way: each owner device holds an admin key of its own, granted by the owner key like any
  keeper-capable admin. The owner key is not on the channel (the roles set holds no owner key, 9.2).
- No other seat: moderators, and any role without an admin seat, sit on no channel; their
  requests go to the keeper over the community's normal channel (7.1). Seat 2, the earlier limited seat,
  is dropped; the library refuses it like 0 and 3 (16 item 19).

Check order and codes (2.5), as the library checks. The fields are read in order and each is checked where it is
read: version (Version), seat (Value), bundle length (Cap above 8,192, Value for 0); a field cut short is Truncated
wherever it ends, bytes after the signature Trailing. Then cid (Cid), the role key is the grant's target
(Signer), the role key at issue under 2.1 (KeyAtIssue), the channel key (KeyAtIssue), the signature under SIG-1
(Signature), then the grant (Commitment): the given grant hash must be the card hash, which is never zero. The caller gives the grant's target and the card hash field of the grant
in force (bytes 147 to 178 of a grant request); which grant is in force is the chain's (RO-1). KTK does not read the
bundle: the app checks that its signal identity is the channel key. A channel key belongs to one community (MD-2).

Cards travel with the grant: the new admin's device hands its card to the granter in the admin invite, the granter
hands back the cards of the devices on the channel, and after the grant lands any device on the channel passes the
new card on. Each device that takes a card checks it against the chain, so who passed it on does not matter.
Votes, hand-offs, lost reports, proposals and admin requests go to the keeper-capable devices only (role 5; the
keeper is one), never to a relay as themselves. Each community's channel runs on connections of its own, and in
Private on Tor circuits of its own. A restored device has no channel key (device keys never travel in backups), so
it comes back as a new device with a new grant and a new card.

Moderator route (Amendment 38; built, vectors V72 to V74, with the picks the build made where the draft had gaps in
point 8). A role without
an admin seat (7.1: "a moderator") sends its signed request (7.1) to the keeper through the community's door, as a door request of a new type, sealed to the keeper's door key; the keeper answers
through the door as it answers a join. Nothing here is new crypto: the seal, its HPKE info, the door content, the
work gate, the reply tag and the answer's seal are the door's (2.3, 10.1, 10.2, 10.5). One new label: `moderator
answer` (the answer's signature, section 3). "The community's normal
channel" is read as the community's door stream on its relays (relay kinds 4316 and 4317), the one stream every
member can write to and the keeper already reads; the admin channel is not used.

1. Keeper key. The door key of the day (11.2): an X-Wing key whose seed only the keeper holds (the descriptor and
   its door keys are signed by the term key of the current term, and a keeper-capable device that is not the keeper
   publishes none). A moderator takes it from the descriptor it already reads, checks the door key's own signature
   under the term key of a start it holds, and uses the key of its own clock's day; the descriptor carries
   yesterday's, today's and tomorrow's (11.2), and the keeper opens with whichever the content names. No key is published for this route, and nothing names the
   keeper device: after a takeover the new term's door keys are the keeper key.
2. Seal. Exactly the door request's: HPKE X-Wing base mode, one Seal, empty AAD, info
   `LBL("door") || cid || door key id (8) || day u32` (2.3), inside a door content (10.1, 3,584 B, gate type 1 or 2,
   zero-padded inside the seal). Fresh for every try: the HPKE ephemeral (by construction), the reply key seed and
   the reply secret (below), so two tries share no key and no reply tag. The plaintext is door request type 3:

   | offset | size | field | rule |
   | -: | -: | :- | :- |
   | 0 | 1 | version | 1 |
   | 1 | 1 | request type | 3 moderator request (10.2); the moderator reader refuses any other type (Value, point 8) |
   | 2 | 32 | cid | |
   | 34 | 32 | reply secret | random, per try |
   | 66 | 1,216 | reply key | X-Wing public key (2.3), per try; the device keeps its seed until the request ends |
   | 1,282 | 2 | request length | 179 to 796: under 179 Value, above 796 Cap (point 8) |
   | 1,284 | n | request | one signed admin request (7.1), signed by the actor's own role key |

   1,284 B plus the request. Under the door plaintext cap of 2,080 B (2.4) the request is at most 796 B, its body at
   most 618 B: a ban, a lift or a remove on this route names at most 19 lines or keys (a ban of 19 is 788 B,
   plaintext 2,072 B); more go as several requests. Every other action a role without an admin seat may sign fits
   whole (5, 7, 8, 11 to 15; a timeout 218 B, the largest set role 220 B, add role 243 B; 371 B once the line binding of 7.1 is built, which
   still fits). `request hash = H(LBL("door request") || the
   plaintext without padding)` (10.2), unchanged. The reply key and secret are not under the actor's signature:
   whoever copies an applied request out of the chain (7.2) and sends it again learns only "applied", which the
   chain already says.
3. Relay kind and stream. A door event (relay kind 4316) on the door stream, with the tags and the throwaway outer
   key of any door request; no `p` tag, nothing that names the keeper, the moderator or the type. The relay checks
   the gate (10.1) as for a join. The keeper finds it because it already reads every door event: it opens each with
   the door seed of the day the content names and routes type 3 to the check order of 7.1, never to the join queue.
   The relay learns a door event of 3,584 B at a time (and, in Fast, the sender's IP, as for a joiner); it cannot
   tell a moderator request from a join or a rollover.
4. Answer layout and signer ("moderator answer", 209 B):

   | offset | size | field | rule |
   | -: | -: | :- | :- |
   | 0 | 1 | version | 1 |
   | 1 | 32 | cid | |
   | 33 | 32 | request hash | of the copy answered (10.2) |
   | 65 | 16 | request id | of the request inside it (7.1) |
   | 81 | 1 | verdict | 1 applied, 2 refused; other values refused (Value) |
   | 82 | 1 | reason | 0 with applied; with refused: 1 no permission (7.1 steps 5 and 7), 2 rank (step 6, or the target is the owner key), 3 nothing to act on (a lift of a line not banned, a removal of a non-member, a lapsed join, a post the keeper does not know), 4 not valid ("made at" or the roles there; the 2.5 code is not sent), 5 too old (guess: "made at" older than the keeper's limit, none written yet) |
   | 83 | 46 | head | applied: the head of the requests entry (7.2) that carries it; refused: the keeper's head at the check |
   | 129 | 8 | time | |
   | 137 | 8 | signer kid | the term key of the current term |
   | 145 | 64 | signature | `Sign(term key, "moderator answer", bytes 0 to 144)` |

   Signed by the term key, as the certificate and the join packet are: the moderator holds the starts and checks it
   there (signer kid of a start it holds at the head's rotations and term, then the signature). A reason is a hint
   for the app's wording; the verdict is what counts.
5. Which moderator key. The reply key of the try (2: an X-Wing key made per try), never the actor's Ed25519 role key
   (no conversion). The answer is sealed as a join packet is (2.3, info `LBL("join packet") || cid || request
   hash`, the same info the rollover answer already shares): the request hash covers the type byte and the reply key
   is single use, so no answer can be read as another kind. Wire form as 10.5: enc (1,120) then the HPKE ciphertext
   of the answer zero-padded so the two fill 2,048 B (8.7); a device refuses any other length and padding that is not
   zero (Padding). It goes as a door answer (relay kind 4317) under the relay write key of the start in force, with
   the `r` tag of the try's reply secret (10.2), so only the keeper can post it. The moderator's device asks the door
   stream for the reply tags of its open tries only.
6. "Applied" is answered too. The keeper answers every type 3 copy whose request it checked, applied or refused, so a relay
   sees one answer per request whatever the outcome, and the device can stop resending without reading the chain.
   The requests entry stays the authority: the device takes "applied" as done once its head reaches that entry and
   the entry carries the request id; an "applied" the chain does not bear out counts as not applied. A copy whose
   request is cut short, for another cid, or whose signature does not verify gets no answer: the keeper signs and
   posts nothing for bytes the actor did not sign.
7. Where the moderator's device keeps a request (profile; AO-4, store before seal). The signed request is stored
   first, in a device-only outbox row of its own kind (Kryfo: a new ktk_out kind, kKtkOutModRequest, in kKtkOutKept
   so prune never takes it while open), never as an admin channel row. Per try the row keeps the reply key seed, the
   reply secret, the door key id and day; the sealed content is not kept past its door day, since the door key
   changes daily and at a takeover: each try reseals the same request bytes (same request id) to the door key of
   the day, with a fresh reply key and secret. A "refused" answer on any try's tag ends the request. An
   "applied" answer stops the tries, but the row stays until the request id is seen in a requests entry (6). With
   no answer the request ends after 7 days (the door queue's limit, 10.2), and the app says it was not sent. The
   reply seeds are wiped when it ends. The row is device state: in no backup, scrubbed with the KTK tables, not in
   the decoy. Keeper side: it dedups by request id; a copy of a request it applied gets "applied" again, a copy of
   one it refused gets "refused" again: it keeps the ids and verdicts of refused requests for 7 days (guess), keeper
   device state only, no backup, as the door queue. Neither side keeps a list of who moderates or a log of actions.
8. Picks of the build:
   a. Type: the moderator reader refuses any request type but 3 with Value (so 1, 2 and 4 are Value there); the
      join reader keeps RefusedType (10) for types 3 and 4. The keeper opens a door content once and routes on byte 1.
   b. Reason: "applied" needs reason 0, "refused" needs 1 to 5; anything else is Value.
   c. Length: 179 B is the floor (a leave, 178 B, is Value). Actions 11 to 15 are not taken until the roles bytes
      are built (the 7.1 parse refuses an action above 10 with Value), so today the route carries actions 1 to 10.
   d. "Bytes after the request" (Trailing) means a byte inside the request length frame after the 7.1 request.
      Non-zero bytes after the plaintext are Padding; a zero byte after an unpadded plaintext is Trailing.
   e. Permission and rank (the 7.1 check order), the keeper's dedup by request id (7 days), the 7-day try limit,
      the closed door for joins only and the outbox row are app and keeper state, not the library's.
   f. Owner-only actions on this route (as built in the Kryfo app). Until role keys map to lines (7.1, role key to line), the keeper refuses on
      this route a ban (4) and a remove (6) from every actor, and a timeout (5) and a delete post (8) from every
      actor but the owner key, admins included, right after the permission step, with reason 1 (no permission); a
      refused delete post is reason 1, not 3. A timeout's target is a member key and a post names no author, so the
      rank rule (step 6) cannot be checked there; the owner outranks every role.
9. Admin log pages (log pages over the sealed moderator route).
   A holder of bit 10 (7.1) without an admin seat gets admin log pages from the keeper over this route. How
   (reading of this edit, not decided): it asks through the door as on this route, sealed to the door key of the
   day with a fresh reply key and secret, and the pages come back as door answers sealed to that reply key. Bytes owed (16 item 19): a page fits neither the request frame (179 to 796 B)
   nor the 209 B answer, and no type or layout is drafted. The "no log of actions" of point 7 is the route's own
   state; the pages are the log the admin channel already holds.

10. Admin log pages, BYTES DRAFT (decided route: pages for a bit 10 holder travel over this sealed route; bytes
   draft, not built, no vectors yet). This point adds to point 9 and does not change points 1 to 8: the moderator reader
   still refuses type 4 with Value (8a, V74), and the join reader still gives RefusedType (10) for it.
   Decided picks: one 2,048 B page per
   request (not 8,192 B); no reasons in pages until a reason path is decided (f); W = 1 hour, older
   refused with reason 5 (b2); holders with an admin seat may use this route too (b5); "everything about" a person:
   the app asks once per key it knows until the keeper matches by line (f; the line mapping of 7.1). The rate of 30
   a minute and the entry caps stay guesses.

   a. Request, door request type 4 ("log page request"), 1,435 B, one size. Sealed, carried and gated exactly as
      type 3 (points 1 to 3): door content 3,584 B, door key of the day, `r` tag of the try's reply secret. A new
      request per try: fresh reply key, reply secret, request id, time and signature. Nothing is resent as is.

      | offset | size | field | rule |
      | -: | -: | :- | :- |
      | 0 | 1 | version | 1 |
      | 1 | 1 | request type | 4 log page request; the log reader refuses any other type (Value) |
      | 2 | 32 | cid | |
      | 34 | 32 | reply secret | random, per try |
      | 66 | 1,216 | reply key | X-Wing public key (2.3), per try (KeyAtIssue as type 3) |
      | 1,282 | 8 | holder kid | kid of the holder's role key (1.4) |
      | 1,290 | 16 | request id | random, per try |
      | 1,306 | 8 | time | the holder's clock |
      | 1,314 | 8 | cursor | 0: from the newest entry; else entries with seq at or below it |
      | 1,322 | 1 | filter | 0 all, 1 about (the entry's subject is the filter key), 2 done by (the entry's actor kid is the filter key's kid); other values Value |
      | 1,323 | 32 | filter key | all zero with filter 0, not all zero with 1 and 2 (else Value) |
      | 1,355 | 8 | from time | 0: no bound |
      | 1,363 | 8 | to time | 0: no bound; with both set, from at or below to (else Value) |
      | 1,371 | 64 | signature | `Sign(holder, "admin log request", bytes 0 to 1,370)` |

      Unlike type 3, the signature covers the reply key and secret: a page is not public, so nobody who copies a
      signed request can point its answer at a key of their own. The label keeps it from ever verifying as a 7.1
      request. `request hash = H(LBL("door request") || the 1,435 B)` (10.2). A cut request is Truncated; bytes
      after it inside the plaintext must be zero (Padding), as for type 3.

   b. Keeper checks, in order (keeper state, not the library's, except the signature):
      1. The library opens and parses it (ktk_door_open gives RefusedType 10 for byte 1 = 4, then the log call).
         The holder kid must name a key the keeper's roles view holds (a role key the roles log names, the owner
         key, a code 5 key), or, where the everyone role has bit 10, a member key on its roster; the signature must
         verify under it (Signer, Signature). A request that fails here gets no answer: the keeper signs nothing
         for bytes no member signed.
      2. Time, as the moderator route's reasons: more than D (5.6) ahead of the keeper's clock: refused, reason 4;
         older than W = 1 hour (shorter than the route's 7 days because a page is wanted now): refused,
         reason 5. The answer carries the keeper's time, so a holder with a clock off by more than W can try again
         with its time set from it.
      3. Replay: a request id seen within W plus D: no answer.
      4. Rate: more than 30 requests a minute from one holder kid (guess): no answer; the app tries again later.
      5. Permission: bit 10 in B (7.1 check order step 3) at the keeper's current roles, read now, not at a "made
         at" position (as the route picks); the owner key and code 5 hold every bit; a banned line
         holds no role, which reaches a role key only once role keys map to lines (the route picks' "until roles
         map to lines"; the same gap as the moderator route has today). Rank is irrelevant and room overrides do not apply (the log is community-wide, E = B).
         Without bit 10: refused, reason 1. A holder with an admin seat may use this route too; its app reads the
         log on the admin channel.
      6. Page: newest first, entries with seq at or below the cursor (all, for cursor 0) that match the filter and
         lie in the time bounds, as many as fit, at most 8 and 692 B of entries.

   c. Entry (83 to 307 B), as the keeper's admin log holds it:

      | offset | size | field | rule |
      | -: | -: | :- | :- |
      | 0 | 8 | seq | the keeper's log number, from 1, one per entry |
      | 8 | 8 | time | the header time of the entry that applied it; for kind 0x80, of the rekey that admitted it |
      | 16 | 16 | request id | of the 7.1 request; zero for kind 0x80 |
      | 32 | 1 | kind | the 7.1 action 1 to 15, or 0x80 joined at the door; other values Value |
      | 33 | 8 | actor kid | the request's signer kid; zero for kind 0x80 |
      | 41 | 32 | subject | below |
      | 73 | 8 | value | below, else 0 |
      | 81 | 1 | text length | 0 to 64 |
      | 82 | n | text | text (1.1 rules for a name); only kinds 3 and 11, else length 0 |
      | 82 + n | 1 | reason length | 0 to 160 |
      | 83 + n | m | reason | UTF-8 in NFC, no zero byte; 0 until a reason path exists (see f) |

      | kind | subject | value | text |
      | :- | :- | :- | :- |
      | 1 grant role, 2 revoke role | target key | role code (1.4), 0 for 2 | |
      | 3 setting | zero | field id (7.3) | the new name for 0x0100, a room slot's name, a section slot's name; else empty |
      | 4 ban, 10 lift | one line head per entry | 4: delete-all (0 or 1); 10: 0 | |
      | 5 timeout | target key | end time | |
      | 6 remove | one pseudonym key per entry | 0 | |
      | 7 approve join | the pseudonym key admitted | 0 | |
      | 8 delete post | stream id (16) then post id (16) | 0 | |
      | 9 leave | the member's pseudonym key | 0 | |
      | 11 set role, 12 delete role | zero | role id | 11: the role's name |
      | 13 add role, 14 remove role | target key | role id | |
      | 15 channel override | zero | room index x 256 + role id | |
      | 0x80 joined at the door (keeper only, no request) | the joiner's pseudonym key | 0 | |

      Kinds 1 to 15 come from requests entries, which a holder that held that epoch can check by request id
      against its own replay; kind 0x80 and every reason are the keeper's word. Entries carry keys, never member
      names (kinds 3 and 11 carry the community, room, section or role name set):
      the holder's device shows the names it knows (app). Pages never carry invite tokens and their use, the
      ask-to-join queue and its notes, appeals, refused requests, rollovers, IPs, contacts or member names. Lockdown on and off
      (app) are setting entries until a lockdown action exists.

   d. Answer ("admin log page", 220 B plus the entries, at most 912 B):

      | offset | size | field | rule |
      | -: | -: | :- | :- |
      | 0 | 1 | version | 1 |
      | 1 | 32 | cid | |
      | 33 | 32 | request hash | of the request answered |
      | 65 | 16 | request id | of that request |
      | 81 | 1 | verdict | 1 page, 2 refused; other values Value |
      | 82 | 1 | reason | 0 with a page; with refused 1 no permission, 4 not valid or 5 too old; other values Value |
      | 83 | 46 | head | the keeper's head when it read the log |
      | 129 | 8 | time | the keeper's clock |
      | 137 | 8 | next cursor | seq of the next older matching entry; 0 none (refused: 0) |
      | 145 | 1 | count | 0 to 8 (Cap above; refused: 0) |
      | 146 | 2 | entries length | 0 to 692 (Cap above); the entries fill it exactly (Truncated, Trailing) |
      | 148 | L | entries | count entries, seq strictly falling and at or below a non-zero cursor (Order), each matching the request's filter and bounds (Value) |
      | 148 + L | 8 | signer kid | the term key of the current term |
      | 156 + L | 64 | signature | `Sign(term key, "admin log page", bytes 0 to 155 + L)` |

      Sealed as the moderator answer (point 5): HPKE to the request's reply key, info `LBL("join packet") || cid ||
      request hash`, zero-padded inside the seal so enc and ciphertext fill 2,048 B (912 B of plaintext room); any
      other length or non-zero padding is Padding. Posted on 4317 under the relay write key with the `r` tag, one
      answer per request, refused or not. Every log read is one door event of 3,584 B and one answer of 2,048 B,
      as a moderator request is: by size and form a relay cannot tell them apart, and size says nothing about the
      page. It still sees each round trip and its timing (and, in Fast, the holder's IP), so a run of requests in
      a row hints at someone paging, as point 3 says for the route. A page
      holds at least two entries of the largest size, and 8 of the plain ones (83 B).

   e. State. Keeper: the pages come from the admin log it already holds (ADMIN-GROUP item 4); it keeps the request
      ids it answered for W plus D and a counter per holder kid for a minute, in memory only, never on disk, in no
      backup, on no channel; a keeper restart forgets them (a replay after it gets one more answer, sealed to the
      same reply key). No record of who read the log, which page or which filter. Holder: per try the reply
      seed and secret in memory until the answer or W, then wiped; pages in memory for the open screen only. A
      cursor is a seq, so no session lives on the keeper. After a takeover the new keeper's log may number entries
      another way: when the answer's head shows a new term, the holder starts again from cursor 0.
   f. Open (two answers decided: no reasons until then; ask per known key): reasons have no wire path yet (no 7.1 body and no type 3 frame carries one, and "a reason on every mod
      action" is not decided, PLAN-0.7); the reason field stays empty until one is decided. Filter 1 matches one
      key, but one person shows up under several: a ban or lift names the line head, a timeout or remove the live
      key, which differs after a rollover. "Everything about" a person needs the keeper to match by line (open,
      with the "roles map to lines" work); until then the app asks once per key it knows.
   g. Calls (built; ABI 4, additive, 84 to 88 exports, 89 with the certificate issue call). This point is built from
      here on; the "not built, no vectors yet" of point 10 and the V86 row's 307 B (14) are older text. The library holds no state: the
      keeper's clock, bit 10 and the answered ids are inputs, the verdict is the library's; the rate per holder
      kid (b4) stays in the app.
      1. `ktk_log_request` (holder, one try): cid, door key of the day, day, gate, holder seed, time, cursor,
         filter, filter key, from, to. Makes the 1,435 B request of a with a fresh reply seed, reply secret and
         request id from the OS's randomness, signs it ("admin log request"), seals it to the door key as a join
         and pads it to the 3,584 B door content. A filter or bound out of rule is Value. Out: door content,
         request, request hash, request id, reply seed, reply secret, reply tag (the page's `r` tag), door key id.
         The app keeps the seed and request until the page comes or W passes, then wipes them (e).
      2. `ktk_log_open` (keeper, after `ktk_door_open` gives RefusedType 10 for byte 1 = 4): opens and parses the
         request (b1 without the signature, as `ktk_mod_open`); another type is Value, a cut request Truncated,
         non-zero bytes after it Padding, another cid Cid, a reply key not at issue KeyAtIssue. Out: the request,
         its hash, holder kid, request id, time, cursor, filter, filter key, from, to, day, reply tag, gate. The
         app looks up the key the holder kid names (b1) before the next call.
      3. `ktk_log_page` (keeper): cid, term seed, holder key, request, now, may read (1 when the key holds bit 10
         at the keeper's current roles, the owner key and code 5 always; 0 otherwise; other values Value), the
         request ids answered in the last W plus D, the keeper's head, and the log's entries in any order. Checks
         in the order of b: a kid that is not this key (Signer) or a bad signature (Signature): no answer; time
         more than D ahead: refused 4; older than W: refused 5; a seen id: Value, no answer (b3 after b2, so a
         replay older than W is refused 5 again); may read 0: refused 1. Else the page of b6, chosen by the
         library from the entries given, so the app cannot break the filter, cursor or size rules; a seq given
         twice is Order. Until a reason path is decided (f) an entry with a reason is Value at the builder; the
         reader still takes reasons up to 160 B. Signed by the term key ("admin log page"), sealed and padded as d,
         answer time = now. Out: verdict, reason, sealed page (2,048 B, kind 4317), reply tag, count, next cursor.
      4. `ktk_log_page_open` (holder): cid, reply seed, the request as sent, the term key of a start held at the
         head's rotations and term, sealed page. Checks d in full (length and padding Padding, another request
         hash or id Value, caps Cap, entries c, Order, filter and bounds Value, signer kid Signer, signature
         Signature). Out: verdict, reason, head, time, next cursor, entries newest first.
      Routing: `open_door` gives type 4 its own door item (log); the moderator reader still refuses type 4 with
      Value (8a, V74) and `ktk_door_open` still gives RefusedType 10. Vectors V85 to V87 are made and the core
      matches them byte for byte (vectors/adminlog/adminlog.json, library built). Open (pick): V86's page 2
      after the no-reason change holds two 147 B entries with next cursor 58, though entry 58 would fit, so it
      does not show "as many as fit"; either a new page 2 (four 147 B entries plus a next cursor, recommended) or
      next cursor 0. The vector stays as it is until the pick.

Trap (Kryfo app): a moderator request must never be stored as an admin channel row. request() stores a
kKtkOutRequest row and flush seals every such row to the keeper-capable devices; a moderator's request stored that
way would go out over the admin channel once that device became an admin. kKtkOutModRequest rows are not channel
rows: flush never takes them, and a row open when its device is made admin stays on this route until it ends.

Decided for the moderator route:
- A closed or flooded door. The relay never refuses all door events: it keeps a minimum door rate (profile, guess,
  value not set yet) for kind 4316 whatever the descriptor's door rate says, so moderator requests, and rollovers
  (10.3), never stop. A door rate of 0 (11.2) closes the door to joins only, at the keeper: the keeper refuses
  joins and still opens and answers type 2 and type 3. Except a frozen community: after an owner dispute the relay
  refuses its door events (relay freeze, 4.3). The route keeps the door stream; no stream of its own, so a
  relay learns nothing beyond a door-sized event, its size and its timing.
- The answer's size. A moderator answer is padded to 2,048 B (point 5), always. In a deeper tree a join packet is
  bigger, so there a relay can tell by size alone that a 2,048 B door answer is no join packet; that is accepted.

### 7.2 Requests entry (type 0x04) plaintext
`count u16 (1 to 64) || count x (length u16 || request)`. The keeper's order inside the entry is the order of
application (outline 8.2). A request refused at application is not written; the sender is told over the admin
channel. A request id appears at most once in one requests entry; the keeper's library refuses to sign an entry
that carries one twice (Value; as built).

Request signatures sit inside the sealed body, so they are part of the requests entry's id. That is safe: only
the term key holder writes the entry, so only it could make two versions of it (SIG-2 is about third parties).

### 7.3 Setting ids
| range | meaning |
| :- | :- |
| 0x0000 | refused |
| 0x0001 to 0x00FF | core: read by KTK itself |
| 0x0100 to 0x03FF | profile (Kryfo); another application may give these its own meaning |
| 0x0400 to 0x04FF | room slots: room index = id minus 0x0400, the room index u8 of the join packet (10.5) |
| 0x0500 to 0x053F | section slots (profile) |
| 0x0540 to 0x7FFF | unassigned: refused at application; a device that meets one in a checkpoint or join packet stops as for an unknown type |
| 0x8000 to 0xFFFF | kept and ignored |

A setting request with a value of the wrong length, or out of range for its id, is refused at application and
not written (7.2). In version 1 any admin may set any id (action 3); the owner key signs none of them.

| id | name | value | default when unset | status |
| :- | :- | :- | :- | :- |
| 0x0001 | minimum protocol version | u8, at least 1 | 1 | outline 12 |
| 0x0002 | freshness bound F, minutes | u16, 60 to 720 | 180 | guess (outline 14, open item 8) |
| 0x0003 | ban window, seconds | u16, 0 to 600 | 0 up to 1,000 members, 60 above | guess (outline 14, open item 8) |
| 0x0004 | leave and removal batch interval, seconds | u32; 0 at once | by size, outline 7.3 | guess (outline 7.3) |
| 0x0005 | clock period P | reserved and refused: P is in the genesis (4.1) | | Amendment 8 |
| 0x0100 | name | text, 1 to 64 B | empty | profile |
| 0x0101 | description | text, 1 to 512 B | empty | profile |
| 0x0102 | avatar | blob id (32), blob key (32) | none | profile; media format in the Kryfo profile |
| 0x0103 | ask to join | u8, 0 or 1 | 0 for a private tree, 1 for public and official | profile; the Kryfo app sets it at creation: 0 for a public channel, 1 for public groups and communities. While it is 1 no reader capsule is sealed (10.8) |
| 0x0104 | anti-spam level | u8, 1 low to 4 highest | 2 (guess) | profile |
| 0x0105 | slow mode, seconds between posts | u32; 0 off | 0 | profile |
| 0x0106 | DMs from members | u8, 0 or 1 | 1 (guess) | profile |
| 0x0107 | public link | standing invite token (32), reader key L (32): 64 B | none: no reader capsule | profile (Amendment 36); set by the keeper at creation of a public or official community, replaced by an admin's link reset, which the keeper follows with a rekey (10.8). The link format around it is the profile's |
| 0x0400 + i | room slot i | room slot value below | empty slot | profile |
| 0x0500 + i | section slot i | display order u16, name text (64): 66 B | empty slot | profile |

T, the succession step and the vote wait are not settings: they are signed fields of the owner term start (6.1).

Room slot value (90 B):

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 16 | room id | random; once a slot holds a room id, setting it to another id is refused |
| 16 | 1 | kind | 1 announcements, 2 group, 3 channel |
| 17 | 1 | flags | bit 0 members only (its own small tree, not laid out in version 1), bit 1 archived; other bits zero |
| 18 | 1 | post role | lowest role code that may post (1.4), 1 to 5. Kind 1: 4 or 5, a lower one refused at application (Announcements is admins only; library check owed). The Kryfo app makes a group with 1 (every member, decided) and a channel with 4 (profile, pick, not decided yet) |
| 19 | 1 | section slot | 0 to 63, 0xFF none |
| 20 | 2 | display order | |
| 22 | 4 | slow mode, seconds | 0: the community's value |
| 26 | 64 | name | text |

Unsetting a slot empties it. Open rooms are keyed from the root (8.5), so emptying a slot hides the room and
changes no key. A setting request with a room is 272 B, with a name 246 B (computed, V26).

## 8. Rekey, wraps, parts, keys from the root

### 8.1 Rekey header (entry type 0x0A, clear)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 16 | salt S | first 16 B of `HKDF(fresh root, salt = 16 random B, LBL("rekey salt"))`: the keeper's random salt drawn twice still gives two fresh roots two salts |
| 16 | 1 | rekey kind | 1 path (removals, leaves, joins (8.2), an old leaf after a rollover), 2 repair (FK-6; with history on, its voided epoch links go in parts of type 7), 3 rebuild (7.4, also the first keying of a new tree), 4 grow (8.9) |
| 17 | 4 | display epoch number | display only (1.5) |
| 21 | 1 | tree depth | log2 of the capacity, 1 to 18; for kind 4, one more than the depth in force; never lower than the depth in force (8.9) |
| 22 | 4 | wrap count | all wraps in all parts |
| 26 | 2 | part count | top part first, then buckets that have parts |
| 28 | 32 | parts root | RFC 6962 Merkle tree hash (with SHA-256), one leaf per part: that part's item bytes, concatenated, without header, prefix or padding; parts in the order of 8.4 |
| 60 | 32 | read-auth public key | (profile) the x-only key of the read-auth key pair from this rekey's read-auth seed (8.5) |
| 92 | 16 | KCV | 8.5 |
| 108 | 1 | history link length | 0 or 80; 80 exactly when history is on, except the tree's first keying, which has no previous epoch |
| 109 | 0 or 80 | history link | history on: the previous epoch's content key and history secret sealed under this epoch's history secret (8.5) |

Entry size 344 B with history off, 424 B with it on (computed). The new epoch's id is this entry's id. Nothing
in this body depends on that id (Amendment 1): every field is computed from the new root R, the salt S, the
header's prev and period, and cid; what each key takes is in 8.5.

Part count counts every part under the parts root, type 7 parts included, never rebuild seal parts (10.6). For
kinds 1, 3 and 4 the wrap count and part count are both zero or both above zero, and part count is at most wrap
count. A grow has wrap count 2 and part count 1 (8.9). For kind 2 the wrap count is at least 1 and the part count
from 1 to wrap count + 1 (the type 7 part holds no wrap). A repair that would leave no member is not made: the
keeper rebuilds (7.4).

### 8.2 Wraps
| kind | item | size |
| -: | :- | -: |
| 1 rekey, 2 digest, 3 cover | child node u32, AEAD ciphertext of the 32 B parent key (48) | 52 B |
| 4 repair | child node u32, key hint (4), AEAD ciphertext (48) | 56 B |

- `WK = HKDF(ikm = U, salt = S, info = LBL("wrap") || cid || kind u8 || context (32) || child u32)`, where U is
  the wrapping key (the child's key, or for a repair wrap one held version of it), S the object's salt, and
  context the rekey's prev (rekey and repair wraps) or the digest's end head entry id (digest and cover wraps).
- AAD = `cid || kind || context || child`. Nonce zero.
- Key hint = first 4 B of `H(LBL("key hint") || U)`: a member tries only repair wraps whose hint matches a key it
  holds. A hint says nothing about U to anyone without U.
- Node ids are heap order: root 1, children 2v and 2v + 1, leaf j at capacity + j. A grow renumbers them (8.9).
- Path rekey (kind 1): every fresh node is wrapped under each of its children that has a member under it; a
  child with no member under it gets no wrap. So the relay sees which subtrees on the rekeyed paths are empty.
  Accepted for version 1, to be looked at again after the outside review. The grow keeps
  its two wraps (8.9).
- Root-only rekey (kind 1 with no leaf removed and none joined): node 1 alone takes a fresh
  key, wrapped under node 2 and node 3 where a member sits below (two wraps, one when only one side has
  members). The operation hash binds the two empty lists as any path rekey binds its lists. Every member keeps
  its path and applies it as any path rekey. It is the rekey of a link reset (10.8); a keeper makes it only when
  the tree has a member.
- In a repair rekey (kind 2) every wrap is kind 4, a wrap under a fresh child key included, so every type 1 item
  of a repair is 56 B.
- Versions in a repair (FK-6, Amendment 37): a fresh node is wrapped under every version of a child's key from the
  base on that a member held, in the base or in a state with a member under that child. A version no member held is
  left out. The held keys of the repair's `rekey op` are exactly these versions (3). Wrapping a fresh child's
  parent under the child's fresh key instead of its old versions, which would fail closed for a member that misses
  a level, was considered and not taken: the member rule of 8.4 covers that case.
- Repair period (FK-6, Amendment 41): the repair's period is at least the period of every voided rekey it repairs:
  the keeper stamps its time as 5.6 stamps a start, `max(clock, P x that period)`. A voided entry whose time is more
  than D after the keeper's clock was applied by no member (5.6) and is left out of the states the repair is planned
  from. Stamped at its base's period instead, a repair after a fast-clock keeper (within D) would sit below the
  period of members that applied the voided rekey, and they could never take it.
- Where the keeper cannot repair in place (this version: a voided grow or a voided rebuild), the fallback is a
  rebuild (7.4), as above the repair limit.
- Rebuild after a void (Amendment 48: rebuild now, two calls; built). A keeper that holds only the voided branch's tree (it keeps no
  base tree, as the Kryfo keeper blob does not) repairs by a rebuild (7.4, rekey kind 3) that rests on the resolved
  epoch: prev is the resolved head, stamped as a repair (Amendment 41: at or above the period of every voided rekey
  its store holds within D, never before the head), over the lines the resolved chain keeps (the base lines minus
  restated and pending removals; the old key of every voided rollover shut out, Amendment 43), every key fresh. With
  history on its link carries the resolved epoch's keys, read back through the voided rekeys' own links; voided
  epochs get no voided-epoch links, so posts sent only in a voided epoch stay unreadable to later joiners. Members
  that hold a voided epoch take it by the rescue rule (6.1). It seals to every member
  (10.6) instead of a few repair wraps; rebuilds after a real void are rare. (profile) Two library calls: the repair
  stamp first (its period is stored as the keeper's floor before anything is signed, 5.6), then the rebuild. The
  digest window of the voided epoch is dropped (open a new one); a resent rollover is applied as a join only (its
  old leaf is not a line kept); later entries of the term are stamped from the repair's period (Amendment 46). An
  in-place kind 2 repair stays the rule for a keeper that holds the base tree; a keeper blob that keeps it is later
  work, only if rebuild cost matters.
- Newcomers of a voided branch (FK-7): every leaf a voided branch let in, public or private, is no member after the
  repair. The keeper names them to the repair, which gives every node on their paths a fresh key; a keeper that does
  not know every join of a voided branch rebuilds instead (7.4). A repair joins no one: the joined count in its
  `rekey op` is 0 (3). (profile) In a public community the app of a device shut out this way sends its join request
  again by itself. The device of a voided rollover sends its rollover again, not a join (Amendment 43).
- Pending removals (FK-6, Amendments 39 and 42): a removal, leave or ban (lifted or not) at or below the base whose
  leaf is still a member of the base tree is pending, because its path rekey (kind 1) went out only in a voided branch, or not yet. The
  repair shuts it out with the restated removals: the keeper names every such leaf to the repair, so every node on
  its path takes a fresh key and no key the leaf held wraps one. Named by the restated removals alone, a member that
  a voided rekey had already shut out would be a member again and open the repair with the leaf key it held at the
  base. A removal that only a voided branch made and that the restate refuses (7.1) is neither: that leaf stays a
  member, as at the base. The removed leaves in the repair's `rekey op` (3) are the restated and the pending ones,
  ascending, once each. The keeper derives the list from the chain at the base: every line a ban named, lifted or
  not, and every key a removal or leave named, at or below the base, whose leaf is still a member of the base tree;
  never from a queue (a new keeper holds none, 10.2). Read from the ban set alone, a ban lifted inside its window
  before its rekey would leave the banned line a member, against Amendment 32 (Amendment 42).
- A rollover in a voided branch (FK-5, Amendment 43) is restated as the removal of its old leaf, under the request
  it holds; its new leaf is a newcomer of that branch. The new device sends its rollover again, the same bytes
  (10.3), never a join of its new key. The restated removal of the old leaf does not put the old key in the removed
  set; a ban that names the line does (9.2), so a banned line's rollover is refused at 10.3 and an innocent one is
  taken.
- Joins. A private tree takes every join in a path rekey, beside any removals. A public tree hands a joiner the
  current path, except with history off in a period that already had a rekey: that join goes into a path rekey
  too, so the joiner opens nothing of the period's earlier epochs. So does a public join with history off at a
  leaf below a node that still holds a root a grow kept (8.9), in any period: the joiner would hold that root at
  its period and read what members not yet past the grow still send in the old epoch. Such a node is on the left
  edge (node 2 after one grow, nodes 2 and 4 after two) and holds it until the node gets a fresh key (a path rekey
  through it, a repair, a rebuild). A keeper that cannot tell, as after a reload of its state, takes the period
  as one that had a rekey and every inner node of the left edge as one that holds an old root.

### 8.3 Buckets
Wraps whose child is in the top 6 levels go in the top part (bucket 0xFF); the rest by level-6 subtree into
buckets 0 to 63. Items in a part are sorted by child node, then by key hint (repair wraps), then by ciphertext,
that is by the bytes of the item. Cover wraps (9.4) are bucketed the same
way. Two buckets hold no wraps: 0xFD for missed-epoch list parts (9.4) and 0xFE for rebuild seal parts (10.6).
After a grow (8.9) the buckets follow the new numbering.

### 8.4 Part
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | part type | 1 rekey, 2 daily digest, 3 running digest, 4 missed-epoch list (9.4), 5 cover wraps (9.4), 6 rebuild seal (10.6), 7 voided epoch links (8.5) |
| 2 | 32 | cid | |
| 34 | 32 | object id | the rekey's entry id, or the digest id (9.1) |
| 66 | 8 | window end | digest parts (types 2 to 5): the window's end time; rebuild seal (type 6): the leaf; other rekey parts: 0 |
| 74 | 1 | bucket | 0 to 63, 0xFF top; 0xFD for type 4; 0xFE for type 6 (index 0, count 1) |
| 75 | 1 | index | part i of the bucket |
| 76 | 1 | count | parts in the bucket |
| 77 | 2 | item count | |
| 79 | 2 | prefix length | |
| 81 | m | prefix | top part 0 only: for a digest, the digest header (9.1); then, when the parts root has two or more leaves, the leaf list below |
| 81 + m | | items | as the part type says |
| | | padding | zero bytes to the size class (8.7) |
| end - 64 | 64 | signature | `Sign(term key, "part", everything before)` |

Voided epoch link parts (type 7) go in bucket 0xFF, index 0, count 1: at most 64 items of 112 B, one part. Every
member needs them, as it needs the top wraps (outline 6), so they share the bucket everyone fetches. A part is
named by (part type, bucket, index), never by (bucket, index) alone: "top part 0" always means the part of the
first group (type 1, 2 or 3) at bucket 0xFF, index 0, and only that part has a prefix. A type 7 part has prefix
length 0, and its count field counts type 7 parts only.

Order of the parts under a parts root, one leaf per part: by group, then within a group the top part 0xFF
first, then the other buckets ascending, each bucket by index. The groups, in order: wrap parts (type 1 in a
rekey, type 2 or 3 in a digest), voided epoch links (type 7), cover wraps (type 5), the missed-epoch list (type
4). A plain rekey has the first group only; a repair rekey with history on has the first two; a digest with a
list has the first, third and fourth. Ordering by (bucket, index) alone would not separate two part types in
one bucket.
Leaf list: one 35 B item per part under the parts root, in the order above: part type u8, bucket u8, index u8,
and the RFC 6962 leaf hash of that part's items (SHA-256 of 0x00 and the items). Its tree hash must equal the
parts root. For a rekey it has exactly part count items; the items of one (type, bucket) carry the indexes 0 to
count - 1. With one part the list is empty and the parts root is that part's own leaf hash. A path rekey with
100 parts carries 3,500 B of list, the largest rebuild about 14.6 KB.

A member accepts a part only if: the signature verifies under the term key of the object's term; the object is
one it holds; the items are in the object's parts root (checked against the part's entry in the leaf list of top part 0); and, for
a digest part, (cid, window end) is not older than the newest it accepted, so parts of two windows never mix.
Rebuild seal parts (type 6) are the one exception to the parts root: they are not in it and not in the rekey
header's part or wrap count, and are checked as 10.6 says (Amendment 9).
A member takes a repair (kind 2) only with every type 1 part its leaf list names at the top bucket and at the
member's own bucket, the leaf list read from the signed top part 0; a withheld part is fetched, not skipped. A
fresh node is wrapped under its children's old versions, so a missing level would leave a stale key on a path that
still opens the root. Until the member has them the answer is NotHeld (29). (profile) Kryfo's app does not read
that answer from a repair as a removal: it fetches the parts the leaf list names, from other relays too, and tries
again.
A relay checks a part as a member does, without opening anything: the envelope, an object it holds that is
valid or signed in its term, the signature under that term's key, the item sizes and zero padding where they
are fixed, and, once it holds top part 0, the part's entry in its leaf list. For type 6 the object is a held
kind 3 rekey and the window end field equals the leaf in the item's first 4 B. A part of an object it does not
hold yet is kept pending (6.1). A relay does not apply the window rule of digest parts.

Relay tags (relay profile): a rekey's parts travel as relay kind 4312 (part types 1, 6 and 7),
a daily digest's as 4313 (2, 4, 5), a running digest's as 4314 (3, 4, 5); a part of another type under a kind is
refused. The `b` tag is the part's own, read from its head: "t" for bucket 0xFF, "0" to "63" for the wrap buckets,
"l" for a missed-epoch list part (0xFD), and "s" and the leaf in decimal for a rebuild seal part (0xFE, the leaf of
the window end field, below 2^18). Each has one written form: no sign and no leading zero. A relay refuses a part
whose `b` tag is not the one its head gives. The `o` tag is the first 16 B of the object id in lowercase hex, so a
member fetches only the parts of the objects it needs.
Wraps that fail to open are an error; the member then checks the KCV and stops sending on a mismatch.

### 8.5 Keys from the root
For epoch E at period p, with root R = R(E, p):

| key | derivation | notes |
| :- | :- | :- |
| content key CK | `HKDF(R, salt = cid, LBL("content") || ER)` | post keys |
| log key LK | `HKDF(R, salt = cid, LBL("log") || ER)` | sealed entries (5.3) |
| room key | `HKDF(R, salt = cid, LBL("room") || room id (16) || ER)` | |
| mention seed | `HKDF(R, salt = cid, LBL("mention") || ER)` | mention addresses (profile) |
| read-auth seed | `HKDF(R, salt = S, LBL("read-auth") || cid)`, at the rekey only | in the rekey header (Amendment 1) |
| read-auth key sk | `HKDF(read-auth seed, salt = cid, LBL("read-auth key") || u8 i)` for i = 0, 1, ..., the first value with 0 < sk < n read as a big-endian integer, n the secp256k1 order | (profile) the read-auth public key is the x-only (BIP-340) key of sk, put by the keeper at 8.1 offset 60; a member and a reader derive sk from the seed they hold (10.5, 10.8) and answer a relay's NIP-42 challenge with it. (profile: k256 0.14.0, arithmetic only, in the core; built) The seed comes from the fresh root drawn inside the keying call, so no caller can know the key in advance: the library derives sk and the public key itself inside every first keying, rekey and repair it signs and writes offset 60; a read-auth input of those calls is ignored until the next ABI step; members and readers derive sk through the library too (vector V88) |
| KCV | first 16 B of `HMAC(R, LBL("root check") || cid || period u32)` | in the rekey header and heartbeats (Amendment 1) |
| history secret hs | `HKDF(R, salt = S, LBL("history") || cid || prev)` | seals the previous epoch's CK and hs (64 B + tag) into the header's history link; AAD `cid || prev` (Amendment 1). A joiner derives hs from its root, opens the link, and opens each earlier link with the hs the later one gave it, back to the first keying |
| voided epoch link key | `HKDF(hs, salt = S, LBL("voided link") || cid || voided epoch id)`, hs the repair's own history secret | repair rekey with history on (FK-6): one 112 B item per voided epoch in parts of type 7, voided epoch id (32), then its CK and hs sealed (80); AAD `cid || voided epoch id`; at most 64 items, the repair limit, sorted by voided epoch id. The voided epoch's hs keeps the chain going through it. A member who joins after a later rekey gets the repair's hs from the chain, never its R, and so still opens the items |

(profile; built) Read-auth key in the library. The keying calls (`ktk_keeper_first_keying`, `ktk_keeper_rekey`,
`ktk_keeper_repair`; every first keying, path rekey, rebuild and repair the library signs) derive the read-auth seed
from the fresh root, then sk and the public key as in the table, and write that public key at 8.1 offset 60. The
read-auth input field of those calls stays in their framing (ABI 4) and is ignored. sk is the first HKDF output
with 0 < sk < n (k256 0.14.0, `arithmetic` only, pinned, default features off); the public key is the x coordinate
of sk*G (constant-time multiplication by the generator) with no parity step: a BIP-340 signer negates sk itself
when the point has odd y. Members and readers get the pair from `ktk_read_auth_key` (in: cid, read-auth seed as
the member path, a join packet, a digest or a reader capsule holds it; out: sk (32), x-only public key (32)). A
counter i above 0 has a chance of about 2^-128 per seed and has no vector; the range check is tested at 0, 1, n-1,
n and 2^256-1. Bytes move for the app: a rekey made through the library now carries the derived key at offset 60
in place of the app's input, so app goldens that pinned offset 60 to an input change at the next pin move.

(profile; built) A member's
read-auth seeds after a rekey. A member derives the read-auth seed of every rekey it takes (path, grow, repair,
rebuild, first keying) from that rekey's new root R at the rekey's own period and the header's salt S, as the
table gives it, before its path ticks on; the seed cannot be derived again after a tick. It keeps that seed as
current and the one it held before as previous, but only when the rekey replaced the member's own epoch; after a
jump (a rescue onto another branch, a digest over more than one rekey) it holds no previous. A joiner takes its
packet's seed as current and none as previous; a digest that moves the member's epoch gives current from its
extras (9.1). These are the two keys the descriptor lists (11.2: current, then previous). A removed member takes
no rekey, so it derives nothing new. The library keeps both seeds in the member blob (ffi blob versions 3 and 4:
versions 1 and 2 plus the seeds; older blobs read and hold none until their next rekey) and gives both pairs
from `ktk_member_read_auth` (in: cid, history, member blob; out: current seed, sk, public key, then the previous
three or three empty fields; 29 when the blob holds none).

No raw tree key and no CK is ever an AEAD key (outline 2).

### 8.6 Posts
Clear header, 85 B: version (1), ER (36), post id (16, random per send, edit and retry), key commitment (32).
- `K_post = HKDF(CK, salt = empty, LBL("post") || cid || stream id (16) || ER || post id)`.
- Commitment = `HMAC(K_post, LBL("commit"))`, checked before opening.
- Certificate hash = `H(LBL("certificate hash") || certificate)` over the 294 B certificate.
- Plaintext: flags u8 (bit 0: full certificate follows), certificate hash (32) or certificate (294), counter u64,
  head prefix (first 16 B of the sender's head entry id), time u64, body length u16, body, padding, signature
  (64) = `Sign(pseudonym, "post sig", cid || stream id || ER || post id || counter || certificate hash || head
  prefix || time || body length || body)`. AAD = clear header || stream id.
- A post's name and pseudonym come only from the certificate its signature verifies against (PO-1).
- Flags: bit 1, the sender's mention public key (1,216 B) follows the certificate
  hash or certificate; it is accepted only if `H(LBL("mention key") || key)` equals the certificate's mention
  key commitment. Bit 2, official communities only: a notice signature (64 B) follows the pseudonym signature
  (5.5). Other bits zero. Neither field is inside the pseudonym signature's input, and bit 2's signature covers
  the same bytes as the pseudonym signature.
- Size (8.7): the whole post, the 85 B clear header and the ciphertext with its tag, is one
  size class. The padding is zero bytes inside the AEAD between the body and the pseudonym signature; the notice
  signature, when there is one, is last. A reader takes the signatures from the end of the plaintext and checks
  that every byte between the body and them is zero. A post over 64 KB is refused.

Room post body (Kryfo profile). The body of a post on a community room stream is one byte 0x02 (room body,
version 1) followed by a UTF-8 JSON object, at most 60,000 B in all. Posts are sealed under CK as above; the room
key of 8.5 is not used for posts. The object takes only these keys, each at most once:

| key | value | rule |
| :- | :- | :- |
| `t` | string | the text; required unless `r` is present; not empty |
| `fm` | array | formatting spans over `t` (the app's span list); only with `t` |
| `q` | string, 32 lowercase hex | reply: the post id of a post on the same stream |
| `ed` | string, 32 lowercase hex | edit: the post id of an earlier post on the same stream by the same pseudonym; `t` is the new text |
| `r` | object `{"p": 32 lowercase hex, "e": string}` | reaction: `p` the post id it reacts to on the same stream, `e` one emoji, or empty to take the reaction back; with `r` no other key but `sl` |
| `sl` | 1 | silent: no notification |

- A reader drops the whole post, without showing it, on any other key, a repeated key, a value of the wrong type,
  bad UTF-8 or JSON, a first byte other than 0x02, or a body over 60,000 B. No key names a sender: who posted comes
  only from the certificate (PO-1).
- Edits: a reader shows the post with the text of the newest edit by (time, post id) from the post's own
  pseudonym; an edit by another pseudonym, or of a post the reader does not hold, is dropped or waits for it.
- Reactions: per pseudonym and target, the newest by (time, post id) counts; an empty `e` takes it back. A
  reaction needs the react permission (7.1, bit 1) where the reader applies roles.
- Delete is not a body key: a post is deleted by request action 8 (7.1), also by its own sender.

### 8.7 Padding classes (profile)
Blobs are padded to 256 B steps up to 4,096 B, then to 8, 16, 32 or 64 KB. Over 64 KB is refused. Padding is
zero bytes: inside the AEAD where there is one, before the signature in a part. A post is padded as a
whole: header and ciphertext together make the class (8.6).

### 8.8 Mention wraps (profile)
Outline 10 makes mention wraps X-Wing, and outline 11.3 has mention addresses change daily with the mention
seed. Here a wrap goes to the mentioned member's address for the day and carries one post's key, so a
notification opens without catch-up.

Mention key:
- An X-Wing key pair (2.3) that the member makes; it keeps the 32 B seed. The join request (10.2, offset 130),
  the rollover (10.3, offset 162) and the certificate (10.4, offset 65) carry
  `mention key commitment = H(LBL("mention key") || mention public key)`. The key lives until the member's next
  rollover, which names a new commitment. So whoever later takes a phone can open the mention wraps for it
  that the relay still keeps (14 days, guess); those hold only keys of posts that member could read.
- A sender learns the public key from a post of that member that carries it (8.6, flags bit 1), and checks it
  against the commitment in the member's certificate. No lookup the relay can see is needed; a member that has
  not yet posted with its key cannot be mentioned until it does.

Day seed and address:
- `M_d`, the mention seed of UTC day d, is the mention seed (8.5) of the epoch reference in force at
  00:00:00 UTC of day d: with history off, the epoch in force then at period `floor(86400 d / P)`; with history
  on, period 0. Path, repair and grow rekeys later in the day do not change it. A rekey of kind 3 (a rebuild, also
  the first keying of a new tree) restarts it: from that rekey to the end of the day, M_d is the mention seed of
  the rekey's own ER. So a rebuild after a takeover gives new addresses at once (TK-8), and a day that began with
  no epoch (1.5) has a seed from the first keying on. It is the daily digest's "next day's mention seed" (9.1)
  and the join packet's mention seed (10.5) for a packet built on day d.
  A keeper that holds no member path takes M_d from its newest rekey: the rekey's own ER when it is of kind 3 and
  was made on day d; the ER at 00:00:00 UTC of day d when the rekey was made on an earlier day (history off: its
  root ticked to period floor(86400 d / P)). When neither holds, the ER of the day's start is older than the
  keeper's newest rekey, and the keeper takes M_d from the daily digest of day d - 1 (9.1) or its member path
  instead, never from zeros. (The keeper mention seed call, built; tested equal to a joiner's own M_d, history
  off and on.)
- `address(Mc, d) = first 16 B of H(LBL("mention address") || cid || M_d || Mc)`. A sender computes it from the
  certificate's Mc; the member registers it each day (knock bucket: the address's first byte mod 64, profile).

Wrap content (1,280 B, padded):

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 16 | address | the mentioned member's address for the day |
| 17 | 4 | day | u32, UTC day number |
| 21 | 1,120 | HPKE enc | to the member's mention key, info of 2.3 |
| 1,141 | 139 | HPKE ciphertext | of the plaintext below, zero-padded inside the seal so the whole content is 1,280 B |

Plaintext, 101 B before padding: kind u8 (1 mention, 2 reply), stream id (16), ER (36), post id (16), K_post
(32) of that one post (8.6).

- The wrap carries no signature. The member checks K_post against the post's key commitment, opens the post,
  and takes the sender's name only from the post's certificate (PO-1). A wrap whose post does not mention or
  answer the member (profile) is dropped. Who may write to an address is the relay's posting rule (profile).
- A member accepts wraps for day d and day d - 1 only, so a wrap that arrives late after midnight still counts.
- Cost: 1,280 B per mention (computed). V32 has one wrap sealed end to end.

### 8.9 Growing the tree (rekey kind 4, Amendment 12)
Capacity is the next power of two at or above the member count (outline 6), at most 2^18 (2.4). The keeper writes
a grow when a join needs a leaf beyond the capacity in force. A grow adds one level above the old root.

- Header (8.1): rekey kind 4; tree depth one higher than the depth in force (a grow at depth 18 is refused); wrap
  count 2; part count 1, the top part. With history on it carries the history link, as any rekey. 344 B with
  history off, 424 B with it on; with the top part, padded to 256 B, 600 or 680 B on the wire (computed, V37).
- Renumbering: old node v at level l (root level 0) becomes v + 2^l. The old root becomes node 2, every old node
  keeps its place one level down under node 2, parents map to parents, and leaf j stays leaf j (checked for
  every node of depths 1 to 11 in vectors-0.4.py; V37 lists depths 1 to 3 and one member's path).
- Keys: a fresh key for the new root, node 1, and for every node under node 3, the empty new half, which only the
  keeper holds. The top part holds two kind 1 wraps: node 1 under node 2 (the old root key at the rekey's
  period) and node 1 under node 3. Nobody opens the second one until the new half fills; it keeps the rule that
  every fresh node is wrapped under both children, for 52 B.
- A member holds node 2 already (the old root); it renumbers its held path by the map and opens node 1. It gets
  no other new key: a grow is not a removal. With history off a public join below node 2 goes into a path rekey
  until node 2 gets a fresh key (8.2), since node 2 is the old epoch's root.
- A grow carries no removals. Removals of the same batch go in the next path rekey, so renumbering and path
  changes are never in one entry.
- Buckets (8.3) stay by level-6 subtree, in the new numbering. Every member's bucket changes, and the old half
  fills buckets 0 to 31 only, each holding twice as many members until the new half fills; a batch removal's
  worst-bucket fetch about doubles for them in that time (guess).
- Digests across a grow: digest wraps name children in the numbering at the window end. A member that skipped
  the grow renumbers its path from its held depth to the digest header's depth (9.1, offset 351) before it opens
  them. The cover (9.4) is computed at the window end's depth; joined leaves are named by leaf index, which a
  grow does not change, and the list keys take R(start ER), which a grow does not touch.
- After a void (FK-6): depth never goes down. A repair is taken in place only where every branch since the base
  has the depth in force. Across a voided grow the keeper rebuilds (7.4, 8.2); a repair across a grow, with the
  branches renumbered to one depth, is later, not in version 1.
- A grow is not a rekey of kind 3: it does not restart the day's mention seed (8.8) or tag seed (11.3), and it
  makes no new certificate.
- What the relay sees: the depth in the clear header, so a doubling shows that the community passed a power of
  two, which the descriptor's rounded count (11.2) already shows.
- The tree never shrinks in version 1. A rebuild (10.6) at a higher depth is also valid and needs no new bytes.

## 9. Daily summary (digest)

### 9.1 Digest header (428 B, in the prefix of top part 0)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | digest type | 1 daily, 2 running |
| 2 | 32 | cid | |
| 34 | 2 | rotations | |
| 36 | 4 | term | |
| 40 | 36 | window start ER | |
| 76 | 36 | window end ER | |
| 112 | 8 | window start time | |
| 120 | 8 | window end time | |
| 128 | 46 | head at the window end | for a daily digest, the checkpoint written for it (9.3) |
| 174 | 16 | salt S | random |
| 190 | 32 | parts root | as 8.1, over the digest's parts |
| 222 | 16 | KCV at the window end | |
| 238 | 112 | extras, sealed | read-auth seed of the last rekey (32), next day's mention seed (32, daily only, else zero), checkpoint entry id (32): the newest checkpoint at or below the end head, zero when there is none, tag (16) |
| 350 | 1 | missed-epoch list present | 0 or 1 (9.4); always 0 with history on, and 0 when the list is omitted |
| 351 | 1 | tree depth at the window end | log2 of the capacity at the end head (8.9) |
| 352 | 4 | list length | the number of list entries across all type 4 parts, not bytes; 0 when there is no list |
| 356 | 8 | signer kid | term key |
| 364 | 64 | signature | `Sign(term key, "digest", bytes 0 to 363)` |

- `digest id = H(LBL("digest id") || bytes 0 to 363)`, without the signature (SIG-2). It is the object id of
  every part of the digest.
- Window times: days are UTC days. A daily digest's window times are 00:00:00 UTC of its
  day and of the next. A running digest's start time is 00:00:00 UTC of its day and its end time a whole UTC
  hour of that day (01:00 to 23:00); the keeper builds it after that hour. A digest whose window times break
  this is refused. The times label the window for the list rhythm (9.4) and for "not older than" (8.4); what
  the window holds is set by its ERs and heads. The end head is the newest entry the keeper holds when it builds
  the digest (for a daily digest, the checkpoint written for it, 9.3). The end ER is the epoch in force at the
  end head, at the period of the keeper's corrected clock when it builds the digest (Amendment 28); for a daily
  digest that is the checkpoint's (epoch id, period), since the keeper writes the checkpoint as it builds. The end
  ER's period is never the end head's own when that is older: on a day with no entry, the end head is from an
  earlier day, and its period would put the end before the start. The keeper builds at or after the end time,
  so a keeper that builds late gives an end ER later than the end time, and the window W of 9.4 runs to that end
  head. A digest whose start ER period is after its end ER period is refused (Value).
- A digest belongs to the term of its end head (Amendment 29): the header's rotations and term are the end head's,
  and the signer is that term's key. A digest whose end head is at another (rotations, term) is refused (Value),
  by members and relays. An honest keeper always meets this, so no bytes change.
- Extras key: `HKDF(R(window end), salt = S, LBL("digest extra") || cid || window end ER)`, nonce zero, AAD =
  bytes 0 to 237.
- Digest wraps are kind 2 under the children's keys at the window end, context = the end head's entry id
  (Amendment 26). The keeper wraps every node a rekey in W (9.4) gave a fresh key, numbered as at the window end,
  with its key at the end ER, once under each child that has a member under it at the window end; nothing else.
  A child with no member under it gets no wrap, as in a path rekey (8.2): the key of a branch emptied in W can be
  known to someone removed in W, who would read on. So the wraps show the relay no more than the window's rekeys
  already did. A node given fresh keys by several rekeys in W is wrapped once, with its key at the end ER. With no
  rekey in W there are no digest wraps, and top part 0 carries the header with 0 items (8.4).
- Window start: a daily digest closes the window. The next window starts at the daily digest's
  end ER, with the root the keeper held there; running digests are built from the open window and change nothing.
  A keeper that missed days starts from the end of the last daily digest it built, so its start ER may be older
  than its start time. A keeper with no window (the first keying day, a new keeper after a takeover, a restore)
  builds no digest until it opens one, and that window starts at the current period; members miss nothing, since
  they apply that period's rekeys one by one.
- A rebuild in W: the digest wraps go under the rebuilt leaf keys. A member takes the rebuild seal first (10.6),
  then the digest, without the list (its epoch is not the start epoch).
- After a digest, the member's position and signer (read by the rescue rule) come from the end epoch's own rekey
  entry, checked under its term key, with its id the end ER's epoch, at or before the end head. With no rekey in W
  the member keeps its own.
- A digest whose end head is before the member's position is refused (Epoch). The rule of 8.4, (cid, window end)
  not older than the newest accepted, is kept by the member's application.
- A member reads Aead (a wrap that does not open: its keys are older than the window) and Kcv from a digest as
  "replay the window". A repair in W is wrapped as any rekey in W: its fresh nodes are wrapped, and the epochs it
  voided stay in the list.

### 9.2 State sets
The checkpoint (9.3) commits to the state with one root per set. The items are defined so that the state
section of a join packet (10.5) and a member's own state give the same bytes.

`root = H(LBL("set root") || kind u8 || count u32 || MTH(items))`, where MTH is the RFC 6962 Merkle tree hash
with SHA-256 (the same function as the parts root, 8.1) over the items in ascending byte order, no repeats. The
empty set has count 0 and MTH = SHA-256 of the empty string.

| kind | set | item | size | rule |
| -: | :- | :- | -: | :- |
| 1 | roles | key (32), role code u8, admin channel card hash (32) | 65 | every key with a role of 2 (poster) or above; the card hash is zero below admin (7.1 action 1). Plain members and the owner key are not in it |
| 2 | settings | field id u16, value length u16, value | 5 to 516 | one item per field id in force, the latest value set (7.1 action 3), value length at least 1. A field never set, or unset, has no item. Ids in 0x8000 to 0xFFFF are kept as they came |
| 3 | bans | line head (32), kind u8 | 33 | kind 1 a ban (7.1 action 4), kind 2 a line frozen by a dispute (10.7) (Amendment 7); a lift (7.1 action 10) takes a kind 1 item out (Amendment 11); one item per line: a dispute over a line banned as kind 1 replaces that item with kind 2 (10.7, Amendment 45) |
| 4 | removed | pseudonym key (32) | 32 | every key removed or left (7.1 actions 6 and 9), the keys a dispute removes (10.7), and the live key of each line a ban named, lifted or not, once a rekey has removed its leaf (Amendments 11 and 32); not the old key of a rollover that a void restated as a removal (8.2, Amendment 43) |
| 5 | timeouts | target key (32), end time u64 | 40 | timeouts whose end time is after the checkpoint header's time (Amendment 7) |

Items are compared as bytes, so the roles set is ordered by key and the settings set by field id. Kinds 6 to 8 (role
definitions, member roles, channel overrides) are drafted in 7.1 (Amendment 38), not built.
(BYTES DRAFT, 7.1 role key to line, not built) The kind 1 item grows to 97 B: key, role code, card hash,
line head; the checkpoint delta's role items (9.3) too. With the roles bytes, kind 1 then holds every key that
holds a role (code 1 where no seat applies), so no mapping is lost; kind 7 stays 33 B.

### 9.3 Checkpoint (entry type 0x05, sealed, term key)
Plaintext, 197 B plus the delta:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | previous checkpoint | entry id of the newest checkpoint in this checkpoint's chain back to the genesis (after a void, the newest one at or below the base); zero for the first |
| 33 | 32 | roles root | kind 1 |
| 65 | 32 | settings hash | kind 2 |
| 97 | 32 | ban set root | kind 3 |
| 129 | 32 | removed set root | kind 4 |
| 161 | 32 | timeout set root | kind 5 |
| 193 | 1 | tree depth | log2 of the capacity, as in the rekey header (8.1) |
| 194 | 1 | delta flags | bit 0: the delta is complete; other bits zero |
| 195 | 2 | delta length | |
| 197 | n | delta | below |

The state committed to is the state after the entry named by the header's prev. The checkpoint itself changes
no state. Sealed as 5.3. A checkpoint entry with an empty delta is 472 B on the wire (computed).

Delta since the previous checkpoint: `role changes u16 || role items || setting changes u16 || setting items ||
ban changes u16 || ban items || timeout changes u16 || timeout items`. Each list is sorted as its set. In the
delta only:
- a role item with role code 0 means the key has no role now;
- a setting item with value length 0 means the field is unset;
- a timeout item with end time 0 means the timeout ended early (7.1 action 5);
- a ban item of kind 0 means the line was lifted (7.1 action 10).

A kind 2 item replaces a kind 1 item of its line, so a line banned at the previous checkpoint and frozen since is
one kind 2 item; a kind 1 item for a frozen line changes nothing (one item per line, 9.2, Amendment 45).

Each list shows the net change since the previous checkpoint. A line banned and lifted again in one window,
from an unbanned start, has no item; so does a line lifted and banned again. A line banned and lifted inside
the ban window still loses its leaf, so its live key is in the removed set (Amendment 32). A member that replays
the entries sees each request. The removed set has no delta: only the door needs its
contents, and a member checks that root only if it holds the set. If the delta would push the sealed body over
32,768 B (2.4), the keeper writes the roots with delta length 8 (four zero counts) and bit 0 clear; a member
then replays that window's sealed entries.

Rules:
- Written by the keeper as the last entry before it builds a daily digest, when any entry was written since the
  previous checkpoint. The daily digest's head at the window end (9.1, offset 128) is then the checkpoint, and
  the digest's window end ER is the checkpoint header's (epoch id, period). With no new checkpoint the end head
  is the newest entry, and the end ER takes the build period as 9.1 says. That keeps the checkpoint openable
  with the window end root alone; with history off a later period could not be ticked back.
- A member that skipped the window's sealed entries takes the state from the previous checkpoint plus the
  delta, and checks every root it can recompute (roles, settings, bans, timeouts) against the result. A mismatch
  is a refusal (error code only); the member then replays the entries.
- A member that applied every entry ignores the checkpoint for its state. If the roots disagree with its state,
  it keeps its own state and records the error code. There is no new evidence kind for this in version 1 (FK-8):
  the keeper could already lie by writing entries.
- A voided checkpoint (FK-4) is not restated; the next keeper writes a fresh one at its next daily digest.
- A member with no earlier checkpoint, a joiner, takes the first checkpoint's bans and timeouts from a replay of
  its window: the join packet (10.5) carries roles and settings only.
- A change the delta cannot express (a frozen line unfrozen, or a state holding one line as both kinds; a ban then a
  freeze is one kind 2 item, Amendment 45) is written as an oversized delta is: roots only, bit 0 clear. Members replay that window.
- Timeouts that ran out by the header's time are left out of the set and get no item; a timeout running at the
  previous checkpoint and gone now is an item with end time 0. The first checkpoint's delta is from the empty
  state: every role, setting, ban and timeout is an item. With nothing written since the previous checkpoint the
  keeper writes none.
- (profile) The keeper writes the ban set from its own applied state, with no cross-check against another record.

What a member trusts here: skipping entries means taking the keeper's word for the window, as it does for path
keys. Nothing in the checkpoint lets the keeper do what it could not already do by writing entries.

### 9.4 Missed-epoch list and cover wraps (history off; part types 4 and 5; wrap kind 3)
Outline 6.1: a missed-epoch list, sealed to the members present for the whole window with a subset-cover key,
lets a returning member open the posts of the days it missed.

Who is present throughout:
- The window W is a digest's window (9.1): from its start ER and time to its end ER and time.
- A leaf is joined in W if it got a new holder during W: a join, or the new leaf of a rollover. A leaf only
  vacated in W needs nothing: its former holder holds no key at the window end.
- The cover of W is every node v with no joined leaf under it whose parent has one. With no joined leaf, the
  cover is the root alone. It depends only on the joined set, so empty subtrees are in it too.
- A member is present throughout if its leaf is under a cover node, it was a member at the window start, and it
  holds the window end keys after applying the digest. Members that joined or rolled over in W replay (outline 6.1).
- The cover is computed at the tree depth at the window end (9.1, offset 351). A grow in the window (8.9)
  renumbers nodes but not leaves, so the joined set is named by leaf index.
- A member keeps R(start ER), the root of the window's start epoch at the start period, until it applies that
  window's digest. A member present all day that applied some of the window's rekeys, or ticked
  past the start period, then still opens the list. After a keeper missed days (9.1) it keeps that root for as long
  as the window stays open.

Present-throughout key and cover wraps:
- `X_W`: 32 B, random per digest (the caller supplies it).
- One kind 3 wrap per cover node v: `WK = HKDF(ikm = U, salt = S, info = LBL("wrap") || cid || 3 || end head
  entry id || u32 v)`, with U the key of v at the window end ER and S the digest's salt; AAD `cid || 3 || end
  head entry id || v`; the plaintext is X_W. A 52 B item (8.2), child field v.
- An empty seat in the cover (a leaf v with no member at the window end) holds no key (Amendment 27): what it
  held was dropped at its removal or at a rebuild, and any stand-in value, such as a zero key ticked, can be
  worked out by anyone. For such a v the keeper draws a fresh random 32 B key, uses it as U for that one wrap
  and forgets it at once. Nobody opens that wrap, and every cover node has one wrap of 52 B, so the relay cannot
  tell empty seats in the cover. A cover node above the leaves with no member under it is wrapped under its own
  key as usual: no member holds that key, since it was made fresh at the last removal under it, or only ever
  wrapped under leaf keys the keeper dropped. A leftover leaf key is never a wrapping key.
- Cover parts: part type 5, object id = the digest id, window end = the digest's window end time, bucketed as
  8.3, items sorted by v.

List entry, 68 B: epoch id (32), period u32 (the period of the rekey header that created the epoch), root
R(epoch, period) (32). One entry per rekey written in W, in chain order. The epoch in force at the window start
is not listed (a present member holds it). A member ticks a listed root forward to any later period of the same
epoch (1.5). The list carries roots, not content keys: a present member was entitled to every key of those
epochs, and rooms and mentions need the root.

List parts (part type 4):
- Entries are split into parts of at most 961 entries, all full but the last (computed: the most that fit
  64 KB).
- The item of list part i is 18 + 68 n_i bytes, n_i = min(961, L - 961 i), with L the list length of the digest
  header.
- Part i: `ML_i = HKDF(ikm = R(start ER) || X_W, salt = S, info = LBL("missed") || cid || start ER || end ER ||
  end head entry id || u16 i)`. Plaintext `entry count u16 || entries`, AEAD under ML_i, nonce zero, AAD `cid ||
  end ER || u16 i`. One item per part: the ciphertext. Each ML_i seals one plaintext (1.2).
- Part header (8.4): type 4, object id = the digest id, window end = the digest's window end time, bucket 0xFD,
  index i, count = number of list parts, item count 1.
- No key takes the digest id: the parts are under the digest's parts root, which the digest id hashes (the
  pattern of Amendment 1: salt, window ERs and the end head instead).
- Cap: 16 list parts, 15,376 entries (guess). Above that the keeper omits the list and members replay.
- Daily digests always carry the list. A running digest carries it only when its window end hour (9.1) is 3,
  6, 9, 12, 15, 18 or 21 UTC; the others set offset 350 to 0. A member back mid-day then replays at most 3
  hours while the keeper is online; a running digest the keeper missed moves the bound to the next of those
  hours. P divides 3 hours for every allowed value (4.1), so each of those hours is also a period boundary.
- The list hours are a format rule, not only the keeper's duty (Amendment 31): members and relays both refuse
  (Value) a running digest with offset 350 at 1 whose end hour is not one of them. A relay still never refuses
  alone what members accept. The 3-hour rhythm is therefore fixed in version 1; another rhythm needs a version
  step.

Why it holds (the pooling case): a member removed in W holds no key at the window end, so no cover key.
A joiner holds end keys only on its own path, and every node of that path has a joined leaf under it, so none is
a cover node. Together they hold the start root and the joiner's path: still no cover node key, so no X_W, so no
ML_i. A member banned and back the same day under a new pseudonym is a joiner. The formal model is to check this
argument (in the review scope, 16).

Cost (computed, simulated with 1% of members joining in the window, random leaves, seed in V29):

| members | capacity | joined | cover wraps | keeper, cover parts | member fetch, median | member fetch, worst bucket |
| -: | -: | -: | -: | -: | -: | -: |
| 1,000 | 1,024 | 10 | 60 | 7.7 KB | 1.0 KB | 1.5 KB |
| 10,000 | 16,384 | 100 | 665 | 54.3 KB | 1.0 KB | 2.0 KB |
| 100,000 | 131,072 | 1,000 | 6,137 | 496 KB | 8.2 KB | 16.4 KB |

A member fetch is the top cover part plus its own bucket's cover parts, padded (8.7). The list itself: 300
rekeys in a window are one 32 KB part (computed), 961 entries one 64 KB part.

What the relay sees: cover wrap node ids are clear, so the cover shows which leaves were joined in the window
(Amendment 10). Join counts it already sees from door requests.

## 10. Door, join, certificate, rollover

### 10.1 Door event content (profile, 3,584 B padded)
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 8 | door key id |
| 9 | 4 | day (UTC day number) |
| 13 | 1 | gate type: 1 proof of work, 2 token |
| 14 | 17 or 354 | gate: nonce (16) and difficulty (1), or an RFC 9578 type 2 token |
| | 1,120 | HPKE enc |
| | rest | HPKE ciphertext of the request plaintext, zero-padded inside the seal so the whole content is 3,584 B |

The largest door contents before padding are 3,340 B (join with a 256 B note and a token) and 3,208 B (rollover
with a token) (computed).

Gate type 1: the work `w = H(LBL("door pow") || cid || door key id || day u32 || H(LBL("door sealed") || enc ||
ciphertext) || nonce)` has at least d leading zero bits, counted from the top bit of byte 0, d the gate's
difficulty byte; d is at least the descriptor's difficulty for proof of work alone. A relay checks it before it
stores the event. A token request (gate type 2) carries no work in version 1 (11.2).

Dedup after a void (profile, as built). The door keeps each request hash it took with the entry that applied it: the continuity entry for a
rollover, the requests entry for a join. It takes a hash again only when that entry is off the resolved chain
(FK-5), and then runs every door check again. An entry is on the chain, settled, off or unresolved. Off needs
proof from the path itself: the entry is not on the path and the path reaches past its position (another entry
holds it, or the path left that rotation count and term below it), or the entry sits under a term start the path
outranked or left. Unresolved is never read as off: above the head and not provably off, a disputed newest term
past its common prefix, a frozen owner dispute. A disputed or frozen chain proves nothing off. A hash with no
applying entry stored yet, or whose entry is on, settled or unresolved, is dropped. The applying entry of the new
take replaces the old one in the same write, so each void lets the same bytes in once (Amendment 43); a take whose
door checks refuse leaves the old applying entry in place. A replay gains nothing a void did not already allow:
only a valid new term start makes an entry off, and the answer is sealed to the device's own X-Wing key.

### 10.2 Join request (request type 1), 1,580 B plus the note
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | request type | 1 join, 2 rollover, 3 moderator request (7.1a: the keeper routes it to the moderator reader; the join reader refuses it, RefusedType); other values refused |
| 2 | 32 | cid | |
| 34 | 32 | invite token | |
| 66 | 32 | pseudonym key Mc | checked at issue |
| 98 | 32 | rollover commitment | `H(LBL("rollover") || RK)` |
| 130 | 32 | mention key commitment | |
| 162 | 1,216 | X-Wing public key | single use at the door (JN-2); also kept by the member (its seed) and the keeper (in the roster) as the rebuild key (10.6) |
| 1,378 | 32 | reply secret | |
| 1,410 | 64 | name | text, 1.1 |
| 1,474 | 16 | avatar seed | |
| 1,490 | 8 | time | |
| 1,498 | 16 | nonce | random |
| 1,514 | 2 | note length | 0 to 256 |
| 1,516 | n | note | text |
| 1,516 + n | 64 | signature | `Sign(Mc, "join request", bytes 0 to 1,515 + n)` |

`request hash = H(LBL("door request") || the plaintext without padding)`. The plaintext without
padding is at most 2,080 B (2.4). The note is UTF-8 in NFC with no zero byte and no padding: its length field
gives its size.

Request type 4 (bytes draft): the log page request of 7.1a point 10; the join reader refuses it
with RefusedType (10) and the moderator reader with Value, as before; the log reader takes type 4 only.

Reply tag (profile): the first 16 B of `H(LBL("reply") || cid || reply secret)`. The door
answer (relay kind 4317) carries it in lowercase hex as its `r` tag; the joiner, or the member rolling over (10.3),
asks the door stream for that tag only. The tag names one request and nothing else.

Ask to join, keeper side (profile): a request held for an admin's answer leaves the keeper's
queue after 7 days, as on the relay. An approval admits the joiner even if the invite has expired or reached its
limit since; the ban set is checked again. A join that needs a rekey takes pending bans and removals into that
rekey before their ban window or batch interval ends, never later. The queue is keeper state: it is in no backup
and no device move, and a restored keeper returns only through a new term.

Ban check at the door (Amendment 44): the door refuses any join whose pseudonym key is a line head in the ban set
(kind 1 or 2), in a public community and for ask to join alike. Without it, a newcomer banned in its own voided
branch is shut out by the repair, its app sends the same join again (8.2, FK-7) and is let in. In a public
community a banned person can still come back with a new key by hand (anyone with the link can join); this closes
only the automatic path.

### 10.3 Rollover (request type 2), 1,704 B, and the continuity entry
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version |
| 1 | 1 | request type (2) |
| 2 | 32 | cid |
| 34 | 32 | old Mc |
| 66 | 32 | revealed RK |
| 98 | 32 | new Mc' |
| 130 | 32 | new rollover commitment |
| 162 | 32 | new mention key commitment |
| 194 | 1,216 | fresh X-Wing public key |
| 1,410 | 32 | reply secret |
| 1,442 | 46 | last head the member holds |
| 1,488 | 8 | time |
| 1,496 | 16 | nonce |
| 1,512 | 64 x 3 | `Sign(k, "rollover", bytes 0 to 1,511)` for k = old Mc, RK, Mc', in that order |

Continuity entry (type 0x06, sealed, term key): the plaintext is version u8 (1) then the whole 1,704 B rollover
plaintext, 1,705 B; 1,972 B on the wire (computed, V30). The keeper writes it when it applies a rollover. Any
member can check it: all three signatures verify over bytes 0 to 1,511, `H(LBL("rollover") || RK)` equals the
rollover commitment of old Mc's certificate, and old Mc is live in the line. Against the old certificate (10.4) a
member checks that it names this cid and old Mc and verifies under the term key of its term (profile:
the library's continuity check gives old Mc, Mc' and the
two new commitments, and leaves old Mc live to the caller's roster). Carrying only the keys and
signatures, without the 1,512 B they sign, would leave the entry uncheckable. The reply secret and the fresh
X-Wing public key travel with it, because the signatures cover them: members learn a public key they cannot
use and a reply tag for an answer sealed to that key. If every member at 100k rolls over once a month (guess),
that is about 3,300 continuity entries, about 6.5 MB of chain a day; a member that skips entries reads them
only through checkpoints (9.3).

Old Mc is live at the door (as built). Old Mc is the
live key of its line on the resolved chain (a rollover applied only in a voided branch does not move it), the
line's head is not in the ban set as kind 1 or 2, and the key is not in the removed set (9.2 kind 4). The ban check
of a rollover is by line head, not by old Mc: a ban names line heads (7.1), and a banned line that rolled before has
an old Mc that is no head. The keeper's roster says why a leaf is out: a removal, leave or dispute (1) and a ban's
rekey, lifted or not (2) are in the removed set; a leaf the restate of a voided rollover shut out (3) is not removed
(9.2, Amendment 43), so its rollover sent again is taken; a member's leaf is 0 (library codes, not 2.5 codes). The
library's door check for joins refuses a rollover with a code of its own; rollovers go through
this check.

### 10.4 Certificate (294 B)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | cid | |
| 33 | 32 | Mc | |
| 65 | 32 | mention key commitment | |
| 97 | 32 | rollover commitment | |
| 129 | 1 | role | role code (1.4), for display; authority comes from the chain at the named position (RO-1) |
| 130 | 4 | term | the term it was issued in; after a takeover, certificates of the old term issued after the base are void (TK-8) |
| 134 | 8 | issued time | |
| 142 | 8 | issuer kid | the term key of that term |
| 150 | 64 | name | text |
| 214 | 16 | avatar seed | |
| 230 | 64 | signature | `Sign(term key, "certificate", bytes 0 to 229)` |

### 10.5 Join packet (HPKE to the request's X-Wing key)
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 32 | cid |
| 33 | 4 | leaf |
| 37 | 36 | ER of the epoch the packet is at |
| 73 | 4 | display epoch number |
| 77 | 1 | depth d |
| 78 | 32 x (d + 1) | path keys, leaf first |
| | 294 | certificate |
| | 46 | chain head the packet depends on (JN-1) |
| | 32 | read-auth seed |
| | 32 | mention seed (M_d of the day the packet is built, 8.8) |
| | 32 | request hash |
| | 4 | state length |
| | s | state: count u16, then per item a length u16 and one signed admin request (7.1) that set a role or a setting still in force, ordered so that the grant of every signer comes before the requests it signed (at most 8,192 B) |
| | 2 | post key count (history off, at most 50; history on, 0) |
| | 49 each | room index u8, post id (16), post key (32) |
| | 64 | `Sign(term key, "join packet sig", everything before)` |

A joiner checks the state before it uses any admin key: each request signed by an owner key verifies under
O(r), r the count of its "made at" (4.3), which must be at most the steps the descriptor carries and on its owner
line, and is refused when its "made at" is at or after the void position of the next step the descriptor carries
(7.1, OW-3), as the descriptor's starts are (11.2). The descriptor carries every rotation the keeper holds, so in the
window of Amendment 16 an honest grant the retired key made below the void position verifies, as members count
it, and one it made at or after the void position fails; one it backdated below the void position reaches the
joiner only through a keeper that applied it, which an honest keeper does not (7.1); every other request
verifies under a key granted earlier in the list; every "made at" is at or before the packet's head. That the list is complete it
takes from the keeper's signature, as it takes its path keys, and it compares the roles with the chain once it
fetches the head (JN-1).

A setting whose signer's role was revoked later stays in the state, and so does that signer's grant, with its revoke
after it, while a setting it signed is in force, so the joiner can check the signer's role at the setting's "made
at" (RO-1).

Wire form: enc (1,120 B), then the HPKE ciphertext. The plaintext is the packet above followed by zero bytes, so
that enc and ciphertext together fill the smallest size class (8.7) that holds them; the joiner refuses any other
length and padding that is not zero. The relay sees the class, not the size of the state.

Fixed part 584 B plus the path. At 100k (depth 17) with 1 KB of state: about 3.3 KB sealed with history on,
5.8 KB with history off and 50 post keys (computed).

### 10.6 The rebuild with rebuild keys (7.4, Amendments 4 and 9)
- Every member keeps the 32 B X-Wing seed of its last join or rollover request as its rebuild key, until its
  next rollover replaces it. The keeper keeps the matching 1,216 B public key in the roster: 121.6 MB at 100k
  (computed). JN-2 still holds: the key is single use at the door; the keeper sealing to it later is not a door
  request.
- A rebuild is a rekey of kind 3 (8.1): fresh keys for every node, inner wraps (8.2, kind 1) for every node
  under both children's fresh keys, and one rebuild seal per member in parts of type 6. No member sends anything.
- A rebuild may also stand in for a repair after a void, resting on the resolved epoch and stamped as a repair
  (8.2, Amendment 48); its seals use the certificates of the new term, as for any rebuild.
- Rebuild seal item, 1,466 B: leaf u32 (4), then `HPKE.Seal` to the member's rebuild key with the info of 2.3
  (`LBL("rebuild") || cid || prev of the rebuild rekey || leaf u32`) of the 326 B plaintext fresh leaf key (32)
  and new certificate (294, issued in the rebuild's term, TK-8): enc (1,120) and ciphertext (342).
- Type 6 parts: one seal per part (Amendment 9). Part header (8.4): type 6, object id = the rebuild rekey's
  entry id, window end field = the leaf, bucket 0xFE, index 0, count 1, item count 1. Padded to its class
  (8.7): 1,792 B. A member fetches the part for its own leaf and no other. On a relay its `b` tag is "s" and the
  leaf (8.4), so a relay learns which leaf a fetching connection holds, once per rebuild; the
  leaf is in the clear in the part head already.
- Padding to the band (Amendment 9): the keeper writes one part for every member, then dummy parts at random
  empty leaves until the number of seal parts equals the top of the community's band, or the capacity if that is
  lower. The band is the set of member counts with the same rounded value in the descriptor (11.2): two
  significant digits, rounded down, so for 100,000 to 109,999 members every rebuild has 109,999 seal parts. Each
  part depends only on its own leaf, so the count of parts is the only thing to pad.
- A dummy item is a real HPKE seal (2.3) of 326 random bytes to a fresh X-Wing key the keeper makes and drops,
  with the dummy leaf's info. Random bytes are not enough: in V29, 10,088 of 20,000 random 32 B strings have bit
  255 set, which a real X25519 public value never has, and with that bit cleared only 9,994 of the 20,000 give a
  point on the curve rather than its twist, where a real one always is. This costs keeper CPU, not bytes.
- A member accepts a type 6 part only if the signature verifies under the term key of the rebuild's term, the
  object id names the kind 3 rekey it holds, the window end field and the item's leaf both equal its own leaf,
  and its item opens. It then checks the new root against the rekey's KCV.
- What a member keeps that it did not keep before: a long-lived decryption key on the phone, replaced at each
  rollover.

Cost, computed (vectors/vectors.py, V29), with inner wraps of 2 x (capacity - 1) kind 1 items in 64 KB parts:

| members | capacity | band | seal parts | dummies | seal parts (MB) | all from the keeper (MB) |
| -: | -: | :- | -: | -: | -: | -: |
| 1,000 | 1,024 | 1,000 to 1,099 (cut at the capacity) | 1,024 | 24 | 1.8 | 2.0 |
| 10,000 | 16,384 | 10,000 to 10,999 | 10,999 | 999 | 19.7 | 21.5 |
| 100,000 | 131,072 | 100,000 to 109,999 | 109,999 | 9,999 | 197.1 | 210.8 |

At 100k: 146.6 MB of real seal items, 197.1 MB of padded seal parts, 13.7 MB of inner wraps in 209 parts, about
211 MB from the keeper at once. A member fetches the top part, its bucket's wraps and one part of 1,792 B. The
outline's 31 to 78 minutes over Tor was for 117 MB; at the same rate 211 MB takes about 56 to 141 minutes. The
outline's 117 MB did not include the new certificate in each seal, which TK-8 needs, or part headers, padding and
dummies.

What padding cannot hide:
- During a rebuild every online member fetches its own seal part and no other, and the relay sees fetches per
  circuit (outline 11.4). The number of distinct seal parts fetched shows the number of active members whatever
  the padding. Padding hides the count only from someone holding a copy of the stored parts without the fetch
  log.
- Dummies are at fresh random leaves per rebuild while real leaves stay, so across a few rebuilds a party with
  the stored parts can intersect the sets of leaves and find the used ones.
- Below 100 members the band is the count itself (11.2), so nothing is hidden there.

Alternatives considered and not taken: one part per leaf pair with one or two items (it showed the relay the
exact count three ways, about 183 MB at 100k, and about 227 MB once padded to the band); every member asks the
door again (no state kept, but about 358 MB of requests in and 332 to 577 MB of join packets out through the
keeper at 100k, and a round trip for every member).

### 10.7 Dispute (entry type 0x07, sealed, term key)
Outline 7.5: two valid claims for one line freeze it for admins to settle. Two cases: two valid rollovers for
one live pseudonym arrive together (kind 1); a valid rollover arrives for a pseudonym the line already rolled
away from (kind 2). In both, only a holder of RK can make a valid claim, so a dispute means a full copy of the
phone exists.

Plaintext, 393 B plus 32 B per removed key plus the claims:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | kind | 1 two claims for a live pseudonym, 2 a claim for a retired pseudonym |
| 2 | 32 | line head | the first pseudonym key of the line (7.1); equal to the claimed key for a line that never rolled over |
| 34 | 32 | claimed key | the old Mc both claims name |
| 66 | 294 | certificate | the certificate of the claimed key (10.4), whose rollover commitment both claims must open |
| 360 | 32 | continuity entry | kind 2: entry id of the continuity entry that retired the claimed key; kind 1: zero |
| 392 | 1 | removed count r | 1 to 4 |
| 393 | 32 r | removed keys | the line's live pseudonym keys whose leaves the next rekey removes, sorted |
| | 2 | claim A length | 1,704 |
| | 1,704 | claim A | a rollover plaintext (10.3); for kind 2, the one already applied, taken from the continuity entry |
| | 2 | claim B length | 1,704 |
| | 1,704 | claim B | the other claim |

One removed key and two claims: 3,837 B of plaintext, 4,104 B on the wire (computed, V27 and V79). Both claims travel
whole, so any member can check that the keeper did not invent a dispute to remove someone. The reply secrets
inside are harmless: a disputed claim gets no answer.

Rules:
- Valid only if: both claims are request type 2 for this cid; both name the claimed key as old Mc; in each, all
  three signatures verify (old Mc, RK, Mc'); `H(LBL("rollover") || RK)` equals the certificate's rollover
  commitment; the certificate verifies under the term key of the term it names; the two claims differ in
  bytes; for kind 2, the continuity entry is held, names the claimed key as its old key and carries claim A; in each
  claim the fresh X-Wing public key is valid (2.3: the ML-KEM-768 encapsulation key passes its modulus check and the
  X25519 key is not of small order), else KeyAtIssue (15) (Amendment 45, strict). A member skips a dispute that fails a check without a word.
- Effect, from the next entry on: every key in the line is refused as a post or request signer; the line head
  goes into the ban set as kind 2 (9.2), replacing a kind 1 item of the line: one item per line (Amendment 45);
  the removed keys go into the removed set; the next path rekey (kind 1,
  8.1) removes their leaves within the ban window. A later claim for any key of a frozen line is dropped at the
  door.
  (BYTES DRAFT, 7.1 role key to line, not built) Every role key mapped to the line loses its role.
- The dispute entry is the authority for those removals; no admin request is needed (7.1).
- The keeper tells admins over the admin channel ("Two devices claimed this member"). The freeze is final in
  version 1: nobody can tell which device is the real one, so the person rejoins through a new invite. A lift
  (7.1 action 10) of a kind 2 line is refused.
- After a void (FK-4), the next keeper restates a voided dispute from the claims it carried, like a signed
  request (FK-5), so a void never unfreezes a copied phone. Restated voided disputes go before every restated ban
  and lift (7.1): each freezes its line first, so a lift of that line from a voided branch is refused and a ban of
  it keeps kind 2; its removed keys go to the removed set. The keeper checks each voided dispute again as a member
  would and does not restate one that fails (Amendment 45, as built).

### 10.8 Reader capsule (Amendment 36)
Lets someone who holds a public community's link read it without joining (Peek, profile). A reader sees what a
new member would see: with history on, every post back to the first keying; with history off, the latest posts
(below). Peek takes no leaf, sends no door request, is not counted and makes no admin event. The keeper seals the
read keys under a reader key L that only the link carries, and the relays hold the capsule like any other
community object.

Who and when:
- Only the keeper of a community with genesis type 2 (public) or 3 (official), history on or off, setting 0x0103
  (ask to join) at 0 and setting 0x0107 (public link) set. In any other community no capsule exists, so a link to
  it opens nothing to read.
- It seals one after each rekey once the rekey is stored (AO-4), after a stored requests entry that changes 0x0100,
  0x0101, 0x0102, a room slot (0x0400 to 0x04FF), or sets 0x0103 to 0, and once after its own term start. A change
  of 0x0107 (a link reset) is sealed only after the reset's rekey is stored, never before it (below).
- History off: also one per period, once the period has begun. Keys tick every period (1.5), and a capsule holds
  the CK of its own period only, never R or any key that ticks forward, so it never opens a period that has not
  started when it is sealed.
- Like a rekey's output, a capsule is stored before it is published and republished as the same bytes after a
  crash (AO-4).

The latest posts, with history off, are what a member taken in at the moment of the seal gets (8.2, 10.5): the
keys of the last 50 posts, the same list a join packet built then carries, and the current epoch at the current
period, which opens that epoch's posts of that period, as for a joiner taken in without a rekey (8.2). A joiner
then ticks on to later periods; a reader takes the next capsule instead. When the keeper misses a period, Peek
shows the newest capsule it opened and nothing newer until the keeper seals again; posts of the missed periods
reach a reader only through the 50 post keys of a later capsule, as they reach a later joiner. With history off
the relays keep only the newest capsule (below), so a reader opens one period and its listed posts, as a joiner
taken in at that moment would.

Capsule, 4,455 B, one size:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | cid | |
| 33 | 46 | head | the newest entry the keeper held when it sealed; its (rotations, term) names the term |
| 79 | 36 | ER | the epoch the keys inside are for; history on: period 0; history off: the period of `time`, `floor(time / P)` |
| 115 | 4 | capsule sequence | u32; rises by one with every capsule of a term, and restarts at 1 in a new term |
| 119 | 8 | time | the keeper's corrected clock |
| 127 | 16 | salt | random per capsule |
| 143 | 8 | signer kid | the term key of the head's term |
| 151 | 4,240 | sealed plaintext | AES-256-GCM under KR, nonce 12 zero bytes, AAD bytes 0 to 150; plaintext below |
| 4,391 | 64 | signature | `Sign(term key, "reader capsule", bytes 0 to 4,390)` |

`KR = HKDF(L, salt = capsule salt, LBL("reader") || cid || ER || capsule sequence u32)`. The salt makes each
seal its own key, so a keeper that seals twice at one sequence (a crash before the store, or a replayed random
source with other contents) never reuses a key and nonce. L is 32 random bytes from setting 0x0107.

Plaintext, 4,224 B:

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | content key CK | at ER (8.5) |
| 33 | 32 | read-auth seed | of the rekey that made ER's epoch (8.5): the reader reads from relays as a member does (profile) |
| 65 | 32 | history secret hs | history on: of ER's epoch (8.5); history off: zero |
| 97 | 64 | name | setting 0x0100, text; zero when unset |
| 161 | 512 | about | setting 0x0101, text; zero when unset |
| 673 | 64 | avatar | setting 0x0102 value; zero when unset |
| 737 | 1 | room count m | 0 to 8 |
| 738 | 91 x m | rooms | slot index u8, then the room slot value (90, 7.3); open rooms only (flags bits 0 and 1 clear), by display order then slot index; the first 8 |
| | 1 | issuer count n | 1 to 8 |
| | 38 x n | issuers | rotations u16, term u32, term public key (32), ascending by (rotations, term), no repeats; the capsule's own term among them |
| | 2 | post key count k | history off: 0 to 50; history on: 0 |
| | 49 x k | post keys | room index u8, post id (16), post key (32), as in a join packet (10.5) |
| | | padding | zero bytes to 4,224 |

At most 4,223 B are used (by hand until V54: 738 + 8 x 91 + 1 + 8 x 38 + 2 + 50 x 49), so every capsule pads to one
size and says nothing about how many rooms, terms or posts it lists. The issuers are the newest terms, by (rotations,
term), whose certificates sign posts a reader may open: with history off those still in force, with history on any
that issued one. At most 8 (a guess, kept for version 1 and looked at again after the beta, 16 item 17); a post
signed under a certificate of a term not listed is not shown in Peek, though members see it.

The capsule never carries R, the log key, a mention seed, a wrap, path or node key, or any member data (roster,
Mc, certificates). The history secret it carries with history on opens only content keys and history secrets of
earlier epochs (8.5).

Checks:
- Relay (Go checker): length 4,455, version 1, cid, genesis type 2 or 3, ER period 0 with history on and
  `floor(time / P)` with history off, the signer kid is the term key of a start the relay keeps at the head's
  (rotations, term) (6.1, TK-8; the term key only, not the admin or voter keys a heartbeat may use), the
  signature, and the time held as a heartbeat's (5.6). It keeps the newest per cid by (head rotations, head
  term, capsule sequence), 4 with history on and 1 with history off, and serves them to any reader of the
  community's streams. A second capsule at a held (rotations, term, sequence) is dropped. With history off a
  newer capsule replaces the one held, so a reader finds only the newest period's.
  Relay profile: relay kind 4318, a regular kind, with a throwaway outer key per event as for
  every community kind but door answers; its one tag `s` is the stream id of the name "reader" (11.3). A reader asks
  for it by that tag with no read-auth, as a joiner asks for the descriptor: the capsule is what gives it the
  read-auth seed. A community whose descriptor or chain the relay does not hold gets none.
- Reader: checks the descriptor back to the cid (11.2), then takes a capsule whose signer kid is the term key of a
  start in that descriptor at the head's (rotations, term) (Signer), checks the signature (Signature), derives KR
  from L and opens the plaintext. Version, counts, the order of the issuers, text (1.1) and zero padding are checked,
  and the history fields against the genesis: hs zero with history off, post key count 0 with history on. Any failure
  refuses the capsule (Aead, Value, Cap, Order, Text, Padding). It then opens posts with CK as members do (8.6), and
  the listed posts with their post keys (commitment first, 8.6), and checks each certificate against the issuer of
  its term (term and kid both match). A reader holds no chain, so it cannot check the poster's role at the post's
  position (RO-1). It shows a post only when the certificate's role byte (10.4, display only) reaches the room's post
  role (in a kind 1 room: 4 or more); a member whose role was lowered after the certificate was issued still
  passes this check, and a reader cannot see an override (16 item 17).
- Reader, history on: it walks back as a joiner does (8.5). From the rekey header of ER's epoch, fetched by its
  epoch id, it follows prev entry by entry, fetching each by its id from relays as a member does, and opens
  each rekey header's history link and each voided epoch link item with the history secret the later one gave it,
  back to the first keying. It needs no chain for this: an entry id is the hash of the entry, and every link is
  sealed under a key that comes from the signed capsule, with cid and prev in the AAD, so a relay that serves
  another entry makes the fetch or the open fail.
- Reader, history off: it uses the newest capsule it opens. When that capsule's period is behind the reader's
  clock, Peek shows its posts and marks itself as not current (profile).
- A capsule changes no member's state and no keeper state. Members ignore capsules (profile).

What each side learns:
- A holder of the link: with history on, the posts of every epoch back to the first keying, voided epochs included,
  as a new member reads them; with history off, the listed posts (at most 50 per capsule) and the posts at the ER of
  each capsule it opens (its epoch in its period); the relays hold only the newest one, so a reader that does not
  keep fetching sees what a new member sees. In every stream CK keys (an open room not listed is still readable
  with CK, as for any member), the profile, the open rooms and the issuers' public keys. Not: the log (requests,
  roles, bans, deletes, settings beyond the profile), mention addresses, the member list, R, history-off posts
  outside the lists and ERs of the capsules it opened, or any capsule sealed after a link reset. It cannot post: a
  post needs a certificate (8.6, 10.4). The read-auth seed lets it read from relays as a member does; whether a relay
  also takes writes on it depends on the relay's write gate (profile, posting tokens), and members refuse a post
  without a certificate in any case.
- A relay: that a capsule exists, so that the community is public with ask to join off (a sealed setting
  otherwise); when the keeper re-seals one, so when the profile, rooms or link change, and with history off once
  per period while the keeper is up, which its heartbeats show anyway; the newest capsules per community (4 with
  history on, 1 with history off); and
  the fetches of read-auth holders it cannot tell from members'. Not L, not the contents.
- The keeper and admins: nothing about readers. A reader leaves no door request, no leaf and no count.
- Whoever holds the link learns as much as any other holder. A directory that lists a community's link (profile)
  can read its posts too.

Bans, resets and terms:
- A ban removes the line's leaf at the ban rekey, and the next capsule is sealed under the same L. Nothing on the
  wire stops a banned person who keeps the link from reading as any holder does: public means anyone with the
  link. Kryfo's app stops it on the banned person's own device (local ban record, below).
- A link reset (an admin sets 0x0107 to a new token and a new L) always rekeys. Once the
  requests entry that sets the new value is stored, the keeper makes a rekey that gives the tree a new root, so a
  new epoch with a new CK, history secret and read-auth seed; it stores it (AO-4) and then seals the next capsule
  under the new L, so under a new KR, at the new epoch. Members apply the rekey as any other: no new leaf, no new
  certificate, no request. The rekey is kind 1 with nothing removed or joined, node 1 alone under nodes 2 and 3
  (8.2). A
  holder of the old link opens no capsule sealed after the reset and holds no key of the new epoch, so it reads
  no post from the reset on, with history on or off. It keeps what it already opened. Capsules sealed before the
  reset stay on the relays until newer ones replace them: with history off the first capsule after the reset
  replaces the one held; with history on the relays keep 4, and until 4 newer ones replace them anyone with the
  old link, a holder who never used the link before included, can fetch one and open the history up to the
  reset, but nothing after it. A capsule someone saved keeps opening what it opened. So a reset ends reading of
  new posts at once; it does not take back what pre-reset capsules open.
- Ask to join switched on, or 0x0107 unset: no capsule is sealed from then on. This makes no rekey of its own:
  holders read new posts until the next rekey (history on) or the end of the newest period they opened (history
  off).
- A new term (takeover or owner start): the new keeper reads L from setting 0x0107 and seals under its own term
  key; capsules of a term that no longer counts are ignored as its heartbeats are (TK-8). An owner rotation alone
  changes nothing here.
- A void (FK-4): a capsule for a voided epoch opens only posts of that epoch; the new keeper's first capsule after
  the repair is newer by (rotations, term) and replaces it.

Local ban record (profile; no wire bytes, not a relay rule):
- When Kryfo's app applies a ban (7.1 action 4) that names its own line head, before it wipes the community
  (7.1), it stores a local ban record for that community. A timeout, a removal, a leave or a dispute freeze (10.7)
  stores none.
- The record is `HMAC(B, LBL("local ban") || cid)`, 32 B, where B is 32 random bytes the app makes once per
  install. Records and B sit only in the app's encrypted local state, with nothing beside them: no name, link,
  time or reason. Keyed this way the records are no list of community ids: without B nobody can test a record
  against a known community, and two installs never store the same record for one community.
- Before it uses a public link, the app computes the record for the cid the link leads to. If it holds it, it
  shows "This invite isn't available": no Peek, no door request. The check is local and sends nothing, so no
  relay, keeper or admin learns that a record exists. It covers every public link of that community, a reset one
  too. A personal invite an admin sends (an invite token other than the public link's) is not refused: it is the
  way back after a lift (7.1).
- It survives restarts and is cleared only with the app's data, by a reinstall. A lift (7.1 action 10) clears the
  line's entry in the ban set, not this record. It is never synced to linked devices and never sent anywhere: it
  stays on each device that applied the ban to its own line. An encrypted backup of the app carries it as it
  carries the rest of the app's state.

Security considerations:
- Public means anyone with the link. Every holder reads what the capsules open, the keeper cannot tell holders
  apart or count them, and the link can be passed on.
- A banned person is stopped only by the local ban record of their own app. A new install or another phone gets
  around it. The owner's tool is the link reset, which rekeys, so every old holder stops reading new posts at
  once; members apply one rekey and keep their leaves and certificates.
- With history on, a holder reads the whole post history a new member reads, and so does every holder of a new
  link after a reset.
- A reader holds no log, so it does not see delete requests (7.1 action 8), the ban set or a lowered role: Peek
  can show posts that members no longer show (16 item 17).
- A reset cuts old holders off from new posts at once, but with history on the pre-reset capsules the relays still
  hold open the history up to the reset for anyone with the old link, until 4 newer ones replace them.
- With history off the relays keep only the newest capsule, so a reader who does not keep fetching reads one
  period and its listed posts, as a joiner.

Size: 4,455 B per capsule, about 18 KB per community on a relay for the newest 4 with history on, 4.4 KB for the
newest 1 with history off. With history off the keeper
also seals one per period: about 428 KB a day at P = 900 s (96 periods), 107 KB at 3,600 s and 1.3 MB at 300 s
(by hand; V54 will check the capsule size). Vectors V54 to V59 (section 14).

## 11. Heartbeat and descriptor

### 11.1 Heartbeat (211 B)
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 32 | cid |
| 33 | 46 | head |
| 79 | 36 | ER |
| 115 | 8 | time |
| 123 | 16 | KCV at ER (zero in a community without a tree) |
| 139 | 8 | signer kid: the term key, the keeper admin key or a voter key of the start in force (AO-7, AO-6; Amendment 25) |
| 147 | 64 | `Sign(signer, "heartbeat", bytes 0 to 146)` |

Members and relays accept the same signers. A heartbeat under a start that is not in force is ignored (TK-8).
A heartbeat is under a start when its head's (rotations, term) is that start's and its signer is one the start
names; a member checks both (as the library does), a relay without the chain may check
the signer alone.
Members and relays hold a heartbeat more than D ahead of their clock, and the keeper never signs one at a lower
period than before (5.6, Amendment 30).

### 11.2 Descriptor (profile, clear, public)
The one object a joiner and the relay read before they hold any key.

| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | cid | must equal `H(LBL("genesis") || genesis body)` of the entry below |
| 33 | 8 | descriptor sequence | u64; rises by one with every descriptor of a term, and restarts at 1 in a new term |
| 41 | 350 | genesis entry | wire form (5.2), empty trailer |
| 391 | 1 | owner step count r | 0 to 64 |
| 392 | | owner steps | r wire entries, oldest first, each self-delimited by its header's body length and an empty trailer, each valid on the one before (4.2, 4.3) |
| | 1 | term start count s | 1 to 5 |
| | per start: 2 + n | start length u16, then the wire entry with its trailer | the newest owner start of the chain, then each quorum start after it, in term order; the last one is the current term's start |
| | 3 x 1,294 | door keys | yesterday, today, tomorrow, by day; each below |
| | 64 | read-auth public keys | (profile) current, then previous; 32 each |
| | 4 | rounded member count | u32, rule below |
| | 1 | door difficulty, proof of work alone | (profile) leading zero bits |
| | 1 | door difficulty, proof of work beside a token | (profile) no gate uses it in version 1; kept for a later gate type (M0-15) |
| | 2 | door rate | (profile) requests a minute; 0 means the door is closed to joins: the keeper refuses joins, the relay still takes door events at its minimum door rate (7.1a), except in a frozen community (4.3) |
| | 1 | minimum protocol version | a copy of setting 0x0001 (7.3); members check it against the setting |
| | 2 | entitlement length | 0 to 512 |
| | e | entitlement | (profile) bytes the core does not read; below |
| | 8 | signer kid | kid of the term key named by the last term start |
| | | padding | zero bytes to the size class (8.7) |
| end - 64 | 64 | signature | `Sign(term key, "descriptor", everything before)` |

Door key, 1,294 B: kid of the public key (8), day u32 (UTC day number), KEM id u16 (0x647a; version 1
descriptors carry no other id, and 0x0020 is for test vectors only), public key (1,216),
`Sign(term key, "door key", cid || day || KEM id || public key)` (64). The days must be consecutive. The
separate signature lets a door key be checked on its own, without the descriptor around it.

Why the term start chain: a relay checks a quorum start against the voter set of the start of its base's term
(RL-6, FK-0), and that set comes from the newest owner start, minus one candidate per quorum start. Each quorum
start removes its candidate, so at most four follow an owner start (2.4). The relay and a joiner check the
chain as 6.1 says: the owner start under the owner key of its own rotation count (O_r, r = its rotations
field), each quorum start against the one before, with the lost report of a quorum start checked under that same
O_r (6.6). Every start in a descriptor is at one rotation count c, the owner start's, and c may be below the
rotation count r the descriptor carries while a start of the older count is in force (Amendment 16); such a
descriptor is valid, and the relay's Go checker must not refuse it. A descriptor with a start at a count above r
is refused. The owner start pins the rotation of its own count: its pinned rotation is the id of the carried
rotation c, or the genesis entry id when c is 0. The keeper carries every rotation it holds, so in the window of
Amendment 16 its descriptor carries rotation k while its starts are at count k-1.

Voids in a descriptor (OW-3, Amendment 21). When the descriptor carries rotation c+1, the reader applies its void
position to the starts: the owner start is refused when its position is at or after that void position, and so
is a quorum start whose lost report O_c signed at or after it (6.6). A start the void reaches makes the whole
descriptor refused, since the starts after it rest on it. A report by the lost keeper's admin key is never voided.
Vector V43 (section 14) has a descriptor that carries rotation 1 while its owner start is at count 0, the same
with a rotation whose void position voids that start, and a descriptor from the retired key that the prefix rule
refuses; a quorum start whose owner-signed lost report the carried rotation voids (refused) and the same with the
keeper admin's report (valid); a start at count 1 that is newer at a lower term than a start at count 0; and a
start at a count above the rotations carried (refused).

Transfers in a descriptor (4.3, Amendment 24). The steps are one owner line. A transfer below the newest carried
step is pinned by the step that rests on it. When the newest carried step is a transfer, the owner start is at its
count, names it and rests on its base head, and that start is its pin; a descriptor that carries a transfer as its
newest step with its starts at a lower count is refused. A joiner checks the pin without the base entry (prev equal
to the base head id, the head at the count below) and compares the base with the chain when it fetches the head
(JN-1). Vector V47 (section 14) has a descriptor with a transfer and its pin, the refusals, and a pair of which
neither is newer.

Owner line from a descriptor (built in the relay checker). A reader that judges
evidence against a descriptor (a relay without the chain) takes the carried steps as the owner line, each rechecked
on the one before. A transfer a checked descriptor carries is pinned there by the owner start (the newest step) or
by the step that rests on it (an older one), so the reader takes it as a step of the line without its own pin in
the trailer, and evidence above it (12) is checked on that line. This is not section 12's bare transfer: that one
comes in evidence with nothing that pins it and still never counts as the line's step on its own.

Descriptor time (for the clock hold, 5.6): the latest header time among the owner steps and term starts the
descriptor carries; the genesis does not count.

Who compares descriptors for an owner dispute: the relay when a descriptor is offered beside the one it holds, and a
joiner before it trusts a descriptor it fetched from more than one relay. Where two descriptors split at one count
and one step there is a transfer, either makes kind 3 from the two steps as the descriptors carry them, the transfer
without its pin (12), and holds and passes it on, so every device that takes it is frozen (4.3).

Rules:
- Parsed in order with every length checked against its cap (2.4). The bytes between the signer kid and the
  signature must be zero, and the whole descriptor must be one size class (8.7). Nothing else may be left over.
- Signed only by the term key of the current term, since its door keys are; a keeper-capable device that is not
  the keeper publishes no descriptor.
- Before the order below, two descriptors are compared at the first count where their steps differ: where either
  step there is a transfer, neither descriptor is newer, and the reader holds the two steps as evidence (12): the
  community is frozen (4.3). A relay keeps the descriptor it holds and serves the two steps on the control stream
  (relay kind 4319), and from then on refuses every new descriptor of the community (relay freeze, 4.3).
  In the prefix rule the newest held step, when it is a transfer, is compared by entry id, and a rotation and a
  transfer are never the same step.
- Ordered by (rotations carried, the rotations and term of the current term's start, sequence), never by a relay
  timestamp (outline 5.2): a start at a newer count may sit at a lower term than one at an older count. A newer
  descriptor must carry the held one's rotations as a prefix, compared as relays compare stored rotations
  (outline 4.3, 2.2): by entry id below the newest held rotation, and the newest by revealed key and commitment
  only, since its live holder may re-sign it. In the window of Amendment 16 the honest descriptor carries the new
  rotation, so a descriptor whose owner start the retired key signed at or after the void position either leaves
  that rotation out, and is not newer, or carries it, and its start is void. An owner start the retired key
  signs below the void position is valid by position on the chain as here (Amendment 16). The owner's tooling puts
  the void position at or below the newest start of the old count (Amendment 23), so such a start is at a lower
  term than the start the honest descriptor carries, and a descriptor on it is not newer; a start at that term or
  above is void. With a void position above the newest start of the old count, which the tooling does not make, a
  descriptor on a backdated start at that term that carries the rotation would be taken until a descriptor on a
  start at the new count arrives.

Sizes (computed): 4,422 B with no rotation, no term start and no entitlement; the V23a descriptor (one owner
start with three voters, no entitlement) 4,892 B, padded to 8,192 B; with the Kryfo entitlement of 135 B,
5,027 B, still the 8 KB class. With 64 rotations, one owner start and that entitlement, 29,027 B. The largest
possible (64 rotations, an owner start with four voters, four quorum starts with four votes and a lost report
proof each, 512 B of entitlement) is 32,172 B, inside the 32 KB class. A transfer adds 489 B: the Kryfo case
with one transfer, one owner start with three voters and the 135 B entitlement is 5,516 B, the 8 KB class. With 63
transfers and one rotation in place of the 64 rotations of the largest case, about 39,354 B, the 64 KB class and
inside the 65,536 B cap (2.4) (computed).

Entitlement (Kryfo profile). The core treats it as opaque bytes: it checks only the length and the descriptor
signature over it. The relay reads it to set budgets and retention. The Kryfo profile's starting layout, 135 B,
whose final form is set with the payments design:

| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 1 | issuer key index: which entitlement key, from a list the application pins |
| 2 | 32 | cid |
| 34 | 1 | level (profile) |
| 35 | 4 | member cap for that level |
| 39 | 8 | not before |
| 47 | 8 | expiry |
| 55 | 16 | entitlement id (random) |
| 71 | 64 | `Sign(entitlement key, "entitlement", bytes 0 to 70)` |

A descriptor without an entitlement (length 0) is the free level. The signer names the cid, so the issuing
service holds which community has which level until the expiry; that is a held item to list publicly.

Rounded member count: two significant digits, rounded down. Below 100 the count is exact; 230 to 239 show as
230; 1,200 to 1,299 as 1,200 ("1.2k"); 12,000 to 12,999 as 12,000; 110,000 to 119,999 as 110,000. The same rule
sets the band that rebuild seal parts are padded to (10.6): hiding the count more finely than the public number
buys nothing.

### 11.3 Rotating storage tags (MD-3; an option, not in version 1, Amendment 15)
In force (profile): a stream id is stable for the community's life,
`first 16 B of H(LBL("stream") || cid || name)`, with the Kryfo profile's names ("control", "door", each room
id, "desc", whose id is the descriptor's `d` tag (the name relays and the engine use), and "reader" for reader capsules,
10.8). Mention
addresses already change daily (8.8). The bytes below are what MD-3 would take if it is ever chosen. A version 1
device does not use them, and the labels `stream seed`, `stream tag` and `alias table` stay reserved.

Keeper stream list (relay profile, Amendment 47, kind 4321): the
keeper of the term in force gives each relay of the community the community's stream ids, so a relay can carry out
a removal order (and later budgets, retention and the 9.4 sweep) without the aliases above. Bytes: version u8 (1),
cid (32), seq u64, count n u16 (0 to 300), the n stream ids (16 each, strictly ascending, no repeats), the term
key's kid (8), then `Sign(term key, "stream list", every byte before)`; at most 4,915 B. The list names every
stream the relay may hold for the community: each room stream that ever held a room (open, closed or emptied while
its posts are kept), "control", "door", "desc" and "reader". Sequence: seq rises by one with every new list
under one term key, and a new term starts again at 1; the keeper sends a list after its term start is stored, after
every stored requests entry that sets a room slot, and once a day again (same bytes when nothing changed). Newest
only: the relay keeps one list per cid; a list under another term key replaces it when it checks against the term
key of the descriptor the relay holds, under the same key only a higher seq replaces it, and a tie keeps the stored
one. After an owner dispute the relay takes no new list (relay freeze, 4.3); the stored one stays. Relay kind 4321 on the control stream, under the control write key of the term in force,
content base64 of the bytes. Never readable: the relay refuses any filter naming the kind and serves it to nobody,
members and the keeper included; it is read only on the relay's own box, by the removal command. It holds stream ids
only (no room names, no members, no keys), but it ties a community's post streams to its cid and says how many it
has: a held item to list publicly. A keeper can leave a stream out or name another community's; the relay removes
every id on the list of the community an order names, warns when another stored list names the same id, and never
takes another stored community's fixed streams (control, door, descriptor, reader) from a list.

- Tag seed of UTC day d: `TS_d = HKDF(R, salt = cid, LBL("stream seed") || u32 d)`, with R the root of the ER in
  force at 00:00:00 UTC of day d, restarted by a kind 3 rekey, as for M_d (8.8); that is the outline's "which
  seed counts" rule.
- Alias: `alias(stream, d) = first 16 B of H(LBL("stream tag") || cid || TS_d || stream id || u32 d)`. Events of
  day d are stored and fetched under it.
- Alias table, the object the keeper gives the relay ahead of each day: version u8 (1), cid (32), day u32, count
  u16, then per stream its stream id (16) and alias (16), the term key's kid (8) and
  `Sign(term key, "alias table", everything before)`. 2,223 B for 66 streams (computed). The relay needs it to
  enforce budgets, retention, deletions and removals, so the relay itself still links every day.

What the outline lists as costs stays true in these bytes: a member back after n days asks for n aliases per
stream, which links those days again at the live relay; cursors restart every day; and a joiner with history on
cannot derive TS_d for days before its join (it holds no past root), so it would have to be given every past
alias table, by the keeper in the join packet or by the relay.

### 11.4 The owner key for an outside verifier (Kryfo profile)
The relay checker has OwnerKey and VerifyOutside for it. The labels are decided. No change to the Kryfo Tree Key
wire format.

An application outside the community (Kryfo's Discover intake tool) may need to check that an object was signed by
the community's current owner. It holds no key of the community and reads only the descriptor, which any reader
fetches by its `d` tag without read-auth (10.8).

Owner key of a descriptor. For a descriptor that checks (11.2), with r owner steps carried, the owner key of the
descriptor is O(r) (4.3): O_0 of the genesis body (bytes 0 to 31) at r = 0; else, for the newest carried step, the
revealed key (body bytes 0 to 31) when it is a rotation, or the new owner key (body bytes 174 to 205) when it is a
transfer. It is the key of the carried count, not of the count of the starts: in the window of Amendment 16 the
starts sit one count below and the key is still O(r).

Which descriptor. The verifier fetches the descriptor of the cid from every relay it uses (kind 34310, `#d` = the
stream id of "desc", 11.3), checks each in full (11.2), and takes the newest by the 11.2 order. When two split at a
count where either step is a transfer, or the verifier holds kind 3 evidence for the cid (12; relay kind 4319, 4.3),
the community is frozen. A verifier keeps, per cid it has accepted an object for, the highest (count, entry id of
the step) it has seen, and treats a fetched descriptor below it as stale: it keeps the higher one, so a relay
serving an old descriptor cannot bring back a retired key.

Outside objects. An owner key may sign objects outside the chain only under a label of section 3 that names an
outside object (`discover listing`, `discover withdraw`), as `Sign(O(r), label, bytes)` (2.1, SIG-1 in full). Such an
object carries, inside the signed bytes, the cid (32) and the count r (u16) whose key signs it, and is at most
65,536 B before the signature (2.4). The verifier refuses it when r is below the descriptor's count (a retired key:
the rotation or transfer at r+1 ended it), holds it when r is above (the keeper has not yet published a descriptor
with that step, below), and checks the signature under O(r) when equal; under any other label it is refused. Void
positions (OW-3) do not apply to outside objects, which have no position; the count rule stands in for them, and it
is stricter: every object under O(r-1) is refused once step r is carried.

Signing (library call `ktk_outside_sign`, ABI 4, additive). The owner's application
signs through the library, so the owner seed never leaves it: in the seed s_r of O(r), a label code (1 `discover
listing`, 2 `discover withdraw`) and the bytes; out the 64 B `Sign(O(r), label, bytes)`. Any other code is refused
(Value, 6), bytes over 65,536 B too (Cap, 3), and bytes shorter than the cid and count they open with, 34 B
(Truncated, 1). The library does not read the cid or the count: the application signs at count r only once a
descriptor carrying step r is seen (Lag). V90 cases 1 and 2 are its byte-for-byte vectors.

Lag. The descriptor is signed by the keeper's term key, so a new owner step shows only when the keeper publishes a
descriptor that carries it; with the keeper offline the verifier keeps seeing O(r-1) for that time, and in that
window the retired key still verifies an object signed under count r-1 (accepted). The verifier reads the descriptor
again before it acts on an object (Discover: at pull and again at decide), and the owner's application signs at
count r only once it has seen a descriptor carrying step r.

Owner dispute. A frozen community stays frozen (4.3); there is no settling. The verifier refuses every outside object
for it from then on, under either side's key. A relay serves the evidence as kind 4319 (4.3), so a non-member learns
of a dispute from any one relay.

The labels are `ktk/1 discover listing` and `ktk/1 discover withdraw` with the zero byte (1.3), so no chain object's
signature can be replayed as one, nor the reverse.

Security considerations. The live owner key sits on the owner's device: whoever holds it can sign outside objects at
its count until the owner rotates. In a community S is only in the recovery file (4.3), so a stolen phone cannot
rotate, and one rotation from the recovery file ends the stolen key for every outside verifier at the next
descriptor. In a group of up to 1,000 S is on the phone too (4.3, "Where S lives"), so a thief can rotate or transfer
first; a transfer racing the owner's rotation is an owner dispute and freezes the group. A verifier is only as
current as the newest descriptor it fetched (Lag).

## 12. Fork evidence (FK-8)
| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 1 | kind: 1 two entries at one position, 2 two votes by one voter, 3 two owner steps at one count, at least one a transfer |
| 2 | 32 | cid |
| 34 | 4 | length of item A |
| 38 | a | item A |
| | 4 | length of item B |
| | b | item B |

Kind 1, seq above 0: each item is a header (169) and its signature (64). Valid if both headers have the same
cid, rotations, term and seq, the same signer kid, different bytes, and both signatures verify under that
term's term key. 508 B (computed).

Kind 1, seq 0 (two term starts at one term): each item is a whole wire entry with its trailer, both must be
valid by FK-0, and both must be of one kind: two owner starts, or two quorum starts. An owner start and a quorum
start at one term are not evidence: the owner start outranks the other (6.1, Amendment 17), so the pair stops no
sending (FK-10) and is no trigger to vote (TK-3). A relay keeps and serves such a pair all the same (RL-7), and the
relay's Go checker applies the same kind rule. Two quorum starts are evidence only at the newest rotation count the
device holds (Amendment 40): after a rotation, the dead-term test no longer applies at the old count (Amendment 22),
so two quorum starts there can both be valid with no voter in both trailers, and such a pair blames nobody. Below the
newest count a device therefore takes neither (it waits, as for a dispute, until the start at the new count, which
the owner publishes with the rotation, outranks both), but the pair is no evidence: it is no trigger to vote (TK-3)
and the device does not publish or send it on (FK-8). A relay keeps and serves such a pair all the same (RL-7). At the newest count the rule stands as before: two valid quorum starts at one term need a
voter in both trailers, who signed twice (simulator invariant 17, read at the newest count). At most about 1.2 KB.

Kind 2: each item is a standalone vote (208). Valid if both have the same cid, rotations and term, the same
voter kid, different bytes in 1 to 135, and both signatures verify. 458 B (computed).

Kind 3: each item is a whole owner step on the wire: a transfer with its pin in the trailer or with an empty
trailer (as a descriptor carries it, 11.2), or a rotation with an empty trailer (4.2, 4.3). Valid if both have the
same cid and count, at least one is a transfer, their predecessors are the same step (versions of one rotation count
as one), their entry ids differ, and each is valid, a transfer's pin checked where it carries one. A transfer without
its pin still needs s_n, so the pair shows that one seed signed two steps at one count; any two transfers count,
to one new owner too. A device or relay that takes kind 3 holds its transfer without a pin as a step of that dispute
only: it never counts as the line's step on its own, and the control stream still refuses it (4.3). 1,377 B for a
transfer and a rotation, 1,962 B for two transfers with three voters per pin, at most 2,026 B; 906 B for a transfer
without its pin and a rotation (computed). Two
versions of one rotation are not evidence (OW-3). It is checkable by anyone holding the step at the count below. It
is no trigger to vote (TK-3), and unlike kinds 1 and 2 it changes the state whatever newer starts exist: the
community is frozen (4.3).

Relay kind (relay profile): a relay keeps and serves fork evidence as kind 4319 on the
control stream; after kind 3 it freezes the community (4.3, relay freeze), and it makes kind 3 itself from two
descriptors that split at a transfer (11.2). A relay without the chain checks kind 3 on the owner line of the
descriptor it holds (11.2, owner line from a descriptor).

Evidence is checkable by anyone holding the term start (kind 1), the voter set (kind 2) or the step at the count
below (kind 3). Kinds 1 and 2 change nothing by themselves below a newer unique start's base (FK-3).

## 13. Size limits
The caps are in 2.4. The size classes are in 8.7. A part never exceeds 64 KB (one transport event, profile).
The largest entry is a requests entry of 64 requests near the 32 KB body cap.

## 14. Test vectors

Files, in the vectors folder, with their generators under the same paths in model/ (paths below are relative to
them): vectors-0.2.json (from vectors.py),
xwing/xwing-vectors.json (from xwing/ktk_xwing_test.go), xwing/xwing-cross.json (V20: inputs.json, the four
out-*.json, tools/, go-std/, go-hand/, rs/), ed25519/ (V14, V15: ed-inputs.json, out-go.json, out-rust.json,
ed-cross.json, go/, rs/, tools/, and fetch.sh for the CCTV and speccheck inputs), mldsa/ (V3: seeds.json, out-openssl.json, out-go.json, out-rust.json,
mldsa-cross.json, go/, rs/, tools/), rebuild/ (V21: inputs.json, plain.json, out-gostd.json, out-openssl.json,
v21.json, tools/), vectors-0.3.json (V24 to V31, from vectors-0.3.py, which reads vectors-0.2.json and
rebuild/v21.json for the shared inputs; rerun it whenever either changes), vectors-0.4.json (V23a, V32 to V35
and the sums for 7.1 action 10 and 8.9, from vectors-0.4.py, which reads vectors-0.2.json, vectors-0.3.json and
xwing/xwing-vectors.json; its descriptor sums replace the two descriptor sizes in vectors-0.2.json, 5,522 and
29,522 B, which predate the layout), mention/ (the V32 seal: inputs.json, plain.json, out-gostd.json,
out-openssl.json, v32seal.json, tools/, which read vectors-0.4.json), vectors-0.5.json (V36, V37, from
vectors-0.5.py, which reads vectors-0.2.json and vectors-0.3.json), vectors-0.6.json (V38, the refusals of
non-canonical bytes and the held sets, from vectors-0.6.py, which reads vectors-0.2.json, vectors-0.4.json and
the toy chain model chain_toy.py), vectors-0.7.json (V39, V40, from vectors-0.7.py, which reads vectors-0.2.json
and chain_toy.py), vectors-0.8.json (V41 to V43, from vectors-0.8.py, which reads vectors-0.2.json,
vectors-0.4.json and chain_toy.py), vectors-0.9.json (V44 to V49, from vectors-0.9.py, which reads
vectors-0.2.json, vectors-0.4.json and chain_toy.py, with r'_1 to r'_64 from OpenSSL and Go), parts/parts.json (V22 (b), V23 parts, V21b (c), from parts/run.sh), days/days.json (V22 (a), V50 to V52, from days/days.py, which runs parts/parts.py unchanged and adds to its chain; days/check.sh reads its digests with the relay's Go checker), repair/repair.json (V22 (c), from repair/repair.py, which runs tree/tree.py unchanged up to its scenarios), days/more.json (V62 to V64, from days/more.py, which runs days.py and parts.py unchanged), tree/rootonly.json (V61, from tree/rootonly.py, which runs tree.py unchanged), card/card.json (V65, from card/card.py, which reads vectors-0.2.json). A held set lists signed objects and the state every delivery order of them gives; the state
comes from the toy model's rule, not from the core. Fixed
inputs: seeds are counting bytes (for example `01 02 ... 20`), listed in the JSON. Status: **made** (generated
here), **one impl** (made by one implementation, not a cross-check),
**cross-checked** (the same answers from independent implementations, named in the row), **to make** (needs
code or a library not used here).

| id | vector | status | source |
| :- | :- | :- | :- |
| V1 | kid of a key; LBL bytes | made | hashlib |
| V2 | owner chain: S and the salt to s_1, s_2, s_64, O_1, O_2, O_64, q_1, q_2, q_64, r_1, r_2, r_64, c_64, c_2, c_1; another O_0 gives another s_1 and O_1; rotation 1 (void position (1, 2), predecessor = the genesis id): body, header, entry id, signature, wire | made | python cryptography (HKDF, Ed25519 keys), with the V3 public keys |
| V3 | ML-DSA-65 public keys from q_1 to q_64 (KeyGen_internal), all 64 | cross-checked | OpenSSL 3.5.5 (genpkey with a seed), Go 1.26.9 crypto/internal/fips140/mldsa (NewPrivateKey65), RustCrypto ml-dsa 0.1.2 (SigningKey::from_seed): byte-equal on all 64 |
| V4 | withdrawn: the one-step commitment is not used (4.2) | | |
| V5 | genesis body, cid, header, entry id, signature (c_1 of V2); also reproduced from its seeds (V2 S, salt, O_0 seed) and the 64 V3 public keys through the library's genesis call (4.2) | made | python cryptography; the core's genesis call, byte for byte |
| V6 | owner term start (term 1, three voters, pinned rotation = the genesis id): body, header, entry id, signature, wire | made | python cryptography |
| V7 | the same unsigned entry under a second valid signature (another nonce): same entry id, no evidence (a second valid signature is not evidence) | made | own curve code; both signatures also verified by python cryptography |
| V8 | first rekey of a tree (kind 3, no history link): root, salt, KCV, read-auth seed, one wrap key and item, parts root over two items, header, epoch id; a history secret and link (CK 77..96, hs 55..74) for the same root as a standalone derivation; the salt is a fixed input, not derived (8.1) | made | python cryptography |
| V9 | epoch keys CK, LK, room, mention for E1 | made | python cryptography |
| V10 | admin request (ban), requests entry: plaintext, entry key, sealed body, header, entry id | made | python cryptography |
| V11 | quorum term start (term 2, votes by B and C): vote message, votes, body, header, entry id, trailer, wire | made | python cryptography |
| V12 | standalone vote; double-vote evidence (kind 2); two-entry evidence (kind 1) | made | python cryptography |
| V13 | heartbeat; certificate; post key, commitment, head prefix | made | python cryptography |
| V14 | Ed25519 edge cases under 2.1: the 8 small-order and 6 non-canonical encodings; S + L refused; a mixed-order key where cofactorless refuses and cofactored would accept, and one where both accept | cross-checked | own curve code, rule as written; the three signature cases give the same answers in the Go and Rust 2.1 wrappers (2.1) |
| V15 | the C2SP CCTV Ed25519 set (commit b88c4b20, 914 vectors) and the 12 ed25519-speccheck vectors run through 2.1; 20 non-canonical mixed-order keys checked at issue | cross-checked | own curve code, Go 1.26.9 wrapper, Rust ed25519-dalek 3.0.0 wrapper: same answer on all 929 (table in 2.1) |
| V16 | padding class boundaries | made | script |
| V17 | X-Wing published vector (0x647a, HKDF-SHA256, ChaCha20-Poly1305) reproduced, as a check of the harness | one impl | filippo.io/hpke v0.4.0 with go.mod moved to x/crypto v0.45.0 and x/sys v0.38.0 for an offline build, Go 1.25.0: passes |
| V18 | X-Wing for KTK's suite (0x647a, 0x0001, 0x0002): seed, public key, fixed 64 B randomness, info, enc, KEM shared secret, ciphertext; open checked | cross-checked | filippo.io/hpke v0.4.0 test hooks; the same bytes again in all four V20 paths |
| V19 | X-Wing open with the X25519 share zeroed: refused | cross-checked | filippo.io/hpke v0.4.0; widened in V20 to all 14 non-contributory encodings |
| V20 | the XW-1 gate: one seed, four infos (V18's; door; join packet; rebuild, all three with a fixed test cid, `5a7d07ef...`, not the V5 cid) with fixed 64 B randomness each: public key, enc, KEM shared secret, ciphertext byte-equal, HPKE key and base nonce from the two composed paths; every random seal opened by all four; 14 non-contributory shares refused | cross-checked | Go 1.26.9 crypto/hpke, Go composed path, OpenSSL 3.5.5 composed path, Rust `hpke` 0.15.2 `XWingRejectNonContrib` (2.3) |
| V21 | rebuild seal (10.6): member rebuild key (seed 00..1f), info with the V5 cid, prev = the V11 quorum start id and leaf 7, plaintext of a fresh leaf key and a term 2 certificate, fixed 64 B randomness: enc, KEM shared secret, HPKE key and base nonce, ciphertext, the 1,466 B item | cross-checked | Go 1.26.9 crypto/hpke and the OpenSSL 3.5.5 composed path (V20's), byte-equal |
| V21b | join request, rollover and join packet sealed end to end. Door half made (vectors/door/door.json): join requests with note length 0 and a 256 B note sealed to the V23a door key of the day with fixed randomness, zero-padded inside the seal to the room a work gate leaves (2,417 B), and the note 0 request sealed again for a token gate (2,080 B room); request hashes, enc, ciphertext, contents, opened with the door seed back to the request. Join packet (c) made (parts/parts.json). Rollover to make | door half and join packet made; rollover to make | Go 1.26.9 crypto/hpke and the OpenSSL 3.5.5 composed path, byte-equal, and the core's seal and open; the join packet (c) in parts/parts.json, cross-checked by the core's parts vectors |
| V22 | digest header and parts with a real tree; repair rekey with versions and hints; rebuild rekey; a grow inside a digest window. (a) made (days/days.json): the daily digest of day 20775 on the parts chain, end head a checkpoint at 00:00 of day 20776; 25 kind 2 wraps for the 21 nodes the window's two rekeys made fresh, under each child with a member at the window end, none under leaves 64, 200 and 6 or the emptied node 228 (Amendment 26); the cover of the join at leaf 7, eight nodes, the empty seat at leaf 6 under a fixed throwaway key and nodes 9, 17 and 33, empty, under their own keys (Amendment 27); the list of the two rekeys; seven parts. Checked: members 0, 5, 65, 202 and 255 reach the end root, X_W and the list from their start keys; the old keys of 64 and 200 and the joiner's keys are no wrapping key; the zero key ticked does not open leaf 6's wrap. (b) made (parts/parts.json). (c) made (repair/repair.json): repair rekeys on two trees (depth 4 history on, depth 3 history off), two voided branches each, restated removals, newcomers shut out, versions and hints, a type 7 part and leaf list, every holder's path and the late joiner's walk. A grow inside a window is made as running digests (V63). Rebuild to make | (a), (b), (c) made; rebuild to make | (a): python cryptography with the tree.py keeper; the relay's Go checker reads every part, the header, digest id and leaf list. (c): repair.py (python cryptography, from the spec text) and the core, byte-equal |
| V23 | door proof of work; part checked with the leaf list of top part 0. Work made (vectors/door/door.json): the V21b note 0 content under the V23a descriptor (difficulty 20), the sealed hash, the first nonce from 0 that meets it, w; refused (Value): difficulty byte 19, a nonce that falls short, a day no carried key has; NotHeld: a kid no carried key has; a token content passes. Parts made (parts/parts.json): every part checked with its entry in the leaf list of top part 0 | made | python hashlib and the relay's Go checker (the core leaves the work to the caller); the parts in parts/parts.json, cross-checked by the core's parts vectors |
| V23a | descriptor (11.2): V5 genesis, V6 owner start, three door keys with the V18 public key signed by term key 1, no entitlement; padded to 8,192 B | made | python cryptography; fixed inputs, not a real tree |
| V32 | mention key commitment over the V18 public key, day seed (the E1 mention seed), address, HPKE info, wrap plaintext (8.8); the wrap sealed to the V18 key (seed 00..1f) with fixed 64 B randomness (c0..ff): enc, KEM shared secret, HPKE key and base nonce, ciphertext, the 1,280 B wrap content | cross-checked | hashlib, python cryptography; the seal by Go 1.26.9 crypto/hpke and the OpenSSL 3.5.5 composed path (V20's), byte-equal |
| V33 | notice key certificate signed by O_0 (5.5); layout only: the V5 cid is a private tree, not an official community | made | python cryptography |
| V34 | period correction object signed by O_0 for the V28 history-off cid (P = 900 s), floor and time consistent; layout only, since type 0x0E is refused in version 1 | made | python cryptography |
| V35 | rotating tags option: tag seed from R1 and one alias (11.3, not in version 1) | made | python cryptography |
| V36 | lift (7.1 action 10) of the V10 line and an early timeout end (action 5) by admin A, made at the V30 head; the requests entry at (0, 1, 6) carrying both; the checkpoint at (0, 1, 7) whose delta has the lift as a ban item of kind 0, with the empty ban set root; a timeout delta item with end time 0 | made | python cryptography; the other roots are V24's fixed sets, as in V25; the target's running timeout is a fixed input (no timeout request is in the V10 chain), so the timeout item stands alone |
| V38 | trailer tag 3 (5.2, 6.5, 6.6): a reason 3 quorum start from the V6 owner start with a keeper lost report signed by O_0 for term 1, as standalone report (119 B), trailer value (kind 2, bytes 39 to 118 of the report), trailer and wire; a reason 4 quorum start with a hand-off signed by term key 1, trailer value and wire; a refusal case: the lost report value with signer kid before time | made | python cryptography; fixed inputs from V5, V6 and V11; still to run in the relay's Go checker |
| V39 | held sets on a start that rests on an outranked term (6.1, Amendment 20): an owner start and a quorum start at term 2, then a quorum start at term 3 on the outranked start, the same on an entry of its term, an owner start at term 3 on that entry, a quorum start at term 4 on the term 3 one, and the same starts without the owner start | made | the toy model's rule (chain_toy.py), each object signed with python cryptography |
| V40 | held sets on the void of a keeper lost report (6.6, Amendment 21): a reason 3 quorum start at term 2 with a report signed by O_0 and rotation 1 with the void position between the base and the start, at the start and one above it; the same start with a report by the lost keeper's admin key; and rotation 1 voiding an owner start at term 2, so the quorum start it outranked and a term 3 start on it count again | made | as V39; rotation 1 from the V2 owner chain |
| V41 | held sets on the dead-term test at the newest rotation count (6.1, Amendment 22): a takeover at term 2, rotation 1 with its void position after the takeover's first entry, an owner start at count 1 on that entry, and an owner start by O_0 at term 2 below the void position; the same with a quorum start at term 3 between; a count 1 start at term 2 below a count 0 quorum start at term 3; rotation 1 held with no count 1 start, so a start on the outranked term counts; and the backdated start with no rotation held, where it kills the takeover's term | made | as V39; rotation 1 from the V2 owner chain, count 1 starts signed by O_1 |
| V42 | held sets on an owner start's base (6.1): an owner start on a quorum start that rests on a dead term, on an entry of such a start, and on an entry of a quorum start without a quorum; the first two again without the outranking owner start, where the owner start counts | made | as V39 |
| V43 | descriptor (11.2, Amendment 16): the V23a descriptor with rotation 1 carried while its owner start is at count 0, sequence 2, with its SHA-256; refused (TermStart): the same with rotation 1 re-signed with the void position (0, 1, 0); not newer: a descriptor with no rotation and an owner start by O_0 at term 2 under its own term key; refused (TermStart): rotation 1 re-signed with the void position (0, 1, 5), the V23a owner start and a quorum start at term 2 whose keeper lost report O_0 signed; valid: the same with the report by the keeper's admin key; newer: one rotation 1 re-signed with the void position (0, 9, 0) and an owner start by O_1 at term 2, against the same rotation and an owner start by O_0 at term 3; refused (Position): the count 1 owner start with no rotation carried | made | python cryptography; fixed inputs from V2, V6 and V23a |
| V44 | owner transfer at count 1 from the V5 genesis (4.3): O_1, r_1 and c_2 of V2; a new chain from S' = 41..60, the new salt 61..70 and O'_0 from seed 71..90: s'_1, O'_1, q'_1, all 64 r'_j, c'_64, c'_2, c'_1; the pin (owner start at count 1, term 2, on the V6 start, the V6 voters, term key seed 91..b0, pinned step the transfer id); the void one past the base, (0, 1, 1); body, header, entry id, signature, trailer, wire; then rotation 2 revealing O'_1 on the transfer; the successor's recovery check | cross-checked | python cryptography; pk'_j from q'_j by OpenSSL 3.5.5 (genpkey with a seed) and Go 1.26.9 crypto/internal/fips140/mldsa, byte-equal; the core reproduces every byte |
| V45 | transfer refusals: a commitment mismatch (O_2 at count 1); a zero c'_1; O'_0 of small order, equal to O_1, equal to O_0; signed by O_0 in place of O_1; no tag 4; a pin under another key, naming another id, or with a prev other than the base head id; a base head at count 1; count 64; the old chain's rotation 2 on the transfer; an owner start at count 1 signed by O_1; kind 3 refused: one transfer with and without its pin (one id), a transfer without its pin carrying a co-signature | made | python cryptography |
| V46 | held sets on the owner line: a transfer with its pin (counts; the same transfer without its pin refused); the old owner's rotation 1 and the transfer (frozen); old rotations 1 and 2 and the transfer (frozen at count 1); rotation 1, a start at count 1, a transfer at count 2 and the old seed's transfer at count 1 to its own key (frozen, not taken), and the same without that transfer; two transfers to two owners; a rotation and two transfers, and each pair (frozen); a twin O_0 owner start below the void (no effect); a count 0 takeover race under the transfer; the new chain's rotation 2 and the old chain's; the pin's base not held; kind 3 held after the objects, its transfer without its pin: the old seed's rotations 1 and 2 with the honest transfer, two transfers to one new owner, the honest transfer and a second one to its owner (each frozen) | made | chain_toy.py with the owner line; made-up r'_j (the rules read only the commitments) |
| V47 | descriptor with the V44 transfer and pin, its SHA-256; refused: the transfer newest with the start at count 0, a pin whose prev is not the base head id; neither newer: the transfer descriptor against one on old rotations 1 and 2, an owner dispute at count 1; mixed steps (rotation 1, a transfer at count 2 and its pin) read self-delimited | made | python cryptography |
| V48 | fork evidence kind 3: two transfers at count 1 (1,962 B); the V44 transfer and the V2 rotation 1 (1,377 B); not evidence: two versions of rotation 1; without the pin: the V44 transfer and the V2 rotation 1 (906 B), the V44 transfer and the second transfer (1,491 B) | made | python cryptography; the second owner's r'_j made up |
| V49 | owner requests against the V47 descriptor: by O_0 below the void (verifies), at the void (refused), by O'_0 at count 1 (verifies under O(1)), by O_1, the key the transfer reveals (refused) | made | python cryptography |
| V50 | a running digest's end (9.1, Amendments 28 and 29): 03:00 of day 20777 after a day with no entry, so the end head is the V22 (a) checkpoint of day 20776; end ER at the period of 03:00, list present with 0 entries, cover node 1. Refused (Value): the same header with the end ER at the end head's own period, which puts it before the start ER, and one naming term 2 on a term 1 end head | made | python cryptography; the relay's Go checker reads the parts and refuses both headers |
| V51 | a lift inside the ban window (7.1, 9.2, Amendment 32): on day 20777 admin K bans the line of leaf 65, lifts it 30 s later, and the rekey 60 s after the ban still removes leaf 65 (the timing stands in for a window; the rule does not read the window's length); the checkpoint at 00:00 of day 20778 has an empty ban set, the line's key in the removed set and no ban item in its delta. The same ban set and removals from ban, rekey, lift and from both restated in one entry | made | python cryptography; the line key is a fixed input (no rollover), the rule is the model's (days.py `apply`) |
| V52 | restated bans and lifts (7.1, FK-5, Amendment 33), checked against the ban set at the base: one branch with a setting, ban, lift, ban of one line and a removal (order: removal, ban, lift, ban, setting; the line ends banned); a ban in branch A and a lift in branch B of one line at one position, not banned at the base (the lift goes first and is refused, the ban applies); a line banned at the base, lifted in A, then banned in A and lifted in B at one position (lift applied, B's lift refused, ban applied); two branches at one position, A with a ban of L1, a ban of L2 and a lift of L1, B with a ban of L3 and a lift of L2 (Amendment 35: only B's lift moves, refused; A keeps its own order; L2 and L3 end banned). Each case: the order, the verdicts, the ban set and root, the lines that lose their leaf | made | python cryptography; the order is the model's (days.py `restate_order`), not the core's |
| V53 | suite 2 (2.3a, Amendment 34, not active): seal, open and refusals | to make | the Python model, at the gate of 2.3a |
| V54 | reader capsule, history on (10.8, Amendment 36): one capsule sealed from fixed inputs (L, salt, CK, read-auth seed, history secret, a profile, two rooms, two issuers, no post keys): KR, plaintext, ciphertext, signature, the 4,455 B wire, and its open with L | to make | placeholder: python cryptography |
| V55 | reader capsule, history off (10.8): a genesis with P = 900 s; the capsules of periods p and p + 1 of one epoch, each with its own CK, a zero history secret and three post keys; a post of period p + 1 fails its commitment under the CK of period p; a capsule with ER period other than `floor(time / P)` refused (Value) | to make | placeholder: python cryptography for the capsules, the Go checker for the period rule |
| V56 | reader capsule refusals (10.8): another L (Aead); history on with ER period 1, history on with post key count 1, history off with a history secret that is not zero (Value); room count 9, issuer count 9, post key count 51 (Cap); issuers out of order (Order); a name not in NFC (Text); a padding byte not zero (Padding); signed by the keeper admin key (Signer) | to make | placeholder: python cryptography for the reader side, the Go checker for what a relay checks |
| V57 | relay order and link reset (10.8): history on, four capsules across a rekey and a new term, the newest 4 kept; history off, a newer capsule replaces the held one; a reset from L to L' with its rekey: the capsule after it opens under L' and not under L and is at the reset rekey's new epoch with another CK, a capsule sealed before the reset still opens under L at the old epoch, and no member's leaf or certificate changes | to make | placeholder: python cryptography for the reset, the Go checker for the relay order |
| V58 | a reader's walk back with history on (10.8, 8.5): from the V54 capsule's history secret through two history links and one voided epoch link item to the first keying; a header served for the wrong epoch id is refused | to make | placeholder: python cryptography, on the tree.py history chain |
| V59 | the local ban record (10.8, profile): records from fixed B and two cids, and from a second B for the same cid (different records) | to make | placeholder: python cryptography; app side only, no wire bytes |
| V60 | a whole post (8.6, 8.7): fixed CK, cid, stream, ER, post id, the V13 certificate; one with its hash and one with the certificate and a mention key; certificate hash, K_post, commitment, plaintext with its padding, the 85 B header, ciphertext, size class; refused: a padding byte not zero, a post one byte past its class, a signature over another body | to make | placeholder: python cryptography; the Rust core has seal and open |
| V61 | root-only rekey (kind 1 with no leaf removed and none joined, 8.2; the rekey of a link reset, 10.8): (a) history on, depth 3, members 0, 1, 3 after the removal of 5 empties node 3: one wrap under node 2, the removed member opens nothing, every link walks back to the first keying; (b) history off, depth 2, members 2 and 3, periods 5 to 7: one wrap under node 3 at the ticked key; (c) history off, members 0 and 3: two wraps. Each: op input and op hash with empty removed and joined lists, fresh node 1, wrap items, the one part (bucket 0xFF), parts root, KCV, body, the members' new paths | made | python cryptography (tree/rootonly.py on tree.py); the Rust core rebuilds all three byte for byte (tests/tree.rs) |
| V62 | a running digest with a non-empty missed-epoch list (9.1, 9.4): 06:00 of day 20777 after the V51 rekey E4, window from (E3, 00:00 of day 20777); end head the rekey, newest checkpoint V22 (a)'s; three kind 2 wraps; cover node 1; list of E4 | made | python cryptography (days/more.py); the core builds it from its window |
| V63 | a digest across a grow (8.9, 9.1): as V62 with a grow (depth 8 to 9) at 05:00 after E4; E4's fresh nodes renumbered and the grow's node 1 wrapped at depth 9 (four wraps, none under node 3); list of E4 and the grow; members of depth 8 reach the depth 9 root | made | as V62 |
| V64 | a digest with a root-only rekey (8.2, 10.8): as V62 with a root-only kind 1 rekey at 05:00 after E4; list of E4 and the reset rekey | made | as V62; the root-only rekey from the spec text in more.py |
| V65 | admin channel card (7.1a): from the V5 cid and admin seed A, an admin seat card (236 B) and an admin seat card with an 8,192 B bundle, with their hashes (the limited seat card and the moderator seed went with seat 2); O_0's grant of A as keeper-capable admin carrying the first card's hash (243 B; to remake when the line head bytes of the grant land, 7.1, 16 item 20); 20 refusals with their codes: a signature under another label, another cid (checked and signed), role key and channel key swapped, the channel key changed after signing, another admin's card, truncated (one byte short, the header only), a trailing byte, version 2, seat 0 and 3, bundle length 0 and 8,193, a small-order channel key, a signature byte changed, a hash the grant does not carry, an admin seat with a grant of zero, seat 2 (Value, in place of the limited seat refusal); the 14 small-order channel keys of 2.3. Remake (proposed, 7.1 role key to line): the grant 371 B with a line binding by a member seed P (head = live key = P) and a grant of a second admin key B with a binding of a rolled line (head H, live key L, so H no longer signs); added refusals: line signature under another label, over another cid, by H in place of L (Signature); live key or head small order, head all zero (KeyAtIssue); body 192 and 194 B (Truncated, Trailing) | made | python cryptography (card/card.py); the Rust core rebuilds every card byte for byte and gives every code (ffi tests_card.rs) |
| V66 | roles objects (7.1, Amendment 38): the four preset role definitions, a custom role with a 32 B name and a colour, requests of actions 11 to 15 signed by the V5 owner and admin seeds, their sizes (179 to 243 B; action 13 grows when the line head bytes land, 7.1), and the set kind 6 to 8 items and roots; remake (proposed): action 13 371 B, sizes 179 to 371 B, kind 1 items 97 B with line heads | to make | python cryptography (a roles.py model from the spec text first), then the core byte-equal |
| V67 | the check order (7.1, Amendment 38), one accepted and one refused case per rule: a switch the actor lacks (set role, add role, override), bit 9 by a non-owner (set, add, remove, delete), rank equal and above (each target action), a new rank at or above the actor's, a tie in rank, allow & M nonzero, allow & deny nonzero, a reserved bit, role id 0 deleted or renamed, a 17th role on one key; each with the verdict and the sets after | to make | roles.py; the relay's Go checker does not apply roles |
| V68 | channel overrides (7.1 step 4): everyone denies send in a room and a role allows it (sends), two roles disagree (allow wins), an override allows ban (masked, refused at application), an admin under a deny (not narrowed), a moderator's delete narrowed in one room | to make | roles.py |
| V69 | the seat derived from roles (set kind 1 code 2 to 4) after each request of V66 to V68, and an action 1 for code 4 refused once definitions exist | to make | roles.py |
| V70 | a repair with a pending removal (8.2, FK-6, Amendment 39): 4 leaves, members 0 to 2, a voided path rekey that removed leaf 0 whose removal sits at the base; the repair naming leaf 0 as pending, its wraps, and the check that leaf 0's keys open none | to make | repair.py and the core (test a_pending_removal_is_shut_out_by_the_repair) |
| V71 | two quorum starts below the newest count (12, Amendment 40): the V10 chain, an O_0 start at term 2 naming one voter D, quorum starts at term 3 on the term 2 quorum start (B, C) and on the owner start (D), rotation 1 with void position (0, 3, 1): the state before the rotation (D's start), after it (disputed, no evidence) and after the count 1 start | to make | the core (test quorum_starts_below_the_newest_count_are_no_evidence); a python chain model |
| V72 | moderator request, door type 3 (7.1a moderator route, Amendment 38): V5 cid, a moderator role seed signing a timeout (218 B) and a ban of 19 line heads (788 B, plaintext 2,072 B), fixed reply seed and reply secret, sealed to V23a's door key of the day with gate type 1 and fixed randomness; request hashes, reply tags, contents, opened with the door seed back to the request | made (vectors/modroute/modroute.json; model/modroute), core byte-equal | python cryptography (a modroute.py model from the spec text first); Go crypto/hpke and the core's seal and open, byte-equal |
| V73 | moderator answers (7.1a): applied (head of the requests entry) and refused (reason 2) for V72's timeout, signed by the V5 term key, sealed to V72's reply key with fixed randomness, padded to 2,048 B; opened back to the answer | made (vectors/modroute/modroute.json; model/modroute), core byte-equal | modroute.py; the core |
| V74 | moderator route refusals (7.1a): a ban, a lift and a remove of 20 lines or keys (Cap), request length under 179 (Value), bytes after the request (Trailing), request type 4 (Value); answers with another request hash or request id (Value), verdict 0 or 3 (Value), applied with a reason (Value), refused with reason 0 or 6 (Value), a signer kid that is no term key held (Signer), a bad signature (Signature), non-zero padding or another length than 2,048 B (Padding) | made (vectors/modroute/modroute.json; model/modroute), core byte-equal | modroute.py; the core |
| V75 | repair period (8.2, FK-6, Amendment 41): base members 0 to 2 at period 0, a voided path rekey at period 1 removing leaf 0 (its keeper's clock ahead, within D) that members 1 and 2 applied; the new keeper's clock in period 0 stamps the repair at period 1, members 1 and 2 open it; a voided entry more than D ahead left out of the planned states; a repair stamped at period 0 refused by the core (Period) and by members already at 1 (20, not retried) | made (vectors/f5f8/f5f8.json; model/f5f8/f5f8.py on repair.py), core byte-equal | repair.py (KtkRepairTick trace); the core |
| V76 | a lifted ban as pending removal (8.2, Amendments 32, 39 and 42): line of leaf 1 banned and lifted inside its window at or below the base, its rekey only in a voided branch; the repair names leaf 1 as pending, leaf 1 opens nothing, its live key ends in the removed set; the pending list as the keeper derives it from the chain | made (vectors/f5f8/f5f8.json; model/f5f8/f5f8.py on repair.py and days.py), core byte-equal | repair.py with days.py; the core |
| V77 | a voided rollover (8.2, 9.2, FK-5, Amendment 43): an innocent line rolls over in a voided branch, the restate removes its old leaf, the old key is not in the removed set, the same rollover bytes sent again are taken (10.3); a line banned in the voided branch rolls over there, the restated ban puts its live key in the removed set and the resent rollover is refused (10.3) | made, partly: request bytes, set roots and verdicts (vectors/f5f8/f5f8.json; model/f5f8/f5f8.py); rollover bytes built by the test, the removed-set rule is the model reading on both sides | days.py (KtkBan readings); the core |
| V78 | a newcomer banned in its voided branch (7.1, 10.2, Amendment 44): a newcomer joins and is banned in one voided branch; the restated ban adds its join key as a kind 1 line head; the repair shuts it out; the same join sent again is refused at the door, in a public community and with ask to join on; a join under a kind 2 line head refused too | made, partly: request bytes, set roots and door verdicts (vectors/f5f8/f5f8.json; model/f5f8/f5f8.py); join bytes built by the test | days.py (KtkBan readings); the keeper's door check |
| V79 | a fully valid dispute (10.7, Amendment 45), real keys: kind 1 at (0, 1, 100), two claims for a line that never rolled over; kind 2 at (0, 1, 103), the line rolled head -> mc (continuity (0, 1, 101)) and mc -> new a (claim A, continuity (0, 1, 102)), claim B for mc; continuity field = that entry, removed = the live key; every claim's X-Wing key valid | made (vectors/dispute/dispute.json; model/dispute/dispute.py), core byte-equal | openssl 3.5 (X-Wing keys) against RustCrypto; python cryptography (Ed25519) against the core; 10.7 rules: the python model and the core |
| V82 | a `tl` for a late join after a grow and three path rekeys (18 O-5): LT, plaintext, padding, ciphertext, signature, wire, the member checks passing | made, LT with ER (vectors/latelist/latelist.json; model/latelist), core byte-equal | latelist.py from the spec text, key tree from model/tree/tree.py; the core replays every rekey wire, epoch id and root |
| V82b | a `tl` of 900 entries (18 O-5 d): a synthetic chain, 61,387 B padded to the 64 KB class, five pieces of 12,288 B and one of 4,096; hashes of the object and each piece | made (vectors/latelist/latelist.json), core byte-equal | latelist.py; the core |
| V83 | `tl` refusals (18 O-5): an entry missing, a period that is not the header's, a wrong KCV, an entry at the packet's ER, count 0 and 901, non-zero padding, another request hash, a bad signature; made with six more: signed by another key, not the smallest class, version 2, another ER, another leaf key (Aead), headers that skip one (Prev); 15 rows with codes | made (vectors/latelist/latelist.json), core byte-equal codes | latelist.py; the core |
| V84 | fail closed (18 O-5): a grow since the first keying, node 2 still holding a listed root: no list; after a path rekey through node 2: a list; made with two grows (nodes 2 and 4) too | made (vectors/latelist/latelist.json), core equal; the list after the path rekey is V82's bytes; the library refuses with 95 (2.5, library code), the core's own check with 6 | latelist.py on tree.py, not on core dumps; the core |
| V85 | log page request, door type 4 (7.1a point 10): V5 cid, a holder role seed signing two requests (filter all from the newest; filter about a key with a cursor and both time bounds), fixed reply seeds, secrets and request ids, sealed to V23a's door key of the day with gate type 1 and fixed randomness; request hashes, reply tags, contents, opened with the door seed back to the request | made (vectors/adminlog/adminlog.json) | a python model from the spec text first; the core, byte-equal |
| V86 | admin log pages (7.1a point 10): a page of 8 plain entries with a next cursor; a page of two entries of the largest size (307 B: a setting with a 64 B name and a 160 B reason, twice); the last page (next cursor 0); a refused answer (reason 1); signed by the V5 term key, sealed to V85's reply keys with fixed randomness, 2,048 B; opened back | made (vectors/adminlog/adminlog.json) | the model; the core |
| V87 | log route refusals (7.1a point 10): requests: 1,434 B (Truncated), a non-zero byte after it (Padding), type 3 at the log reader (Value), filter 3, a filter key with filter 0 or none with 1, from above to (Value), a signature under `request` or by another key (Signature), a kid not the given key (Signer), a bad reply key (KeyAtIssue); pages: count 9, entries length 693, reason 161, text 65 (Cap), kind 0, 16 and 0x81 (Value), seq not falling or above the cursor (Order), an entry outside the filter (Value), refused with entries or reason 2 or 3, verdict 3 (Value), another request hash or id (Value), a signer kid that is no term key held (Signer), a bad signature (Signature), non-zero padding or another length than 2,048 B (Padding) | made (vectors/adminlog/adminlog.json) | the model; the core |
| V88 | read-auth key (8.5): a read-auth seed to the counter i, sk and the x-only public key; one rekey whose offset 60 equals the key the library derived inside the keying call | proposed, to make (the made part is V-RA) | python cryptography (ec.derive_private_key on SECP256K1), independent of k256; the core |
| V-RA | read-auth key, the made part of V88 (8.5): four rows of read-auth seed, cid, counter i = 0, sk and the x-only public key (vectors/readauth/read-auth.json); the rekey half of V88 is checked as a property, not a file: offset 60 of a first keying, a path rekey, a rebuild, a rekey with another read-auth input and a repair equals `ktk_read_auth_key` of the keeper's newest seed, and a joiner's seed from its join packet gives the key the first keying carries | made, core and ffi byte-equal | python cryptography 46.0.5 (ec.derive_private_key on SECP256K1) against k256 0.14.0; the ffi tests for the rekey half |
| V89 | evidence on an owner line seeded from a descriptor (11.2, 12): kind 3 above a carried transfer (V44 rotation 2 and a transfer at count 2 by O'_1 from s'_1, base the V44 pin), checked and freezing; the same against an unseeded chain (NotHeld) | made (vectors/seed/seed.json; Go test in relaycheck seedvec_test.go) | the core; relaycheck, byte-equal verdicts (difffuzz) |
| V90 | outside signatures (11.4): listings and withdraws under `discover listing` and `discover withdraw` for the V23a, V43, V47 and mixed descriptors (O'_0 seed known, old-line keys from s_1, s_2): at r = 0, after a rotation (old key refused, new taken), after a transfer (new owner key taken, the transfer's revealed O_n refused), the Amendment 16 window, a count below (refused) and above (held), another label (refused), 65,537 B (Cap) | made (vectors/seed/seed.json) | python cryptography; relaycheck VerifyOutside |
| V91 | role key to line, application (7.1, BYTES DRAFT): a first mapping taken; the same role key again with the same head after a rollover (old binding) taken; another head refused; a banned head refused; a ban drops the mapped items (delta code 0); a lift brings none back; a dispute freeze drops them; a remove and a leave of a role holder (items stay, the keys hold nothing at the keeper); a first mapping refused inside a lifted ban's window. Cascade of the 97 B item and the 371 B grant: V24, V25, the parts chain (V23 and its join packet state; K gets a member line) and so V22 (a), V50 to V52, V62 to V64 re-derived; V49 unaffected | proposed, to make | roles.py or a keeper model |
| V37 | grow rekey (8.9) at (0, 1, 8) after the V36 checkpoint, depth 17 to 18, history on: the two wraps of node 1 (under the old root R1 as node 2, and under a fresh node 3 key), parts root, KCV, history link of CK(E1) and hs(E1) (V8's history secret), header, epoch id E2, the 256 B top part; the renumbering of every node at depths 1 to 3 and the path of leaf 5 before and after; the E2 key schedule | made | python cryptography; the keeper's grow of a depth 17 tree with root R1 and only leaf 5 taken: the draws and the caller salt are fixed inputs, the new root, node 3 key and salt S are derived from them (3, 8.1) |
| V24 | state sets: role, setting, ban and removed items, their roots, and an empty set root. The items are fixed inputs; no grant or setting request exists in the V10 chain | made | python cryptography (Ed25519 keys), hashlib |
| V25 | checkpoint at (0, 1, 3) after the V10 requests entry: plaintext with a delta (ask to join on, the V10 ban), entry key, sealed body, header, entry id, signature, wire. Its roots are V24's fixed sets, not the state the V10 chain computes | made | python cryptography |
| V26 | setting requests: name, unset of the anti-spam level, room slot 0 | made | python cryptography |
| V27 | dispute kind 1 at (0, 1, 4): two rollover claims for one pseudonym, its certificate, plaintext, sealed entry | made | python cryptography; the X-Wing key inside the claims is a fixed 1,216 B placeholder, signed but never used; superseded by V79 for the claim key check: the core refuses these claims (KeyAtIssue, code 15) |
| V28 | missed-epoch list in a history-off community (P = 900 s in the genesis): genesis body and cid, ML_0, list plaintext and ciphertext, list part, cover wrap key and item for node 5, cover part, parts root over both, one tick | made | python cryptography; epoch ids, roots and the digest id are fixed inputs, not a real tree (a real digest is V22) |
| V29 | sizes; cover cost simulation (seed 20261127); rebuild band table; the random-dummy check | made | script arithmetic, seeded python random, hashlib |
| V30 | continuity entry at (0, 1, 5) carrying a whole rollover | made | python cryptography; the X-Wing key inside is V27's placeholder |
| V31 | one rebuild seal part (type 6, leaf 7) around the V21 item, signed by term key 2 | made | python cryptography; the object id is a fixed input until V22 gives a real rebuild rekey |

Values to check by hand (all hex):

| value | V | hex |
| :- | :- | :- |
| `LBL("entry")` | V1 | `6b746b2f3120656e74727900` |
| O_1 | V2 | `d2af5ca7387d69b6e44c7eae75d2c9477085b41414f19045877fa89e18032d09` |
| q_1 | V2 | `ac05b26dee4a1e450921cd108ed1ad0f8a643d68f5bca160d904728e33618ba1` |
| ML-DSA-65 public key from q_1, SHA-256 of the 1,952 B | V3 | `cbe3c5fb182295a5e335be6bbf8963ba860dbf67ff736eb67c0d74c808fd3431` |
| r_1 | V2 | `636d3eb0a6af3145ab4443c5425afc018cbd75f3e823ea97813c7af6f3315dde` |
| c_1 | V2 | `d144e36d4756019b046ec40ba09b48f0793d3be3db5814d85ec3d869917302ff` |
| rotation 1 entry id | V2 | `b23f3697d4779c95e186ce756c2aff25b9c057111afea4dfde13b67021b76836` |
| cid | V5 | `44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a` |
| genesis entry id | V5 | `dc2393450f45a15469fa44ee117035dc458d58efd280224b5c719d1c4f25258c` |
| owner start entry id | V6, V7 | `985eb5900d2399c6364cead3638809d1e1b8471b89ec2fa24c35a210012d2eb4` |
| epoch id E1 | V8 | `8880f09d16cea0bc9982112a80b4b461c8897c3ac650697dd204c979949dd8dd` |
| KCV(R, 0) | V8 | `f706f05cb38d0102d06092f4bbcb4cc2` |
| CK at E1 | V9 | `79b0317bd49246ebeace10a5178d233b890cb57eaf1237f3c7bbe0233ca4736a` |
| requests entry id | V10 | `a95d3db1217f14632be5a8eefc0306ffb7256f2588e7e03425927c987dc523fd` |
| quorum start entry id | V11 | `5856e05b1dfe7b8b91be9d234fcec86c172ead649433cad5ca6ce5d3a41dbaee` |
| K_post | V13 | `cc9fa65aae8eda2d2e1e4612b9ca2eaad7fe73f3592d61e8938877b56c38261d` |
| X-Wing public key, SHA-256 of the 1,216 B (seed 00..1f) | V18 | `c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b` |
| X-Wing shared secret | V18 | `9ef8c4373f751b482022f88f3e8cceeb4815a3c1afbc784324ac9eeb50932023` |
| HPKE key, base nonce (V18 case) | V20 | `6d0132d1281b2b81f51f695ff5f6734a668ade427f0ecb8d9a97ad78b70a6bed`, `099285e0cd746bb46d68fd7b` |
| X-Wing shared secret, door case | V20 | `ea3baafdc30dd04b4638d45f6cbe38531300711641221df7573ce0f53a3dfd18` |
| X-Wing shared secret, join packet case | V20 | `c3f514fd91b1cdc3e17fa62e7bb52585ade0d9259d932da0e51d0250cb07d824` |
| X-Wing shared secret, rebuild case | V20 | `555e922cedd343aed044fe63420b4b7a150a0d8169c0520fd9344b6ae10cdc42` |
| rebuild seal: KEM shared secret | V21 | `3c7d800aa38d472b59ae6a1c3363c15dfe2a8b2d9dd4224959f8fac002cbc82b` |
| rebuild seal item, SHA-256 of the 1,466 B | V21 | `e3492822de57359bdf7bf908a02701a2278cb5e05f8379fd113c4eb31f154fec` |
| roles root | V24 | `dd934c719a39223e9e83f21b6ae8757014f9e7378ab176176e9da5109dc49d71` |
| empty set root, kind 5 | V24 | `df0f5e126db6f5b96e06c5e4e670e9c1ab45437e0571d750995f3ec7cd3f7183` |
| checkpoint entry id | V25 | `099c874de29f3cbee2e5899ce0260831f53811b64c1d425fff73d5d85bfcadeb` |
| dispute entry id | V27 | `856297c1cefea4c0e3d69d9251d538c23fcc7ea8901625fe81aeabddcb442248` |
| cid, history off | V28 | `8d95745b69610c6017f9acbe38232c38c0a66017b934e9f1726e611353b6ec8e` |
| ML_0 | V28 | `9b9b4ffd6f3074dd832705f67e43b565a089deefaa0ed04e73cbe23cb047b0ff` |
| parts root, cover and list parts | V28 | `20bcef0e913e1d0dc70324500181ed8e4507df1c966743875b2475655bae296f` |
| continuity entry id | V30 | `852a0a22e85acc6cf2d75481321e7966acf9dfb5691fe5b6f2ab906fa7f14762` |
| rebuild seal part, SHA-256 of the 1,792 B | V31 | `b9febfcb7f4df2368b519597503365cc28299f580d023ff887b47d36298b339b` |
| descriptor, SHA-256 of the 8,192 B | V23a | `edf9db38425380cd5d91ff7f10ff40ba782801496031b1cb3243051cd4c82664` |
| c'_1 | V44 | `a80ab6e986e9742deab80fa97e9f5013eccb7047b485f0696572b3478c8facf3` |
| transfer entry id | V44 | `96923fc98854e9b4c2139de535894238a3c006d8b0d58c1e463174000a4ebf29` |
| pin entry id | V44 | `03a5d376e6b98bf5e572b2b8fe1e6710e84cedb36efdeec55c132a037828355a` |
| descriptor with a transfer, SHA-256 of the 8,192 B | V47 | `18510f096795bc08a24f82f4f27228d92c32923880d7f155371674ad8c22fd3f` |
| mention key commitment | V32 | `efd90ac9e2dda2ec228e359843f167aa99b56aeef1e7bd70ff568451fa247cbf` |
| mention address | V32 | `2943a32a0c9e74c010e56ceb7a83d766` |
| notice key certificate, SHA-256 of the 159 B | V33 | `2bdf288dfe3cb816e84c333083c5e8025da7910bf04c0cf10e88b37bd7c064cd` |
| alias (option) | V35 | `1daec7cbf09f075d940d3189bbaa46fe` |
| mention wrap: KEM shared secret | V32 | `e57804dbef55174aa23a7956a4d7eda86b99064e11a52e6f1eb84438221373cd` |
| mention wrap content, SHA-256 of the 1,280 B | V32 | `defa3051217cefa57f1090ffd68488fee48a2be07172a1a30fb45ce199fe44ef` |
| lift request, SHA-256 of the 211 B | V36 | `3805c8156cd748def0cf533948ee1d8715b5bd2adca2f111f01283468d3acbe6` |
| requests entry id (0, 1, 6) | V36 | `462c5d88e3668a6b557397f1e07b41e1af0d98bd6f16c026f62c77629986e146` |
| checkpoint entry id (0, 1, 7) | V36 | `da9eb954a16be713c5a91f964bded2210d17e1b22491f62e6827868f75687d7d` |
| epoch id E2 (grow) | V37 | `68040e63c70bd041755913c86875ecadde4a8a1dd0f93785e3e515d3f0bddc0e` |
| KCV of E2 | V37 | `1d91e8f5f0f482ae81ba64ed84c0235c` |
| grow top part, SHA-256 of the 256 B | V37 | `eb25db95e39613876c4b5c2971b02d43195210a2184c52e99110a5ea41a9842b` |
| checkpoint entry id, day 20776 | V22 (a) | `efe83c389aec43d39e802fb55a63968412fd63583cda7bed40c79cd189b60385` |
| daily digest id, day 20775 | V22 (a) | `e5ca521100db868df9d7635febd1c28765d9240505495ef5a2afcf0fd8011911` |
| throwaway key for leaf 6 (fixed input) | V22 (a) | `75929f4be4e811ae69e59ee35b070687236f21664da70b0cd531dfa2233a2485` |
| running digest id, 03:00 of day 20777 | V50 | `166feaacda3e9b644d721ad5d80cd3b7841e285ba8028ce59a684fc571a2962d` |
| checkpoint entry id, day 20778 | V51 | `4d8cbc98b42f3034fa093d1b5ac46e7112349706b969e18ee53cc367c5718774` |
| removed set root, the line of leaf 65 | V51 | `a188f038491a9185ff4ad9a014fc4305940e75244ae442219397cf8f3a45cd80` |

Python's `cryptography` was used to sign and to derive, never to decide accept or refuse: its verify follows
OpenSSL, not 2.1.

V6 and V11 share one relay write key for brevity; the relay vectors use one per start (6.1).

## 15. Numbers that changed from the outline
Sizes are not frozen (outline, "What this outline does not fix", item 1). Every change, for the outline's next
edit:

| outline | was | now (computed) | why |
| :- | :- | :- | :- |
| entry header (4.3, TK-7, FK-8) | 106 B | 169 B | rotations (2), flags (1), epoch id (32) instead of an 8 B counter, period (4), body hash (32) |
| entry overhead | 170 B | 235 B | header, signature, trailer length |
| rotation (4.3) | body 136 B, entry 306 B | body 140 B, entry 375 B | void position is (term, seq), 12 B (Amendment 3) |
| 64 rotations (4.3) | about 19.6 KB | 24.0 KB | as above; still in the 32 KB class |
| quorum start with three votes (TK-7) | about 450 B | 532 B | header; votes are index (1) and signature (64) |
| fork evidence (FK-8) | about 340 B | 508 B (entries), 458 B (votes) | header |
| join packet (7.2) | 3.2 / 5.7 KB | 3.3 / 5.8 KB | certificate term field, 36 B epoch reference |
| rebuild with rebuild keys (7.4, TK-9) | about 117 MB, about 1.2 KB per member | about 211 MB on the wire (146.6 MB of real seal items, 197.1 MB of padded seal parts with 9,999 dummies, 13.7 MB of wraps); a member fetches one seal part of 1,792 B | new certificate in each seal; one seal per part, padded to the band (10.6, Amendment 9) |
| continuity entry | old Mc, Mc' and three signatures | 1,972 B on the wire | carries the whole rollover, so it can be checked (10.3) |
| roster with rebuild keys (7.4) | about 120 MB | 121.6 MB | |
| heartbeat | 181 B | 211 B | head and epoch reference |
| certificate | 290 B | 294 B | term field |

## 16. Open items

Items marked (bytes) change a layout or a vector when they close. Closed items are in the changelog at the top.
Items 1, 2, 14, 15 and 17 are in the scope of the outside review, and the closed items 3 to 5 with them.

1. (bytes) Vectors still to make: V21b (the rollover sealed end to end; the door half and the join packet are
   made), V22 (a rebuild rekey on a real tree; its daily digest (a), running digests (b) and repair (c) are made, and
   a grow inside a digest window is made as running digests, V63), V53 for suite 2 (at its gate, 2.3a), and shared
   vectors for the relay's Go checker on the readings of 6.1:
   quorum starts after a newer rotation, the rank of an owner start over a quorum start at one term, repeated
   voters, a start stamped forward, a start on a dead term and the void of a lost report (V39 to V42 are the
   held sets the Go checker should run first), V38, V43 for its descriptor reader, and V44 to V48 for the owner line, the pin, the
   descriptor and evidence kind 3, V54 to V59 for the reader capsule (item 17) and V60 for a whole post. V23 (door
   work and parts), V61 (the root-only rekey) and V62 to V64 (running digests with a list, across a grow, with a
   root-only rekey) are made. Until V22
   is complete, V25, V28, V31, V36 and V37 rest on fixed inputs instead of a real tree. The rules V21b, V22 and V23
   waited on are written (8.2, 8.4, 9.4, 10.1, 10.5).
2. The formal model, before the byte freeze: the grow rekey's renumbering, digests and the cover across a grow,
   and the rebuild after a voided grow (8.9); the missed-epoch argument (9.4); the ban set as "the set after the
   chain's requests, in order", now that a lift takes items out (9.2); the order of restated bans and lifts
   (7.1, FK-5, Amendment 33), and beyond the tie of item 4 the merge of two branches by position that it
   assumes. If the model finds a problem with the renumbering, a tree grows only by a rebuild at the new
   depth (10.6), which needs no new bytes. Round 2 of the model ran the repair's period and the ban set
   across a void with lifts, rollovers and newcomers; its four findings are Amendments 41 to 44.
3. Closed (Amendment 32): a lift inside the ban window does not stop the ban's rekey; the line comes
   back only through a new invite, and the removed set takes each line a ban named, lifted or not (7.1, 9.2).
   The undo of a mis-tapped ban is app behaviour before the ban is sent (7.1, profile). Vector V51.
4. Closed (Amendment 33): restated lifts sort with the bans in chain order, and a ban and a lift of
   one line head from two branches at one position put the lift first, so the line ends banned (7.1, FK-5).
   Vector V52.
5. Closed (Amendment 30): the clock rules (5.6). A held entry is applied once the member's clock is
   within D of its time, and the entries after it wait with it; a term start may be stamped forward to its base's
   period; a held entry counts as fork evidence before it is applied, and the new keeper's later entries in its
   term may be stamped forward the same way. Members hold digests and heartbeats more than D
   ahead as relays do, and the keeper's rule covers their periods, kept with its term key on its phone.
6. The differential fuzzer between the two Ed25519 wrappers (2.1).
7. The ML-DSA-65 implementation for the reserve (4.2). Keys from the same seeds agree in OpenSSL 3.5.5, Go
   1.26.9 (inside crypto/internal only, no public package) and RustCrypto ml-dsa 0.1.2 (Apache-2.0 or MIT, pure
   Rust; its README says it has never been independently audited). Version 1 uses it only to make pk_k at
   creation and restore. Not bytes.
8. The XW-1 gate (V20) is rerun on every bump of Go, `hpke`, x-wing or ml-kem.
9. Values still guesses: the state section cap (8,192 B), the descriptor entitlement cap (512 B), the notice key
   lifetime (366 days), D (3 hours, 5.6), the Kryfo default P (900 s), T, the succession step, the vote wait, F,
   the ban window, the batch interval, the list cap (16 parts), the relay's retention of mention wraps (14 days),
   the bucket load after a grow (8.9), the relay's minimum door rate (7.1a, not set yet) and the tick caps (2^15 periods per path step, 2^20 per key, 1.5). The
   3-hour list rhythm of running digests is still a guess, but fixed in the format of version 1 (9.4, Amendment
   31): changing it needs a version step.
10. The shape of an official community's chain (outline 14, still open item 5), which decides where notice key
    entries sit when there is no keeper (5.5).
11. The Kryfo entitlement layout (11.2) is a starting layout, settled with the payments design. The issuing
    service holds which community has which level until the expiry, a held item to list publicly.
12. (profile) The path of the admin channel. Decided: Kryfo's admin channel messages, sent as 1:1
    messages, may run through the relays a voter reads for the community. One relay that withholds both can then
    make a working keeper look silent, and the false takeover repair is the backstop (6.2, Amendment 19). Not
    bytes. Decided: each device on the channel has a channel key per community, bound by a card (7.1a)
    that the admin invite swaps and the channel passes on; owner devices sit on it by admin keys of their own;
    takeover objects and requests go to keeper-capable devices only; own Tor circuits in Private.
13. The outline's other still-open items (its section 14: 4, 6, 7 and the timings of 8) are profile choices or
    timings and change no bytes here.
14. (bytes) Owner transfer (4.3, Amendment 24): the owner line in the relay's Go checker and the simulator, with
    V44 to V48 as its shared vectors. In the scope of the outside review.
15. The residual of a hand-over: the old seed can sign another step at any count it used (a rotation, or a transfer
    to someone else) and freeze the community for good (4.3). No rule from signed objects tells the two steps apart,
    and a transfer that outranked a rotation would let the old seed take the community back. For the outside
    review.
16. Closed: a public join with history off below an old root a grow kept goes into a path rekey (8.2,
    8.9).
17. (bytes) The reader capsule (10.8, Amendment 36), new in draft 8 and in the scope of the outside review. Decided:
    capsules for every public or official community with ask to join off, history on or off; a reader sees
    what a new member would see (history on: the whole history through the history secret; history off: the last 50
    posts and the current period, one capsule per period), in one size of 4,455 B. A banned person who has the link is
    not stopped on the wire (public means anyone with the link); Kryfo's app keeps a local ban record that refuses the
    link on that person's own device, and a new install or another phone gets around it. The owner's tool is the link
    reset: a new L and so a new KR, and always a rekey, so old holders are cut off from new posts
    at once; members apply one rekey. With history off relays keep only the newest capsule, so Peek shows what a new
    member sees. The cap of 8 issuers stays, to be looked at again after the beta. Still open:
    whether CK, the read-auth seed, the history secret and the profile are the right set to hand a link holder;
    the reset's rekey is the root-only kind 1 of 8.2, vector V61 made; the
    relay holds capsules as kind 4318 on the stream "reader" (10.8); a reader holds no log, so Peek shows posts that a
    delete, a ban or a lowered role hides from members; a reader checks a poster's role only from the certificate's
    display byte; posts under a ninth or older issuing term are not shown; the value layout of setting 0x0107 follows the link format (profile); with history on, pre-reset
    capsules on the relays open the history up to the reset for anyone with the old link until 4 newer ones replace
    them. Vectors V54 to V59 to make.
    Who may post, decided: every member posts in a group, a Kryfo group moved to the tree key
    included (its one room is kind 2, post role 1, no roles). In a community the room decides: its post role (7.3)
    and then the roles' overrides (7.1); Announcements (kind 1) is admins only, seat 4 or 5 or the owner, and no
    override opens it (plain reading of "admins only"; to confirm). The relay takes writes on the
    read-auth key (11.2): a post (4310) is stored only from a connection authed with the current or previous
    read-auth key of the community whose newest stream list names the room, the same gate as reading. That is
    the most it can check without a member list (hold-nothing): the clear header (8.6) carries no author, and
    the certificate and signature are inside the AEAD. So the gate only means "can read, so can write
    ciphertext", link readers of 10.8 included; the role is enforced by the sending app, by members at the post's
    position (RO-1) and by readers from the certificate's role byte (10.8). A post that fails it is not shown.
    After a removal (from the ProVerif model): the removed person keeps the keys of the epoch
    before it and the previous read-auth key, so it can still seal posts members of that epoch open, and the relay
    takes them until the next rekey. Members drop a post whose poster is no longer a member, whatever its epoch
    (a Kryfo group moved to the tree key: the phone's roster; a community: the removed set, owed
    until the library hands it to the app). The relay keeps the previous key for writes (pick, not decided yet): it
    cannot tell a removal's rekey from another, and a member still on the previous key would lose its post, as
    the engine takes "restricted" as final.
18. (profile) Relay kinds still open: the kind for fork evidence (12), 4319 or left to the relay's
    request list; and, before the freeze, a check of the NIPs kind list that 4318 (and 4319 if taken) are free.
    Fork evidence: 4319 decided, with the relay freeze (4.3); the NIPs check stays.
    Keeper stream list (11.3, Amendment 47): 4321 decided; never served; the same
    NIPs check.
19. (profile) The admin channel card (7.1a), open points: (a) one label names both the signature and the hash, where
    the certificate has two (`certificate`, `certificate hash`); the inputs differ (signed bytes without the
    signature, hashed card with it) and the primitives differ, so nothing collides, but a separate `admin channel
    card hash` label could be taken before the freeze; (b) a limited seat is pinned by no grant, so any card its role
    key ever signed is taken, an older one replayed too; the app keeps the newest `made` per role key until the
    roles bytes (Amendment 38) decide whether the roles log carries a limited seat's card hash. Superseded:
    the limited seat is dropped, so 19 b goes with it. Closed: a
    moderator sends its signed request straight to the keeper over the community's normal channel; the keeper
    applies it or answers "refused" to it there (7.1). Its bytes are drafted in 7.1a ("Moderator route BYTES
    DRAFT": through the door, door request type 3 and the moderator answer; vectors V72 to V74 to make).
    Its two points are decided: the relay keeps a minimum door rate, so a closed door is the
    keeper refusing joins only, and answers are padded to 2,048 B. Built:
    V72 to V74 made, 7.1a is decided text. Owed: admin log pages for a bit 10 holder
    without an admin seat go over this route (7.1, 7.1a point 9); their request and page bytes are not drafted.
    Drafted (decided route, bytes draft): 7.1a point 10, door request type 4
    and the admin log page, labels `admin log request` and `admin log page`, vectors V85 to V87 made. Open: a
    reason path (7.1a point 10 f).
20. (bytes) Role key to line (7.1: the role grant carries the grantee's line head). Owed:
    the field in action 1 (and 13), whether the line's live key signs the binding (proposal: yes, so a granter
    cannot tie a role key to someone else's line), the new sizes, V65 and V66 remade; then the keeper matches bans,
    freezes and the admin log's "everything about" by line, and the moderator route's owner-only rules (7.1a point 8
    f) can be looked at again.
    Drafted (BYTES DRAFT in 7.1, not built): the live key
    signs under `role line`; 371 B; roles item 97 B; ban and dispute drop mapped roles. Open: 7.1a point 8 f
    after the build (lift it for ban, remove and timeout under the rank rule by line, or keep it owner-only).

## 17. Agreed amendments

Amendments 1 to 25 are written into the outline's section 17. The outline's body is not edited for them; one line
at its top says that section 17 amends it. This draft follows them. Amendments 26 to 48 (34 drafted, not active;
38 with bytes drafted, not built) are written here only, for the outline's next edit.

- Amendment 1 (EP-1), keys inside the entry that creates an epoch: the epoch id is the hash of the rekey entry,
  and that entry holds values derived from the new root, so those values cannot take the epoch id. Inside the
  creating rekey: the wrap keys take the entry's salt S and its prev (8.2); the history key (the history secret
  since draft 8's tree change) takes S and prev;
  the voided epoch link key takes S and the voided epoch id; the read-auth seed takes S; the KCV takes neither
  and depends on the root, cid and period only (8.5); the rebuild seal's HPKE info takes prev (2.3). Every key
  used after the entry exists (content, log, room, mention, posts) takes the epoch id. S is fresh per entry and
  prev fixes the branch, so two branches that both write "epoch 501" still get different keys.
- Amendment 2 (SIG-2, TK-7, FK-1, FK-8), votes and proofs outside the entry id: votes, hand-off and lost report
  proofs and the later co-signature travel in a trailer after the signature (5.2). Two copies of one term start
  with different valid vote sets are one entry, so a late third vote cannot split a takeover. Two entries are
  the same entry when their unsigned bytes are equal, both signatures verify and both trailers are valid.
- Amendment 3 (OW-3), the rotation's void position: 12 B, void term u32 then void seq u64, with the rotation
  count fixed at k-1 (4.2). A seq alone is ambiguous across terms. Rotation body 140 B.
- Amendment 4 (7.4, TK-9), the rebuild: rebuild keys (10.6).
- Amendment 5 (4, 4.2, 10), the owner chain: the pinned chain with the post-quantum reserve r_k, ML-DSA-65 keys
  derived from s_k (4.2).
- Amendment 6 (3, 5.1), owner voids: no entry of their own in version 1. The owner's voids are owner term
  starts with a base below the head and rotation void positions; type 0x0D is reserved and refused (5.4).
- Amendment 7 (6.1), the checkpoint's sets: beside roles, settings, bans and removed keys, a timeout set, and
  lines frozen by a dispute in the ban set as kind 2 (9.2).
- Amendment 8 (4, 6), the clock period P: fixed at creation in the genesis, not a setting (4.1).
- Amendment 9 (6, 7.4, TK-9), rebuild seal parts: one seal per part, padded to the top of the community's band,
  outside the parts root; about 211 MB from the keeper at 100k. Replaces the figures of Amendment 4 (10.6).
- Amendment 10 (11.4), what the relay sees: which leaves joined in a window, through the clear node ids of
  cover wraps (9.4); during a rebuild, the number of active members through their fetches, whatever the
  padding (10.6).
- Amendment 11 (3, 7.3, 6.1, FK-5), lifting a ban and ending a timeout early: an admin may lift a ban (7.1 action
  10); a line frozen by a dispute cannot be lifted; a timeout request with an end time at or before its own time
  ends a running timeout early; restated bans and lifts of one line head keep their chain order; the live key of
  a banned line goes into the removed set once its leaf is rekeyed out (9.2).
- Amendment 12 (6, 6.1, FK-6), growing the tree: a grow rekey (8.9) adds one level above the old root and
  renumbers the nodes; it carries no removals; the cover of a window is computed at the depth at its end; depth
  never goes down after a void. The tree never shrinks in version 1.
- Amendment 13 (0, 4, 6, 6.1), clock rules: entries more than D = 3 hours (guess) ahead of a member's clock are
  held; a member's period never goes back; a keeper never signs a lower period than before; no period correction
  in version 1 (type 0x0E refused); P is one of 300, 900 or 3,600 s; digest windows are UTC days and running
  digests end on whole UTC hours (5.6, 4.1, 9.1).
- Amendment 14 (3, 11), the notice key: the owner may sign a notice key certificate for an official community,
  carried by the keeper in a clear entry of its own term, type 0x80 (5.5).
- Amendment 15 (11.3, MD-3), rotating storage tags: not in version 1; stream ids stay stable (11.3). Closes the
  outline's still-open item 3.
- Amendment 16 (TK-1, FK-0 (d), OW-3, RL-6), a quorum start still counts after a newer rotation: validity by
  position only; a rotation stops new grants under the old key, its void position decides which voter sets
  stand, and a quorum start at the older count counts until a start at the new count outranks it; its lost
  report is checked under the owner key of its own count (6.1, 6.6, 11.2).
- Amendment 17 (FK-0, FK-1, CH-3, FK-8, FK-10, TK-3, TK-8, RL-6, RL-7), two starts at one term by kind: an owner
  start outranks every quorum start at its (rotations, term); two owner starts or two quorum starts at one term
  still dispute and are evidence; an owner and a quorum start at one term are neither (6.1, section 12).
- Amendment 18 (TK-4, TK-6, FK-0 (a)), a split vote: no retry round; after a split only an owner start ends the
  wait (6.2).
- Amendment 19 (TK-3, 8.4, 9), relay silence and a cut admin channel: relay silence alone never counts only
  while the admin channel does not run through the relays the voter reads; a false takeover needs the admin
  channel cut and the voters' relays withholding or silent (6.2; profile path open, 16 item 12).
- Amendment 20 (FK-0, FK-1, FK-3, CH-3, TK-8, RL-6), no start rests on an outranked term: a quorum start outranked
  by an owner start at its (rotations, term) makes its term dead; a start of either kind on the outranked start or
  an entry of its term is not valid, nor any start on such a start; the term counts again if a rotation voids the
  owner start; the settled line can move back across several terms to the owner start's base (6.1).
- Amendment 21 (OW-3, TK-3, FK-0, RL-6), the void of an owner-signed lost report: it sits at the quorum start's own
  position and is void at or after the void position of the next rotation, whatever the base; a report by the lost
  keeper's admin key is never voided; the owner publishes a rotation together with an owner start at the new count,
  and its tooling warns before a rotation that voids such a start or while its device lags (4.2, 6.6).
- Amendment 22 (FK-0, FK-1, FK-3, OW-3, RL-6), the dead-term test at the newest rotation count: it applies to a
  quorum start at count r only while no rotation r+1 is held, so a key rotated out cannot kill the chain with an
  owner start backdated below the void position; "counts at that term" in Amendment 20 reads "is not outranked
  at that term", and a disputed term is not dead (6.1).
- Amendment 23 (OW-3, FK-0, RL-6), the void position of a rotation: the owner's tooling puts it at or below the
  position of the newest start at the old count the owner's device holds, and warns when that voids one of the
  owner's own owner starts, a quorum start whose only report is owner-signed or an owner grant; a voided start
  takes its term with it, so the start at the new count rests at or below its base; members and relays check
  nothing new (4.2, 6.6, 11.2).
- Amendment 24 (3, 4, OW-1 to OW-4, AO-2, 5.1, 5.2 point 4, CH-1, FK-0, FK-1, FK-3, FK-8, FK-10, TK-1, RL-6,
  RL-7), owner transfer: a transfer reveals the next committed key and names the new owner's key, chain head and
  salt; it counts only with the new owner's first start; the steps form the owner line, and a transfer and any
  other step at its count freeze the community and are evidence; O(r) is the owner key of count r; groups of up to
  1,000 members also keep S on the owner's phone (4.3).
- Amendment 25 (RL-3, RL-4, RL-6, RL-7, TK-8, AO-7), what a relay takes and who signs a heartbeat: a relay takes
  every chain object on its own checks and keeps what valid starts signed in a window of terms; the relay write
  key gates door answers only; a heartbeat is signed by the term key, the keeper admin key or a voter key of the
  start in force (6.1, 11.1).
- Amendment 26 (6.1), the keys a digest carries: every node a rekey in the window gave a
  fresh key, at the window end, wrapped once under each child with a member under it at the window end; a branch
  emptied in the window gets no copy, since someone removed that day may know its key (9.1).
- Amendment 27 (6.1, 11.4), an empty seat in the cover: the keeper wraps X_W for it under a
  fresh random key it forgets at once, never under the seat's leftover key, which anyone can work out; every
  cover slot looks alike for 52 B per empty seat (9.4).
- Amendment 28 (6.1), the end of a digest: its end ER is the epoch in force at the
  end head at the period of the hour the keeper builds it, so the end never comes before the start; a digest
  whose start ER period is after its end ER period is refused (9.1).
- Amendment 29 (6.1, TK-8), a digest belongs to its keeper's term: its rotations and term are its end head's, and
  its signer is that term's key; members and relays refuse it otherwise. No bytes change (9.1).
- Amendment 30 (0, 6.1, Amendment 13), the clock rules for digests and heartbeats: members hold them more than D
  ahead as relays do, with the one D; the keeper never signs a lower period in them than before, and keeps the
  highest period it signed with its term key on its phone (5.6, 11.1).
- Amendment 31 (6.1), the list hours: a running digest with the missed-epoch list at an end
  hour other than 3, 6 ... 21 UTC is refused by members and relays; the 3-hour rhythm is fixed in the format, and
  changing it needs a version step (9.4).
- Amendment 32 (3, 7.3, FK-5), a lift inside the ban window: the ban's rekey still removes the leaf of
  every line a ban named, lifted or not, and the line comes back only through a new invite; the removed set takes
  that line's live key. The undo of a mis-tapped ban is the app's: the ban waits on the admin's phone for a short
  time before it is signed and sent (profile, no wire change) (7.1, 9.2).
- Amendment 33 (FK-5), the order of restated bans and lifts: removals first, then bans and lifts
  together in chain order, then the rest; a ban and a lift of one line head from two branches at one position put
  the lift first, so the line ends banned, and a lift of a line not banned then is refused and its admin told
  (7.1).
- Amendment 34 (2.3, XW-1), suite 2, drafted and not active: X-Wing plus HQC-128 under one combiner, so
  that a break of ML-KEM alone opens no recorded seal; switched on by decision or by a confirmed break of ML-KEM
  (2.3a).
- Amendment 35 (FK-5, Amendment 33), the restated order is total: only a lift that names a line head more than
  one branch bans or lifts at its position goes first there; the rest of that position keeps branch order, then
  entry order. No restated set is refused for its order, so a voided branch cannot stall the restate (7.1).
- Amendment 36 (7.1, 11.4, RL-6, TK-8), the reader capsule: in a public or official community
  with ask to join off, history on or off, the keeper seals the epoch's content key, its read-auth seed, the
  profile, the open rooms and the issuing term keys, with history on the history secret and with history off the
  keys of the last 50 posts, under a key from L, a 32 B reader key in setting 0x0107 that the community link
  carries, and signs the capsule with its term key; with history off it seals one per period. A link holder reads
  what a new member would see, without a door request, a leaf or a count, and cannot post. Relays check the
  signature without L and keep the newest 4 per community with history on, the newest 1 with history off.
  Nothing on the wire stops a banned link holder from
  reading; Kryfo's app keeps a local ban record that refuses the link on the banned person's own device (profile).
  A link reset always rekeys: the next capsule is under the new L at a new epoch, so an old holder
  reads no new post; with history on, capsules sealed before the reset open the history up to it for the old link
  until 4 newer ones replace them. Ask to join switched on stops new capsules and makes no rekey of its own
  (10.8; 16 item 17).
- Amendment 37 (FK-6), the versions a repair wraps under: a fresh node is wrapped under every
  version of a child's key from the base on that a member held (in the base or in a state with a member under that
  child), not under every version there was. A version no member held would open nothing for any member. Members
  open the repair as before; an internal review found both readings safe (8.2).
- Amendment 38 (3, RO-1, 7.1, 9.2), roles and permissions (Discord-style):
  custom roles are ranked bundles of permission switches, several per member, permissions add up, the
  everyone role at rank 0, the owner above every role; an actor cannot grant a switch it does not hold; only the
  owner grants Admin; send messages, react and attach files are switches too, and in a channel where a member's roles
  disagree, allow wins; channel overrides never widen a moderation power; a Manage emoji switch. Bytes drafted in
  7.1 (actions 11 to 15, set kinds 6 to 8, the check order, the seat), not built, vectors V66 to V69 to make. TK-1
  and RO-1 are unchanged. The presets sit at ranks 10, 20 and 30; in a room a role's deny beats
  everyone's allow; moderators get no admin channel seat (the limited seat is dropped) and send their signed
  requests straight to the keeper over the community's normal channel, which applies them or answers "refused".
- Amendment 39 (FK-6), pending removals in a repair: the repair shuts out every leaf whose
  removal, leave or ban is at or below the base and that is still a member of the base tree, not only the restated
  removals. The chain model found that a member whose path rekey went out only in a voided branch would otherwise
  open the repair (8.2). The repair's `rekey op` lists them with the restated removals.
- Amendment 40 (FK-8, TK-3), two quorum starts at one term are evidence only at the newest rotation count held,
  after a rotation, the dead-term test no longer applies at the old count (Amendment 22),
  so two valid quorum starts there need no voter in both trailers. A device takes neither and waits for the start at
  the new count, but the pair is no evidence and no trigger to vote; relays keep it as before (section 12).
- Amendment 41 (FK-6, 5.6, 1.5), the repair's period, from the chain model (F5): the repair
  is stamped at or above the period of every voided rekey it repairs, `max(clock, P x that period)`; a voided entry
  more than D after the keeper's clock was applied by no member and is left out of the states the repair is planned
  from. (profile) A device steps its path on Period (20) only when the entry's period is above its own; an entry
  below it is reported and the device takes the rebuild path (7.4). Liveness only: no key goes anywhere new (8.2).
- Amendment 42 (FK-6, Amendments 32 and 39), lifted bans are pending removals, from the
  chain model (F6): a ban lifted or not at or below the base whose leaf is still a member of the base tree is a
  pending removal of the repair; the keeper derives the pending list from the chain at the base, never from a queue
  or the ban set alone (8.2).
- Amendment 43 (FK-5, FK-7), a voided rollover, from the chain model (F7): its device
  sends the same rollover again, never a join of its new key; the restated removal of its old leaf does not put the
  old key in the removed set, a ban of the line does, so a banned line's rollover is refused at 10.3 and an innocent
  one is taken (8.2, 9.2).
- Amendment 44 (FK-5, FK-7, JN-2), bans of newcomers and the door, from the chain model
  (F8): a restated ban of a line that is no member at the base (a newcomer of the voided branch) is applied to the ban
  set with the key it joined with as its line head; the door refuses any join whose pseudonym key is a line head in
  the ban set (kind 1 or 2), public and ask to join alike. A banned person with a public link can still join by hand
  with a new key; this closes the automatic path only (7.1, 10.2).
- Amendment 45 (FK-5, Amendment 7), disputes and the ban set (built). Decided, with
  a strict claim key check: one ban item per line, a
  dispute over a line banned as kind 1 replaces that item with kind 2 (9.2); each claim's fresh X-Wing key passes
  the 2.3 check, else KeyAtIssue (10.7, V79); a member skips an invalid dispute without a word. As built,
  following from those: a checkpoint delta writes a ban then a freeze as one kind 2 item (9.3); restated
  voided disputes freeze their lines before any restated ban or lift, and one that fails its checks again is not
  restated (7.1, 10.7).
- Amendment 46 (5.6, Amendment 41), entries after a repair (built): after a repair stamped above the keeper's clock, later entries in the term are stamped
  `max(clock, P x the repair's period)`, so the keeper signs at once.
- Amendment 47 (11.3, relay profile), the keeper stream list, kind 4321: the keeper gives each relay the community's stream ids, signed by the term key, newest only by term key
  and seq, never readable, for removal orders (bytes and rules in 11.3; relay side built in Kryfo's relay as kind 4321).
- Amendment 48 (FK-6, 7.4, Amendment 41), a rebuild after a void (rebuild now, two calls,
  repair stamp then repair; built): a keeper that holds only the
  voided branch's tree rebuilds (7.4) on the resolved epoch, after the resolved head, stamped as a repair, over the
  lines the resolved chain keeps; with history on its link carries the resolved epoch's keys, read back through the
  voided rekeys' links; members on a voided epoch take it by the rescue rule (8.2, 10.6). In-place kind 2 repair
  stays for a keeper that holds the base tree.

## 18. Moving a Kryfo group onto a tree (profile; O-5 built, the rest not agreed)

The Kryfo app moves a large pairwise group onto a tree. Nothing here changes the sections above. Each line is to
be agreed and written into its section (or into the Kryfo profile) at the next spec edit, with vectors where it
touches bytes. O-5 is built, with vectors V82 to V84; the rest has no vectors. Numbers marked (guess) are
starting values.

- O-1 (profile, outside the core) capability word `kt`. A Kryfo device lists `kt` in its sealed capability list
  only when the KTK library opened at the pinned ABI, the tree-group switch is on, it is not the decoy, and (phone)
  every linked device it has reads tree groups too; iOS only once it has the member subset. No version number is
  ever sent; relays see nothing new. `kt` is left off rq frames. The core never reads it. Gate for the move start
  only; the proof is each member's join request (O-3).
- O-2 (profile) the tree line. A Kryfo group of 2 to 29 members (owner counted) stays pairwise; from 30 it is a
  tree group (`kTreeFrom = 30`), up to 1,000 on two of Kryfo's group relays (home + copy, home by a hash of the cid). A tree
  group stays a tree group if it shrinks, for life. Above 1,000 and every community: a community server, not for
  groups yet. Replaces every "from 31" and "51 to 1,000" in the profile text and the tier table (O-7).
- O-3 (profile, 10.2 and 10.5 transport) move join over the pairwise session. During a move of an existing group,
  each member's join request (10.2, unchanged bytes) travels to the owner phone inside the existing pairwise Signal
  session as a group control (`tj`), not through the relay door: no door event, no proof of work, no token. The
  owner checks that the sender of the pairwise frame is the member the request names. The join packet (10.5,
  unchanged bytes) goes back the same way (`tp`); for a late member served a list, the `tl` object of O-5 follows it
  (guess) the same way (new bytes, its own object; 10.5 stays unchanged). The other controls, `tree` (offer: cid,
  genesis hash, home and copy relay, member list hash, move id) and `tc` (cancel before the cut), are Kryfo group
  controls, not KTK bytes. To check: a first keying (rekey kind 3) for 30 to 1,000 members at once fits the paged
  keeper_first_keying and the size caps, and needs no new bytes.
- O-4 (profile, JN-1) cut on both boxes. The cut is the first keying published to home and copy and read back from
  BOTH (head and keying, stored bytes equal). Before it the move is cancelled with nothing lost; after it there is
  no way back, only repair forward. A move that cannot read back from both for 24 h is cancelled. (Guess: a group
  must survive one box down from its first minute.)
- O-5 (profile, beside 10.5; 9.4 entry form) late member keys from the cut. Decided and built: best effort, with the
  checks C1 to C10 below; model check before the freeze. Who is late: the move
  waits only for members without `kt`; a member with `kt` whose `tj` has not come 72 h after the offer
  is left out of the first keying and is late. When it comes back it gets the posts since the cut if every rule
  below holds; otherwise it gets a normal join and sees from its join on (best effort). The 10.5 post key list
  cannot carry 14 days (at most 50 keys) and 10.5's plaintext cap is 16,384 B (2.4), so the list is its own object.
  a. Outstanding late set (C1). At the cut the keeper records the late set: the move member list minus those keyed
     at the first keying, each person by its Signal identity (the pairwise sender O-3 checks). A person leaves the
     set for good when: its late join is served (with or without a list); the owner or an admin removes or bans it
     (pairwise roster); it leaves; cut + 14 days pass; any term start (f); a full tree grows (a full tree grows at
     once, the records drop at the grow and the late member gets a normal join from then on; the ProVerif model in
     model/proverif finds both the drop and the 95 live-root check safe). A block is not an exit: a block only
     affects the blocker's 1:1 chat, so a blocked member stays in the set. A `tj` gets a list
     only if its sender is in the set when the keeper builds the packet; anyone else gets a normal join (10.5, from
     the join on) where today's roster rules let it in, else nothing. One list per person per move. Removed and
     added again: a normal join. A member keyed at the first keying is never in the set.
  b. Sized first keying, no live root (C2). The first keying (rekey kind 3) is sized for the whole move list, keyed
     plus late: depth d the smallest with 2^d at least that count; late seats are empty leaves (Amendment 27). A
     late join takes a free leaf in a path rekey (kind 1, never a public join), so late joins alone never grow the
     tree. Before it builds a list, the keeper checks the tree as it is after the late join's own path rekey: if any
     node still holds a key that is a listed root, no list is sent and the join is a normal join (fail closed). In
     practice that is a left-edge node 2^i (i at least 1) that kept a root through a grow since the first keying
     (8.9) with no path rekey through it since (the 8.2 left-edge rule); the check is on every node, not node 2
     only. Version 1 makes no rebuild for this. Checked in the core:
     KeeperTree::first_keying takes the depth and any subset of leaves, and KeeperTree keeps
     old_roots (bit i: node 2^i still holds a root a grow kept), which is this check's input.
  c. Range (C3). One entry per rekey header on the chain from the first keying (its own entry first) to the epoch
     right before the late join's epoch (the join packet's ER), in chain order, every rekey kind, no other epoch.
     The late `tp` is the normal 10.5 packet with post key count 0 (its own root and the last listed root cover the
     posts).
  d. The `tl` object (C4), beside the unchanged 10.5 packet. Entry: 68 B in the 9.4 list entry form: epoch id
     (32), period u32 (the period field of the rekey header that made the epoch), root R(epoch, period) (32).

     | offset | size | field |
     | -: | -: | :- |
     | 0 | 1 | version (1) |
     | 1 | 32 | cid (clear header) |
     | 33 | 36 | ER of the join packet it goes with |
     | 69 | 32 | request hash (10.2) of the `tj` it answers |
     | 101 | 4 | ciphertext length c |
     | 105 | c | AEAD of `entry count u16 || entries || zero padding` under LT, nonce zero, AAD `cid || ER || request hash` |
     | | 64 | `Sign(term key, "late list sig", everything before)`, the term key that signed the join packet |

     `LT = HKDF(ikm = the joiner's leaf key at the packet's ER and period, salt = cid, info = LBL("late list") ||
     ER || request hash)` (ER, the 36 B of offset 33; without it, `LBL("late list") ||
     request hash`, a path rekey after the late join leaves the leaf key as it is, so two builds for one late join
     in one period, with a rekey between, sealed two plaintexts under one key and nonce. ER fixes the list's last
     epoch, and each rekey id commits to the epoch it replaces (5.1), so ER fixes the whole list; no other field
     is needed). Entry count 1 to 900, a hard cap; a list that would need more is not sent (normal join).
     One piece, no paging, so LT seals one plaintext (1.2); a resend is the same bytes. Zero padding inside the AEAD
     fills the smallest 8.7 class that holds the whole object: 185 B plus 2 + 68 n, so 900 entries are 61,387 B, in
     the 64 KB class. New labels: "late list", "late list sig".
     Carried in 12,288 B slices: the finished `tl` bytes are
     cut at the transport into 1 to 6 pieces of 12,288 B, each sent as a photo slice is (same frame shape and seal
     size), so a list over 16 KB never lands on a size no other pairwise frame has. One AEAD and one signature as
     above; the member joins all pieces before the checks (e); a missing piece means ask again with the same `tj`
     (same bytes) or keep the normal join.
  e. Member checks (C5), before any root is used; any failure drops the whole list and the member keeps its normal
     join: the signature under the term key of its join packet; cid, ER and request hash equal to its packet and
     its own request; length, count 1 to 900 and zero padding; entry 1 is the first keying's epoch at that
     header's own period; each next entry is the next rekey header on the chain (consecutive, none missing); each
     period equals its header's period field and KCV(root, period) (8.5) equals its header's KCV; the last entry is
     the epoch right before the packet's ER. The headers come from home or copy (JN-1).
  f. Keeper storage and drops (C6, C7). While the late set is not empty, the keeper keeps R(E, header period) of
     each epoch since the first keying in keeper-local storage only: in no backup, no device move, never on the
     admin channel, never copied to a second keeper device. It drops each root when the late set becomes empty or
     at cut + 14 days, whichever is first, and drops all of them at any term start (whoever is still late then
     gets a normal join). Cost: while someone is late, a keeper device compromise opens up to 14 days of group
     posts instead of about one day.
  g. Pairwise only (C8). `tl` and the late `tp` travel only inside the pairwise Signal session (as O-3), never as a
     door answer (kind 4317) and never through the relay door. A 10 to 61 KB pairwise control could fall in a
     pairwise size class no other control uses: the 12,288 B slices of d answer that.
  h. The member after reading (C9, profile). It ticks a listed root forward (1.5) only to read that epoch's posts
     and drops it once it has fetched and opened them, or at cut + 14 days. Listed roots are never backed up.
  i. Model (C10): model/tla KtkLate and model/proverif.
  j. Built (calls ktk_late_root, ktk_late_list, ktk_late_open). Decided by build:
     - The first keying's time stands for the cut. Cut + 14 days (a, f) is counted from the first keying's entry
       time, signed in its header; the cut comes after the keying (O-4, up to 24 h), so the rule ends up to a day
       early, never late. The keeper's clock is the call's input.
     - History on is refused (30 Unsupported): with history on a joiner opens the links back to the first keying
       anyway; moved groups are history off (O-8).
     - Fail closed (b) compares key values: every held node key and every listed root ticked to the packet period;
       not the old_roots bits, which a keeper blob reload sets on every left-edge node. Its refusal is library
       code 95 (2.5).
     - One term (f): every record in one (rotations, term), signed by the term key that signs the `tl`; the member
       checks every header under its packet's term key. The last record is a path rekey (kind 1, b).
  Vectors: V82 to V84 and V82b (section 14).
- O-6 (profile, relay) group post retention. Decided: posts of a tree group are kept 14 days, 90 days with
  history on (moved groups have history off, O-8). Today kind 4310 is kept forever and the kind
  alone does not tell a group from a community. Options: (a) a new post kind for groups (one more kind, and it tells
  relays which streams are groups); (b) a TTL in the signed descriptor (new descriptor bytes); (c) retention by box:
  the group relays hold only groups (communities never there), so on them 4310 lives 14 days, 90 when the
  genesis says history on (the Go checker reads the history fields against the genesis in 10.8, for genesis types
  2 and 3; to check for private groups). Pick (c):
  no new bytes, no new kind; a community box keeps its own rule. Rekey parts and digest parts keep 90 days.
- O-7 (profile) tiers: A = private group of 2 to 29, today's pairwise
  engine; B = private group of 30 to 1,000 (tree, leaves rekey at once, monthly rollover) on the two group relays, or
  a private community up to 1,000 on a community server. Larger tiers unchanged.
- O-8 (profile) keeper of a moved group. As decided: owner phone plus linked computer or the most-online
  admin device; a phone-only owner's group moves anyway (keeper set of one, always-on asked once). iOS is never a
  keeper. F = 12 h. P = 900 s. Admin keys one per device. History off for life. Names as before:
  each join request carries a proof tying the member's group key to the identity the group already knows, sealed
  inside the group (bytes owed; to check against 10.2's note field).
- O-9 (profile) grace. For 14 days after the cut, pairwise group frames from current members are still taken and
  shown; then dropped. Not a KTK rule; listed so the threat model page and the spec's profile notes agree.
