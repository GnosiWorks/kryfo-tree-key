# Kryfo Tree Key (KTK): specification 0.3 draft, the layouts 0.2 left open

Superseded: folded into the 0.2 draft ([../SPEC-0.2.md](../SPEC-0.2.md), draft 2) with every L1 to L16
recommendation taken and one seal per rebuild part. Kept for its reasoning; its hex values for V28 are stale (see
vectors-0.3.json).

Draft. Not reviewed, not audited. Read with SPEC-0.2.md ("0.2") and the outline 0.1.3 with its Amendments 1
to 5 (OUTLINE-0.1.3.md, "the outline"). Section and rule ids such as 6.1, FK-5 or TK-8
point there; numbers such as 0.2 8.4 point into 0.2. This draft lays out what 0.2 section 16 item 3 left for 0.3:
the checkpoint, the dispute, the owner void, the setting ids and the missed-epoch list with its cover wraps. It
also gives the cost of hiding the member count in rebuild seal parts (0.2 10.6, OPEN).

Every point the outline left open was an open point (L1 to L16) with a recommendation; every recommendation was
taken. Where a table shows the recommended answer, the row says "(pending Ln)". Sizes marked (computed) come from
model/vectors-0.3.py; values marked (guess) are starting values. The vectors are in section 10.

Conventions are those of 0.2 section 1: big-endian integers, fixed fields, lengths before every variable part,
text in NFC zero-padded, sorted lists with no repeats, refuse on any leftover byte, every hash input and signed
message starting with a label.

Source material, not authority, and not published: an earlier milestone draft ("the M0 draft", 6.5 and 8.5) for
the missed-epoch list and disputes, the Kryfo communities design ("design v3", 2.2, 5.2, 5.4, 8) for the settings,
and the Kryfo directory notes for the rounded count. Where they differ from the outline, the outline wins.
Later sections name these as "the M0 draft", "design v3" and "the directory notes".

### Byte choices this draft makes that the outline leaves open (all under L16)
- C1: the checkpoint is the daily digest's end head, so the digest's window end ER is the checkpoint's (3.3). This
  narrows 0.2 9.1, which does not say what the head at the window end is.
- C2: the checkpoint names the previous checkpoint, so deltas chain (3.1); "tree capacity" is carried as the tree
  depth, as in the rekey header.
- C3: a voided checkpoint is not restated (3.3).
- C4: the dispute entry is itself the authority for the removals it lists, where 0.2 7.1 otherwise needs an admin
  request (4.2); it carries the claimed key's certificate and lists 1 to 4 removed keys (4.1).
- C5: "line head" is the first pseudonym key of a continuity line (finding F3).
- C6: list parts use bucket 0xFD (0.2 8.4 lists 0xFF and 0xFE only), and the parts root orders a digest's parts
  by part type first (7.5; changes 0.2 8.1).
- C7: the digest header's "list length" (0.2 9.1 offset 351) counts list entries, not bytes (7.5).

## 1. Labels added

| name | used for | inputs after the label |
| :- | :- | :- |
| `set root` | the root of a state set (2) | set kind u8, item count u32, RFC 6962 tree hash of the items |
| `missed` | HKDF info, missed-epoch list key (7.4); reserved in 0.2, laid out here | cid, window start ER, window end ER, end head entry id, part index u16 |

`stream tag` stays reserved (MD-3 is still open in the outline). `owner void` is used only if L8 picks the
standalone void (5.2).

## 2. State sets

The checkpoint (3) commits to the state with one root per set. The items are defined so that the state section
of a join packet (0.2 10.5) and a member's own state give the same bytes.

`root = H(LBL("set root") || kind u8 || count u32 || MTH(items))`, where MTH is the RFC 6962 Merkle tree hash with
SHA-256 (the same function as the parts root, 0.2 8.1) over the items in ascending byte order, no repeats. The
empty set has count 0 and MTH = SHA-256 of the empty string. (pending L2)

| kind | set | item | size | rule |
| -: | :- | :- | -: | :- |
| 1 | roles | key (32), role code u8, admin channel card hash (32) | 65 | every key with a role of 2 (poster) or above; the card hash is zero below admin (0.2 7.1 action 1). Plain members and the owner key are not in it |
| 2 | settings | field id u16, value length u16, value | 5 to 516 | one item per field id in force, the latest value set (0.2 7.1 action 3), value length at least 1. A field never set, or unset (6.3), has no item. Ids in 0x8000 to 0xFFFF are kept as they came |
| 3 | bans | line head (32), kind u8 | 33 | kind 1 a ban (0.2 7.1 action 4), kind 2 a line frozen by a dispute (4) (pending L3) |
| 4 | removed | pseudonym key (32) | 32 | every key removed or left (0.2 7.1 actions 6 and 9, and the leaves a dispute removes) |
| 5 | timeouts | target key (32), end time u64 | 40 | timeouts whose end time is after the checkpoint header's time (pending L3) |

Items are compared as bytes, so the roles set is ordered by key and the settings set by field id.

## 3. Checkpoint (entry type 0x05, sealed, term key)

### 3.1 Plaintext (197 B plus the delta)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 32 | previous checkpoint | entry id of the newest checkpoint in this checkpoint's chain back to the genesis (after a void, the newest one at or below the base); zero for the first (C2) |
| 33 | 32 | roles root | kind 1 |
| 65 | 32 | settings hash | kind 2 |
| 97 | 32 | ban set root | kind 3 |
| 129 | 32 | removed set root | kind 4 |
| 161 | 32 | timeout set root | kind 5 (pending L3) |
| 193 | 1 | tree depth | log2 of the capacity, as in the rekey header (0.2 8.1) (C2) |
| 194 | 1 | delta flags | bit 0: the delta is complete; other bits zero (pending L1) |
| 195 | 2 | delta length | |
| 197 | n | delta | 3.2 (pending L1) |

The state committed to is the state after the entry named by the header's prev. The checkpoint itself changes no
state. Sealed as 0.2 5.3. A checkpoint entry with an empty delta is 472 B on the wire (computed).

### 3.2 Delta since the previous checkpoint (pending L1)
`role changes u16 || role items || setting changes u16 || setting items || ban changes u16 || ban items ||
timeout changes u16 || timeout items`. Each list is sorted as its set. In the delta only:
- a role item with role code 0 means the key has no role now;
- a setting item with value length 0 means the field is unset;
- a timeout item with end time 0 means the timeout was lifted.

Ban items are only ever added (version 1 has no action that lifts a ban, finding F2). The removed set has no
delta: only the door needs its contents, and a member checks the root only if it holds the set. If the delta
would push the sealed body over 32,768 B (0.2 2.4), the keeper writes the roots with delta length 8 (four zero
counts) and bit 0 clear; a member then replays that window's sealed entries.

### 3.3 Rules
- (C1) Written by the keeper as the last entry before it builds a daily digest, when any entry was written since the
  previous checkpoint. The daily digest's head at the window end (0.2 9.1, offset 128) is then the checkpoint,
  and the digest's window end ER is the checkpoint header's (epoch id, period). That keeps the checkpoint
  openable with the window end root alone; with history off a later period could not be ticked back.
- The digest extras' "checkpoint entry id" (0.2 9.1) names the newest checkpoint at or below the digest's end
  head; for a daily digest that is this checkpoint.
- A member that skipped the window's sealed entries takes the state from the previous checkpoint plus the delta,
  and checks every root it can recompute (roles, settings, bans, timeouts) against the result. A mismatch is a
  refusal (error code only); the member then replays the entries.
- A member that applied every entry ignores the checkpoint for its state. If the roots disagree with its state,
  it keeps its own state and records the error code (pending L4).
- (C3) A voided checkpoint (FK-4) is not restated; the next keeper writes a fresh one at its next daily digest.

What a member trusts here: skipping entries means taking the keeper's word for the window, as it does for path
keys. Nothing in the checkpoint lets the keeper do what it could not already do by writing entries.

## 4. Dispute (entry type 0x07, sealed, term key)

Outline 7.5: two valid claims for one line freeze it for admins to settle. The two cases (M0 8.5, the source
material): two valid rollovers for one live pseudonym arrive together (kind 1); a valid rollover arrives for a
pseudonym the line already rolled away from (kind 2). In both, only a holder of RK can make a valid claim, so a
dispute means a full copy of the phone exists.

### 4.1 Plaintext (393 B plus 32 B per removed key plus the claims)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 1 | version | 1 |
| 1 | 1 | kind | 1 two claims for a live pseudonym, 2 a claim for a retired pseudonym |
| 2 | 32 | line head | the first pseudonym key of the line (C5, finding F3); equal to the claimed key for a line that never rolled over |
| 34 | 32 | claimed key | the old Mc both claims name |
| 66 | 294 | certificate | the certificate of the claimed key (0.2 10.4), whose rollover commitment both claims must open (C4) |
| 360 | 32 | continuity entry | kind 2: entry id of the continuity entry that retired the claimed key; kind 1: zero |
| 392 | 1 | removed count r | 1 to 4 (C4) |
| 393 | 32 r | removed keys | the line's live pseudonym keys whose leaves the next rekey removes, sorted |
| | 2 | claim A length | 1,704 |
| | 1,704 | claim A | a rollover plaintext (0.2 10.3); for kind 2, the one already applied, which the keeper holds only if continuity entries carry it (pending L6) |
| | 2 | claim B length | 1,704 |
| | 1,704 | claim B | the other claim (pending L5) |

One removed key and two claims: 3,837 B of plaintext, 4,104 B on the wire (computed, V27).

### 4.2 Rules
- Valid only if: both claims are request type 2 for this cid; both name the claimed key as old Mc; in each, all
  three signatures verify (old Mc, RK, Mc'); `H(LBL("rollover") || RK)` equals the certificate's rollover
  commitment; the certificate verifies under the term key of the term it names; the two claims differ in bytes;
  for kind 2, the continuity entry is held and names the claimed key as its old key.
- Effect, from the next entry on: every key in the line is refused as a post or request signer; the line head
  goes into the ban set as kind 2 (pending L3); the removed keys go into the removed set; the next path rekey
  (kind 1, 0.2 8.1) removes their leaves within the ban window. A later claim for any key of a frozen line is
  dropped at the door.
- (C4) The dispute entry is the authority for those removals; no admin request is needed (the keeper acts on signed
  claims, not on its own word).
- The keeper tells admins over the admin channel ("Two devices claimed this member"). Settling is outside the
  chain in version 1: the person rejoins through a new invite (pending L7).
- After a void (FK-4), the next keeper restates a voided dispute from the claims it carried, like a signed
  request (FK-5) (pending L7).

## 5. Owner void (entry type 0x0D)

The outline lists voids among what the owner signs (outline 3) and among the clear types (outline 5.1). In the
outline's rules every void the owner needs is already a signed object with a place in the order:
- an owner term start whose base is below the head voids every entry after the base (5.3 (b), FK-0, FK-1);
- a rotation's void position voids the objects signed by O_k-1 from that position (OW-3, Amendment 3);
- old-term certificates after the base, heartbeats and door keys are fenced by TK-8.

FK-1 computes the state from term starts and entries only, so an entry of type 0x0D could have no effect on state
without an amendment, and 0.2 5.4 gives the owner key no chain position other than rotations and seq 0.

### 5.1 Recommended: reserved in version 1 (pending L8)
Type 0x0D stays reserved. A version 1 device refuses an entry of type 0x0D (it is below 0x80, so it is never
skipped, outline 12). The owner voids a term by an owner term start at a higher term with the base it chooses.
The outline's "voids" (3, 5.1) are read as these owner starts and rotation void positions; writing that into the
outline needs Amendment 6.

### 5.2 Alternative: a standalone owner void (needs an amendment to FK-1)
For one case the owner start does not cover: a community whose only keeper-capable device is stolen, with no
other device ready to name in a new start. A standalone object, not a chain entry, carried like fork evidence:

| offset | size | field |
| -: | -: | :- |
| 0 | 1 | version (1) |
| 1 | 32 | cid |
| 33 | 2 | rotations |
| 35 | 4 | term |
| 39 | 8 | from seq: entries of that term at this seq and above are void |
| 47 | 32 | entry id at from seq minus 1, the last entry kept |
| 79 | 8 | time |
| 87 | 8 | signer kid: the newest owner key |
| 95 | 64 | `Sign(owner key, "owner void", bytes 1 to 94)` |

159 B. Effect: the term ends at the kept entry and no one writes until an owner start; members read and do not
send (FK-10 line). FK-1 point 2 would need a third stop condition. Not recommended: it adds a state FK-1 does
not have for a case AO-6 already warns against (a set of one).

## 6. Setting ids

### 6.1 Ranges (pending L10)
| range | meaning |
| :- | :- |
| 0x0000 | refused |
| 0x0001 to 0x00FF | core: read by KTK itself |
| 0x0100 to 0x03FF | profile (Kryfo); another application may give these its own meaning |
| 0x0400 to 0x04FF | room slots: room index = id minus 0x0400, the room index u8 of the join packet (0.2 10.5) |
| 0x0500 to 0x053F | section slots (admin sections, design v3 2.2) |
| 0x0540 to 0x7FFF | unassigned: refused at application, and a device that meets one in a checkpoint or join packet stops as for an unknown type (0.2 7.1) |
| 0x8000 to 0xFFFF | kept and ignored (0.2 7.1) |

A setting request with a value of the wrong length or out of range for its id is refused at application and not
written (0.2 7.2). In version 1 any admin may set any id (0.2 7.1 action 3); the owner key signs none of them.

### 6.2 Assigned ids
| id | name | value | default when unset | status |
| :- | :- | :- | :- | :- |
| 0x0001 | minimum protocol version | u8, at least 1 | 1 | outline 12, decided |
| 0x0002 | freshness bound F, minutes | u16, 60 to 720 | 180 | value open (outline 14 item 8), guess |
| 0x0003 | ban window, seconds | u16, 0 to 600 | by size: 0 to 1,000 members, 60 above (guess) | value open (outline 14 item 8) |
| 0x0004 | leave and removal batch interval, seconds | u32; 0 at once | by size per outline 7.3 (guess) | value open (outline 7.3) |
| 0x0005 | clock period P | reserved, refused | | pending L9 |
| 0x0100 | name | text, 1 to 64 B | empty | profile |
| 0x0101 | description | text, 1 to 512 B | empty | profile |
| 0x0102 | avatar | blob id (32), blob key (32) | none | profile, media format in the Kryfo profile |
| 0x0103 | ask to join | u8, 0 or 1 | 0 for a private tree, 1 for public and official | profile, decided |
| 0x0104 | anti-spam level | u8, 1 low to 4 highest | 2 (guess) | profile, levels decided (design v3 5.4) |
| 0x0105 | slow mode, seconds between posts | u32; 0 off | 0 | profile |
| 0x0106 | DMs from members | u8, 0 or 1 | 1 (guess) | profile |
| 0x0400 + i | room slot i | 6.3 | empty slot | profile |
| 0x0500 + i | section slot i | display order u16, name text 64 B (66 B) | empty slot | profile |

T, the succession step and the vote wait are not settings: they are signed fields of the owner term start (0.2
6.1).

### 6.3 Room slot value (90 B)
| offset | size | field | rule |
| -: | -: | :- | :- |
| 0 | 16 | room id | random; once a slot holds a room id, setting it to another id is refused |
| 16 | 1 | kind | 1 announcements, 2 group, 3 channel |
| 17 | 1 | flags | bit 0 members only (its own small tree, not laid out in 0.3), bit 1 archived; others zero |
| 18 | 1 | post role | lowest role code that may post (0.2 1.4) |
| 19 | 1 | section slot | 0 to 63, 0xFF none |
| 20 | 2 | display order | |
| 22 | 4 | slow mode, seconds | 0: the community's value |
| 26 | 64 | name | text |

Unset (value length 0) empties a slot. Open rooms are keyed from the root (0.2 8.5), so emptying a slot hides the
room and changes no key. A setting request with a room is 272 B, with a name 246 B (computed, V26).

## 7. Missed-epoch list and cover wraps (history off; part types 4 and 5; wrap kind 3)

Outline 6.1: a missed-epoch list, sealed to the members present for the whole window with a subset-cover key, lets
a returning member open the posts of the days it missed; built last. M0 6.5 is the source construction; this
section puts it in 0.2's forms.

### 7.1 Who is present throughout
- The window W is a digest's window (0.2 9.1): from its start ER and time to its end ER and time.
- A leaf is joined in W if it got a new holder during W: a join, or the new leaf of a rollover. A leaf only
  vacated in W needs nothing: its former holder holds no key at the window end.
- The cover of W is every node v with no joined leaf under it whose parent has one. With no joined leaf, the cover
  is the root alone. It depends only on the joined set, so empty subtrees are in it too.
- A member is present throughout if its leaf is under a cover node, it was a member at the window start, and it
  holds the window end keys after applying the digest. Members that joined or rolled over in W replay (0.2 6.1).

### 7.2 Present-throughout key and cover wraps
- `X_W`: 32 B, random per digest (the caller supplies it).
- One kind 3 wrap per cover node v: `WK = HKDF(ikm = U, salt = S, info = LBL("wrap") || cid || 3 || end head
  entry id || u32 v)`, with U the key of v at the window end ER and S the digest's salt; AAD `cid || 3 || end
  head entry id || v`; the plaintext is X_W. A 52 B item (0.2 8.2), child field v.
- Cover parts: part type 5, object id = the digest id, window end = the digest's window end time, bucketed as 0.2
  8.3 (v in the top 6 levels to the top part 0xFF, else by its level-6 ancestor), items sorted by v.

### 7.3 List entry (68 B)
| offset | size | field |
| -: | -: | :- |
| 0 | 32 | epoch id |
| 32 | 4 | period: the period of the rekey header that created the epoch |
| 36 | 32 | root R(epoch, period) (pending L11) |

One entry per rekey written in W, in chain order. The epoch in force at the window start is not listed (a present
member holds it). A member ticks a listed root forward to any later period of the same epoch (0.2 1.5).

### 7.4 List parts (part type 4)
- Entries are split into parts of at most 961 entries, all full but the last (computed: the most that fit 64 KB).
- Part i: `ML_i = HKDF(ikm = R(start ER) || X_W, salt = S, info = LBL("missed") || cid || start ER || end ER ||
  end head entry id || u16 i)`. Plaintext `entry count u16 || entries`, AEAD under ML_i, nonce zero, AAD `cid ||
  end ER || u16 i`. One item per part: the ciphertext.
- Part header (0.2 8.4): type 4, object id = the digest id, window end = the digest's window end time, bucket
  0xFD (C6), index i, count = number of list parts, item count 1.
- No key takes the digest id: the parts are under the digest's parts root, which the digest id hashes (the
  Amendment 1 pattern: salt, window ERs and the end head instead).
- Each ML_i seals one plaintext (0.2 1.2).

### 7.5 Digest header fields and the parts root
- 0.2 9.1 offset 350, "missed-epoch list present": 0 or 1. Always 0 with history on, and 0 when the list is
  omitted. Offset 351, "list length": the number of list entries across all type 4 parts; the part count follows (C7).
- Cap: 16 list parts, 15,376 entries (guess). Above that the keeper omits the list and members replay.
- The digest's parts root (0.2 8.1, 9.1) has one leaf per part in this order: the digest's wrap parts (type 2 or
  3), top part first then buckets by (bucket, index); then the cover parts in the same order; then the list parts
  by index (C6). 0.2 8.1 orders by (bucket, index) only, which is not enough once a digest has three part types
  (finding F5). The sibling hashes in top part 0 cover all of them.
- Running digests carry the list on every third running digest of a day only (pending L12).

### 7.6 Why it holds (the pooling case, test 2)
A member removed in W holds no key at the window end, so no cover key. A joiner holds end keys only on its own
path, and every node of that path has a joined leaf under it, so none is a cover node. Together they hold the start
root and the joiner's path: still no cover node key, so no X_W, so no ML_i. A member banned and back the same day
under a new pseudonym is a joiner. It is for the formal model to check.

### 7.7 Cost (computed, simulated with 1% of members joining in the window, random leaves, seed in V29)
| members | capacity | joined | cover wraps | keeper, cover parts | member fetch, median | member fetch, worst bucket |
| -: | -: | -: | -: | -: | -: | -: |
| 1,000 | 1,024 | 10 | 60 | 7.7 KB | 1.0 KB | 1.5 KB |
| 10,000 | 16,384 | 100 | 665 | 54.3 KB | 1.0 KB | 2.0 KB |
| 100,000 | 131,072 | 1,000 | 6,137 | 496 KB | 8.2 KB | 16.4 KB |

A member fetch is the top cover part plus its own bucket's cover parts, padded (0.2 8.7). The list itself: 300
rekeys in a window are one 32 KB part (computed), 961 entries one 64 KB part.

What the relay sees: cover wrap node ids are clear, so the cover shows which leaves were joined in the window
(pending L13). Join counts it already sees from door requests (outline 11.4).

## 8. Rebuild seal parts: what hiding the member count costs

0.2 10.6 as written publishes one type 6 part per leaf pair that holds a member, with one or two items. The relay
learns the exact count three ways: the number of parts, the one-item (1,792 B) against two-item (3,328 B) sizes,
and which pairs have a part.

### 8.1 Padding to a size band
To hide the count within a band, the keeper must fix all three:
- every part carries a fixed number of items, a dummy item standing in for an empty leaf;
- the number of parts depends only on the band, never on the count: the keeper adds dummy parts at random empty
  pairs (or leaves) up to the band's target;
- the target is statistical. Members take random leaves (outline 6), so for B members in capacity C the number of
  pairs holding a member has mean `(C/2) x (1 - (C-B)(C-B-1) / (C(C-1)))` and a small spread; the target here is
  the mean at the band top plus 6 standard deviations, capped at C/2. A bound that always holds would be C/2,
  which is full hiding, since the capacity is the next power of two and the count is always above C/2.
- A dummy item is a real HPKE seal (0.2 2.3) of 326 random bytes to a fresh X-Wing key the keeper makes and
  drops, with the dummy leaf's info. Random bytes are not enough: in V29, 10,088 of 20,000 random 32 B strings
  have bit 255 set, which a real X25519 public value never has, and with that bit cleared only 9,994 of the
  20,000 give a point on the curve rather than its twist, where a real one always is. This costs keeper CPU, not bytes.

### 8.2 Band table (pending L15)
The descriptor already shows a rounded member count (0.2 11.2), and the directory notes show it as "1.2k". Hiding
the count more finely than the public rounding buys nothing, so the band is the set of counts with the same
rounded value: two significant digits, rounded down.

| members | shown as | band | step |
| -: | :- | :- | -: |
| 1 to 99 | exact | the count itself | 1 |
| 100 to 999 | e.g. 230 | 230 to 239 | 10 |
| 1,000 to 9,999 | e.g. 1.2k | 1,200 to 1,299 | 100 |
| 10,000 to 99,999 | e.g. 12k | 12,000 to 12,999 | 1,000 |
| 100,000 to 200,000 | e.g. 110k | 110,000 to 119,999 | 10,000 |

Every community in a band pays the band top's cost, so the figures below are the cost for the whole band. Two
other band rules are shown for comparison: four bands per doubling of the capacity (the depth already shows the
doubling), and 1-2-5 bands (1k, 2k, 5k, 10k and so on).

### 8.3 Cost (computed, MB from the keeper, seal parts plus 0.2's inner wraps)
| members | capacity | band (two digits) | as written in 0.2 | band, pairs (3,328 B parts) | band, one seal per part (1,792 B) | quarter-doubling band, one seal per part | full, pairs | full, one seal per part |
| -: | -: | :- | -: | -: | -: | -: | -: | -: |
| 1,000 | 1,024 | 1,000 to 1,099 (cut at 1,024) | 1.80 | 1.84 | 1.97 | 1.97 | 1.84 | 1.97 |
| 10,000 | 16,384 | 10,000 to 10,999 | 18.9 | 26.5 | 21.5 | 20.1 | 29.0 | 31.1 |
| 100,000 | 131,072 | 100,000 to 109,999 | 183.1 | 226.9 | 210.8 | 219.2 | 231.8 | 248.6 |

1-2-5 bands give the full cost at all three points (their band tops are at or above the capacity). Inner wraps
are 0.13, 1.8 and 13.7 MB of these. 0.2's 183 and 232 MB are reproduced by the same script.

Reading it:
- With pairs, most of the band cost is the second item: at 100k, 38% of occupied pairs hold one member, and every
  one of them grows from 1,792 to 3,328 B. Padding to the band top adds only 2,197 parts.
- One seal per part (part header window end field = the leaf, bucket 0xFE, one item, 1,792 B) pads only empty
  leaves up to the band top: 210.8 MB at 100k, 21 MB under full pair hiding and 28 MB over 0.2 as written. A
  member fetches 1,792 B instead of 3,328 B. It doubles the number of seal events (about 110,000 at 100k).
- At 1k the tree is nearly full, so every option costs about the same.

### 8.4 What padding cannot hide
- During a rebuild every online member fetches its own seal part and no other (0.2 10.6), and the relay sees
  fetches per circuit (outline 11.4); this is an inference from those two rules, not a measurement. The number of distinct seal parts fetched shows the number of active members (or pairs)
  whatever the padding. Padding only hides the count from someone holding a copy of the stored parts without the
  fetch log, like rotating tags in MD-3.
- Dummies are fresh per rebuild while real leaves stay, so across a few rebuilds the relay can intersect the sets
  of parts and find the used leaves.

## 9. Findings in 0.2 met on the way (for its next edit; 0.2 is not changed here)
- F1 (0.2 10.3, 5.4 type 0x06): the continuity entry carries old Mc, Mc' and the three rollover signatures, but
  not the 1,512 B the signatures cover, so no member can check it. Fix: carry the whole 1,704 B rollover
  plaintext (pending L6).
- F2 (0.2 7.1): there is no action to lift a ban or end a timeout early; design v3 8 lists one appeal. Not laid
  out here.
- F3 (0.2 7.1 action 4): "line head" is not defined. Read here as the first pseudonym key of a continuity line.
- F4: growing the tree (a capacity doubling) has no layout. 7.1 assumes one capacity within a window.
- F5 (0.2 8.1): the parts root orders parts by (bucket, index) only; with list and cover parts a digest needs the
  order of 7.5.

## 10. Test vectors

File: model/vectors-0.3.json, from model/vectors-0.3.py, which reads model/vectors-0.2.json for the shared inputs
(cid, term key 1, epoch E1 and its log key, the V10 requests entry) and asserts that the log key of E1 rederives
from R1. The 0.2 cid it was built on is `44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a`
(also in the JSON); if vectors-0.2.json changes, rerun the script and recheck the table below. Status words as in
0.2 section 14. Owner void has no vector (pending L8).

| id | vector | status | source |
| :- | :- | :- | :- |
| V24 | state sets: role, setting, ban and removed items, their roots, and an empty set root. The role, setting and removed items are fixed inputs; no grant or setting request exists in the 0.2 chain | made | python cryptography (Ed25519 keys), hashlib |
| V25 | checkpoint at (0, 1, 3) after the V10 requests entry: plaintext with a delta (ask to join on, the V10 ban), entry key, sealed body, header, entry id, signature, wire. Its roots are V24's fixed sets, not the state the 0.2 chain computes | made | python cryptography |
| V26 | setting requests: name, unset of the anti-spam level, room slot 0 | made | python cryptography |
| V27 | dispute kind 1 at (0, 1, 4): two rollover claims for one pseudonym, its certificate, plaintext, sealed entry | made | python cryptography; the X-Wing key inside the claims is a fixed 1,216 B placeholder, signed but never used |
| V28 | missed-epoch list in a history-off community: genesis body and cid, ML_0, list plaintext and ciphertext, list part, cover wrap key and item for node 5, cover part, parts root over both, one tick | made | python cryptography; epoch ids, roots and the digest id are fixed inputs, not a real tree (a real digest is 0.2's V22, to make) |
| V29 | sizes; cover cost simulation (seed 20261127); rebuild band table; the random-dummy check | made | script arithmetic, seeded python random, hashlib |

Values to check by hand (hex):

| value | V | hex |
| :- | :- | :- |
| roles root | V24 | `dd934c719a39223e9e83f21b6ae8757014f9e7378ab176176e9da5109dc49d71` |
| empty set root, kind 5 | V24 | `df0f5e126db6f5b96e06c5e4e670e9c1ab45437e0571d750995f3ec7cd3f7183` |
| checkpoint entry id | V25 | `099c874de29f3cbee2e5899ce0260831f53811b64c1d425fff73d5d85bfcadeb` |
| dispute entry id | V27 | `856297c1cefea4c0e3d69d9251d538c23fcc7ea8901625fe81aeabddcb442248` |
| cid, history off | V28 | `d0789d29d0ffe81765f98bf2b33a3f4ae3cf43fdfad5fa5e555e9bb72df41360` |
| ML_0 | V28 | `34a5cdf6202b1b772fc759ecd3f9eb5ab60b9f2ff7378781124e142342c289eb` |
| parts root, cover and list parts | V28 | `b2a7563bbefa0f4b229054777643c762285de321d25c6a5b14eda75c0427e778` |
