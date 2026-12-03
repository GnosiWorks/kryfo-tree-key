/* SPDX-License-Identifier: AGPL-3.0-only */
/* Kryfo Tree Key (KTK) C ABI. Made by cbindgen from src/lib.rs: do not edit.
 *
 * Every call takes and gives framed fields: each field is a u32 little endian length and its bytes, one
 * after another. Numbers are fields of 4 bytes (u32) or 8 bytes (u64), little endian; a "?" field may be
 * empty. A list is one field holding framed items. On KTK_OK a non-empty output is in *out and goes back
 * through ktk_free, which wipes it; an empty output and every error leave *out null and *out_len 0.
 * Nothing is kept between calls, and every random field is drawn inside the library. */

#ifndef KRYFO_KTK_H
#define KRYFO_KTK_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

// moves on any change to a call's fields or to what a call refuses
#define KTK_ABI_VERSION 4

// the protocol version the core speaks (the genesis version byte)
#define KTK_PROTOCOL_VERSION 1

// success
#define KTK_OK 0

// shorter than its lengths say
#define KTK_ERR_TRUNCATED 1

// bytes left over after the last field
#define KTK_ERR_TRAILING 2

// a length or count above its cap (2.4)
#define KTK_ERR_CAP 3

// unknown version byte
#define KTK_ERR_VERSION 4

// a reserved byte or unused flag bit is not zero
#define KTK_ERR_RESERVED 5

// a field holds a value its rule does not allow
#define KTK_ERR_VALUE 6

// text that is not zero-padded or holds a zero before the padding
#define KTK_ERR_TEXT 7

// a list that is not sorted ascending or has a repeat
#define KTK_ERR_ORDER 8

// an unknown trailer tag, a tag twice or out of order
#define KTK_ERR_TAG 9

// an entry type a version 1 device must refuse
#define KTK_ERR_REFUSED_TYPE 10

// an entry type below 0x80 this version does not know: stop, update needed
#define KTK_ERR_UNKNOWN_TYPE 11

// community id does not match
#define KTK_ERR_CID 12

// body length or body hash does not match the body
#define KTK_ERR_BODY 13

// the signature does not verify under SIG-1
#define KTK_ERR_SIGNATURE 14

// a key at issue is not canonical or of small order (2.1)
#define KTK_ERR_KEY_AT_ISSUE 15

// the signer kid names the wrong key
#define KTK_ERR_SIGNER 16

// position not allowed for this type, or not after its prev
#define KTK_ERR_POSITION 17

// prev does not name the entry it must
#define KTK_ERR_PREV 18

// epoch id is not the epoch in force after prev
#define KTK_ERR_EPOCH 19

// period field does not follow the clock rules (5.6, 4.1)
#define KTK_ERR_PERIOD 20

// owner chain commitment does not match
#define KTK_ERR_COMMITMENT 21

// predecessor id does not match the held rotation
#define KTK_ERR_PREDECESSOR 22

// a term start that is not valid by FK-0
#define KTK_ERR_TERM_START 23

// votes missing, invalid or below a strict majority
#define KTK_ERR_VOTES 24

// trigger proof missing, invalid or not allowed for this reason
#define KTK_ERR_TRIGGER 25

// trailer item not allowed on this entry
#define KTK_ERR_TRAILER 26

// padding is not zero or the object is not one size class
#define KTK_ERR_PADDING 27

// aead open failed
#define KTK_ERR_AEAD 28

// object needs something the caller has not given or the store does not hold
#define KTK_ERR_NOT_HELD 29

// a feature this version does not use
#define KTK_ERR_UNSUPPORTED 30

// fork evidence that does not show a fork
#define KTK_ERR_EVIDENCE 31

// state blob for another community, another type or another version
#define KTK_ERR_BLOB 32

// descriptor not newer than the one held
#define KTK_ERR_NOT_NEWER 33

// the root a member derived does not match the key check value
#define KTK_ERR_KCV 34

// the X-Wing decapsulation refused the enc
#define KTK_ERR_KEM 35

// the call's framing: a missing field, a field of the wrong width, bytes left over, a null pointer
#define KTK_ERR_FRAMING 90

// the output would pass its cap
#define KTK_ERR_OUTPUT_CAP 91

// a keeper call would sign above the floor it was given: prepare and store the floor first; nothing signed
#define KTK_ERR_UNSAVED 92

// a panic stopped at the boundary
#define KTK_ERR_PANIC 98

// the os gave no random bytes, or another failure that is no refusal
#define KTK_ERR_INTERNAL 99

// one input never passes two state blobs (the keeper and the store blob of one call) and a page
#define KTK_MAX_INPUT ((144 * 1024) * 1024)

// one output never passes the member state blob cap plus framing
#define KTK_MAX_OUTPUT ((65 * 1024) * 1024)

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

// gives back the output of any call, wiped first. null is a no-op. the length freed is the one stored with
// the output; `n` is only the caller's copy of it, and a pointer whose header is not an output's is left
// alone
//
// # Safety
// `p` as a call handed it out, freed once
void ktk_free(uint8_t *p,
              size_t n);

// the abi version this library speaks; a binding refuses a library of another
uint32_t ktk_abi_version(void);

// in: nothing. out: abi version u32, protocol version u32, library version text
//
int32_t ktk_version(const uint8_t *inp, size_t len, uint8_t **out, size_t *out_len);

// in: cid. out: store blob
//
int32_t ktk_store_new(const uint8_t *inp, size_t len, uint8_t **out, size_t *out_len);

// in: cid, store blob, now u64, list of wire entries, list of fork evidence.
// out: store blob, results (2 B per object: status 0 new 1 copy 2 duplicate 3 refused, then the code),
// state view (see ktk_store_state)
//
int32_t ktk_store_insert(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, store blob, now u64. out: the state view: has state u32, then with a state: genesis id, head
// pos, head id, term start?, term key?, keeper admin?, voters, epoch, period u32, settled pos?, settled
// id?, fork at u64?, flags u32 (1 disputed, 2 update needed, 4 frozen), held ahead u32, wanted ids, owner
// count u32, owner key, list of evidence
//
int32_t ktk_store_state(const uint8_t *inp,
                        size_t len,
                        uint8_t **out,
                        size_t *out_len);

// in: log key, term key (from the state view; never a key picked by the entry's signer kid), wire entry.
// The signature is checked under the term key before anything is opened. out: entry type u32, pos, entry
// id, plaintext of a sealed body or the clear body
//
int32_t ktk_entry_open(const uint8_t *inp,
                       size_t len,
                       uint8_t **out,
                       size_t *out_len);

// in: cid, day u32, term key seed. out: door seed, door public, signed door key item (descriptor form)
//
int32_t ktk_door_key(const uint8_t *inp,
                     size_t len,
                     uint8_t **out,
                     size_t *out_len);

// in: cid, invite token, mention commitment, name (up to 64 B), avatar seed, time u64, note.
// out: request, request hash, pseudonym seed, rollover seed, x-wing seed, reply secret
//
int32_t ktk_join_request(const uint8_t *inp, size_t len, uint8_t **out, size_t *out_len);

// in: cid, door public, day u32, gate type u32 (1 work, 2 token), gate bytes (nonce 16 and difficulty 1,
// or the token), request. out: door content (3,584 B)
//
int32_t ktk_door_seal(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: cid, door seed, door content. out: request, request hash, kind u32 (1 join, 2 rollover), pseudonym,
// day u32, gate type u32, gate bytes
//
int32_t ktk_door_open(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: cid, history u32, x-wing seed, request, enc, ciphertext, term key.
// out: member blob, epoch, period u32, display epoch u32, leaf u32, depth u32, certificate, head pos, head
// id, read-auth seed, mention seed, list of state items, list of post keys (room 1, post id 16, key 32)
//
int32_t ktk_join_packet_open(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, history u32, member blob. out: leaf u32, depth u32, period u32, bucket u32, epoch id the path is
// at, chain position of that epoch's entry
//
int32_t ktk_member_info(const uint8_t *inp,
                        size_t len,
                        uint8_t **out,
                        size_t *out_len);

// in: cid, history u32, member blob, term key (from the state view; never a key picked by the entry's
// signer kid), rekey entry (wire), leaf list of top part 0 (35 B items, empty with one part), list of wrap
// parts as the keeper gave them (bucket u32, index u32, count u32, items: the top part and the member's
// bucket; 56 B repair wraps for a kind 2). The entry's signature is checked under the term key and the parts
// against its parts root before any key work. A kind 2 also needs every wrap part the leaf list names in the
// top bucket and the member's bucket (29 otherwise: fetch them and retry before taking the member as removed) and no more wraps than the header's wrap count (6); give
// it the list and parts ktk_part_open gave. The rekey must replace the epoch the member is at; after a void
// a repair may instead rest on another branch, in a later (rotations, term) than the member's entry, or in
// the same one under another term key (6.1, FK-6). 19 otherwise. The term key is the only check of which
// start may rescue at one (rotations, term), so it comes from the state view. Pass only entries the store
// holds on the resolved chain: a signature does not show a fork. A rekey more than 32,768 periods past the
// member's is 20 before any key work: step with ktk_member_advance, then apply. out: member blob
//
int32_t ktk_member_apply(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, history u32, first u32 (1 the tree's first keying), term key (from the state view; never a key
// picked by the entry's signer kid), pseudonym, member blob (empty only before the first keying), rekey
// entry (wire), leaf u32, x-wing seed, rebuild seal item, leaf list, list of wrap parts. The entry's
// signature, the parts, the epoch it replaces (the member's, or after a void one in a later (rotations,
// term) than the member's entry, or in the same one under another term key, 6.1) and the sealed certificate
// (this cid, signed by the term key in the rebuild's term, naming the pseudonym) are checked. The term key
// is the only check of which start may rescue at one (rotations, term), so it comes from the state view.
// Pass only entries the store holds on the resolved chain: a signature does not show a fork. out: member
// blob, certificate
//
int32_t ktk_member_rebuilt(const uint8_t *inp,
                           size_t len,
                           uint8_t **out,
                           size_t *out_len);

// in: cid, history u32, member blob, period u32 (from the state view or a checked entry, never a post
// header: a period moved ahead ticks the keys for good). At most 32,768 periods past the blob's (2.4), 20
// otherwise: a member further behind a rekey or digest steps there with this first. out: member blob
//
int32_t ktk_member_advance(const uint8_t *inp,
                           size_t len,
                           uint8_t **out,
                           size_t *out_len);

// in: cid, history u32, member blob, epoch id (the blob's own, 19 otherwise), list of room ids (16 B). out:
// content key, log key, mention seed, list of room keys
//
int32_t ktk_epoch_keys(const uint8_t *inp,
                       size_t len,
                       uint8_t **out,
                       size_t *out_len);

// in: content key, cid, stream id (16), epoch id, period u32, post id (16). out: post key, key commitment
//
int32_t ktk_post_key(const uint8_t *inp,
                     size_t len,
                     uint8_t **out,
                     size_t *out_len);

// in: cid, community type u32, history u32, keeper blob. out: depth u32, capacity u32, members u32, period
// u32, epoch?, a free leaf u32 (drawn at random, empty when full)
//
int32_t ktk_keeper_info(const uint8_t *inp,
                        size_t len,
                        uint8_t **out,
                        size_t *out_len);

// in: cid, community type u32, history u32, depth u32, leaves (u32 LE each), then the rekey entry fields:
// term key seed, pos (rotations u32, term u32, seq u64), prev, time u64, epoch in force, period u32,
// display epoch u32, read-auth public, floor u32 (as stored after ktk_keeper_prepare for that period). A
// period below the floor gives 20, above it 92. out: keeper blob, then the rekey (see ktk_keeper_rekey)
//
int32_t ktk_keeper_first_keying(const uint8_t *inp,
                                size_t len,
                                uint8_t **out,
                                size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, kind u32 (1 path, 3 rebuild, 4 grow), removed
// leaves, joined leaves, then the rekey entry fields as ktk_keeper_first_keying. out: keeper blob, rekey
// entry (wire), epoch id, parts root, wrap count u32, list of parts (bucket u32, index u32, count u32,
// items), leaf list of top part 0. The entry's epoch must be the keeper's newest (19), and its period the
// floor given (5.6, as ktk_keeper_first_keying). Persist the whole output before publishing it and
// republish the same bytes after a crash (AO-4)
// ABI 3: kind 1 with no leaf removed or joined is the root-only rekey of a link reset (node 1 alone,
// wrapped under nodes 2 and 3, 10.8); ABI 2 refused it (8)
//
int32_t ktk_keeper_rekey(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, list of (leaf u32, x-wing public, certificate).
// out: list of rebuild seal items, one per member of the page, for the keeper's newest rebuild
//
int32_t ktk_keeper_rebuild_seals(const uint8_t *inp,
                                 size_t len,
                                 uint8_t **out,
                                 size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, term key seed, join u32 (1: a public tree takes
// the leaf here), leaf u32, request, period u32, display epoch u32, role u32, term u32, issued u64, name
// (up to 64 B), avatar seed, head pos, head id, mention seed, list of state items, list of post keys.
// The request's signatures are checked; for a rollover, its RK against the old certificate and the old
// pseudonym being live stay the caller's (10.3). out: keeper blob, enc, ciphertext, certificate
//
int32_t ktk_keeper_join_packet(const uint8_t *inp,
                               size_t len,
                               uint8_t **out,
                               size_t *out_len);

// in: chain seed, salt, first owner key, k u32. out: owner seed s_k, owner key O_k, post-quantum seed q_k
//
int32_t ktk_owner_key(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: chain seed, salt, first owner key, 64 post-quantum key hashes (2,048 B). out: chain heads c_1 to c_65
// (32 B each)
//
int32_t ktk_owner_chain(const uint8_t *inp,
                        size_t len,
                        uint8_t **out,
                        size_t *out_len);

// in: cid, n u32, time u64, revealed owner key, pq hash, next commitment, base pos, base id, predecessor,
// new owner key, new chain head, new salt. out: transfer body, its entry id
//
int32_t ktk_transfer_prepare(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// the new owner's pin. in: cid, n u32, transfer time u64, transfer body, new owner seed, term u32, time
// u64, epoch, period u32, keeper admin, term key, relay write key, silence minutes u32, step minutes u32,
// vote wait seconds u32, voters (32 B each). out: pin entry (wire)
//
int32_t ktk_transfer_pin(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// the old owner's signature. in: cid, n u32, time u64, transfer body, owner seed s_n, pin entry (wire).
// out: transfer entry (wire), carrying the pin
//
int32_t ktk_transfer_sign(const uint8_t *inp,
                          size_t len,
                          uint8_t **out,
                          size_t *out_len);

// the successor's recovery file check. in: chain seed, 64 post-quantum key hashes, transfer body. out:
// nothing
//
int32_t ktk_transfer_check_file(const uint8_t *inp,
                                size_t len,
                                uint8_t **out,
                                size_t *out_len);

// in: cid, floor u32, ban record (empty for none), now u64, P u32 (0 with history on), in force u32 (1: the
// state view's term key is this keeper's), own head u32 (1: the newest entry held is in this term), since
// u64 (when the term began here), start period u32, last heartbeat time? u64, last daily digest start? u64,
// last running digest end? u64, ban since? u64 (when the named set last stopped being empty; empty after a
// restart), removal since? u64 (the oldest leave or removal not yet rekeyed), members u32, ban window
// setting? u32, batch setting? u32. The "last" times are of objects stored to publish. out: wait u32 (1:
// the clock is below the floor, sign nothing before wake), period u32 and time u64 to sign at, heartbeat
// u32, daily digest start? u64, running digest end? u64, list u32, rekey u32, wake u64, named lines (32 B
// each)
//
int32_t ktk_keeper_due(const uint8_t *inp,
                       size_t len,
                       uint8_t **out,
                       size_t *out_len);

// in: cid, floor u32 (the stored one, 0 for a new term key), ban record, period u32. Step one of every
// signature by the term key (5.6): a period below the floor gives 20. out: the floor given u32, the floor
// to store u32. Store it where the floor is still the one given, in the same transaction as what the call
// before it changed, then make the signing call with the stored floor. A crash before that call leaves the
// floor raised with nothing signed at it, which is safe
//
int32_t ktk_keeper_prepare(const uint8_t *inp,
                           size_t len,
                           uint8_t **out,
                           size_t *out_len);

// in: cid, floor u32 (as stored after ktk_keeper_prepare), ban record, term key seed, head pos, head id, ER
// epoch, ER period u32, time u64, KCV (16). Signs only at the stored floor: an ER period below it gives
// 20, above it 92 (its prepare was not stored). The library cannot see the store: the floor passed is the
// app's word that it was stored. out: heartbeat (211 B)
//
int32_t ktk_keeper_heartbeat(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, floor u32, ban record, request, signer public key. The request's signature is checked under the
// key; its role at "made at" is the caller's. A lift of a line not banned gives 6. out: the ban record to
// store (the one given when the action is no ban or lift), named lines (32 B each). The ban counts once
// that record is stored, in the transaction that marks the request applied
//
int32_t ktk_keeper_apply(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, floor u32, ban record, the lines the stored rekey shut out (32 B each: the lines given to
// ktk_keeper_removal, not the named set read again, so a ban applied since stays named). Call it only once
// that rekey is stored (AO-4). out: the ban record to store, lines still named (32 B each). A crash before
// that record is stored names the lines again, and ktk_keeper_removal finds them gone
//
int32_t ktk_keeper_rekeyed(const uint8_t *inp,
                           size_t len,
                           uint8_t **out,
                           size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, ban record, list of (line head (32), then its leaf
// u32 from the roster, or nothing once a stored rekey removed it), one per named line. out: the leaves the
// next rekey removes (u32 LE each, ascending), the lines already shut out (32 B each) by a rekey whose
// ktk_keeper_rekeyed a crash lost. Once the rekey is stored, or at once when no leaf is left, every line
// given goes to ktk_keeper_rekeyed. A list that is not the named set, or gives two lines one leaf, gives 6
//
int32_t ktk_keeper_removal(const uint8_t *inp,
                           size_t len,
                           uint8_t **out,
                           size_t *out_len);

// in: cid, signer seed (the acting admin's key, or the member's pseudonym for a leave), made at (head pos,
// head id), time u64, action code u32, action body (7.1). The action body is parsed by its code's rules
// before anything is signed; the request id is drawn here. out: request, request id (16)
//
int32_t ktk_request_sign(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, old pseudonym seed, rollover seed RK, new mention commitment, last head pos, last head id, time
// u64. The new pseudonym, the next RK, the x-wing key and the reply secret are drawn here. out: request,
// request hash, new pseudonym seed, new rollover seed, x-wing seed, reply secret (as ktk_join_request;
// ktk_door_seal takes the request)
//
int32_t ktk_rollover_request(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: nothing. out: term key seed, term key. Made on the device that will hold the term and kept there
// (AO-3); the public key goes into a proposal or to the owner for an owner start
//
int32_t ktk_term_key_new(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, store blob, now u64, signer seed (the owner key of the head's rotations, or the keeper admin key
// of the term in force; 16 otherwise), time u64. Reports the head's (rotations, term) (6.6). out: keeper lost
// report (119 B)
//
int32_t ktk_lost_report_sign(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, store blob, now u64, owner seed (the newest count's owner key, 16 otherwise), keeper admin key,
// term key (from ktk_term_key_new on the keeper's device), relay write key, pinned step? (empty when the line
// holds one version at the count), silence minutes u32, step minutes u32, vote wait seconds u32, voters (32 B
// each). Base: the resolved head; term: one above it; time: now, stamped as 5.6 with history off; period: the
// base's. Handed out only when the store takes it as the new term's start. out: owner start (wire). One start
// per term: the app keeps it at (cid, term)
//
int32_t ktk_term_start_owner(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, store blob, now u64, candidate admin seed, term key seed (from ktk_term_key_new, the key the votes
// name), relay write key, reason u32 (1 to 4), list of votes (208 B each), trigger kind u32 (0 none, 1
// hand-off, 2 keeper lost report), trigger bytes (the 64 B hand-off signature or the 119 B report). Every
// vote must be for this start (24) and is indexed into the parent owner start's voter list. Handed out only
// when the store takes it as the new term's start (FK-0; 24 below a strict majority, 25 a missing or wrong
// trigger). out: quorum start (wire). One start per term: the app keeps it at (cid, term)
//
int32_t ktk_term_start_quorum(const uint8_t *inp,
                              size_t len,
                              uint8_t **out,
                              size_t *out_len);

// in: cid, descriptor. Every length, signature and chain rule of 11.2 is checked. out: sequence u64, genesis
// id, community type u32, history u32, period u32, owner steps carried u32, term rotations u32, term u32,
// term key, keeper admin key, list of door keys (day u32 LE, then the 1,216 B public key), read-auth public
// keys (64), rounded member count u32, door difficulty alone u32, beside a token u32, door rate u32, minimum
// protocol u32, entitlement
//
int32_t ktk_descriptor_check(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, offered descriptor, held descriptor (empty for none). Both are checked as ktk_descriptor_check.
// out: newer u32 (1: keep the offered one), dispute count? u32 (the owner count where the two lines split
// with a transfer there: neither is newer, and the two steps there are an owner dispute to hold as evidence,
// 4.3, 11.2)
//
int32_t ktk_descriptor_newer(const uint8_t *inp,
                             size_t len,
                             uint8_t **out,
                             size_t *out_len);

// in: cid, store blob, now u64, term key seed (the term in force's, 16 otherwise), sequence u64 (1 in a new
// term, then one above the last this term signed), list of 3 door key items (yesterday, today, tomorrow:
// ktk_door_key's third field), read-auth public keys (64: current, then previous), member count u32 (rounded
// here), door difficulty alone u32, beside a token u32, door rate u32, minimum protocol u32, entitlement (up
// to 512 B). The genesis, every owner step the line holds and the start chain come from the store. Handed out
// only when it checks as a reader checks it. out: descriptor. The app keeps it at (cid, term, sequence)
//
int32_t ktk_descriptor_sign(const uint8_t *inp,
                            size_t len,
                            uint8_t **out,
                            size_t *out_len);

// in: cid, community type u32 (2 public, 3 official; 1 gives 6), history u32, keeper blob, term key seed,
// reader key L (32, from setting 0x0107), head pos, head id (the newest entry the store holds), time u64, P
// u32 (0 with history on), capsule sequence u32 (1 in a new term, then one above the last stored), name (up
// to 64 B), about (up to 512 B), avatar? (64), list of rooms (slot u8 then the 90 B slot value), list of
// issuers (rotations u16 BE, term u32 BE, term key: 38 B, ascending, the head's term among them under this
// key), list of post keys (room u8, post id 16, key 32; history off only). The keys are the keeper's newest
// epoch at ER, ER period 0 with history on and floor(time / P) with history off; the salt is drawn here. out:
// capsule (4,455 B), ER epoch, ER period u32. Store it before publishing and republish the same bytes after a
// crash (AO-4)
//
int32_t ktk_capsule_seal(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, descriptor (checked as ktk_descriptor_check), reader key L (32, from the link), capsule. The
// signer must be the term key of the descriptor's start at the capsule head's (rotations, term) (16), then
// the signature (14), KR from L and the plaintext (28), its counts, issuer order, text and padding, and the
// history fields against the genesis (10.8). out: head pos, head id, ER epoch, ER period u32, sequence u32,
// time u64, content key, read-auth seed, history secret (zero with history off), name (64), about (512),
// avatar (64), list of rooms (91 B), list of issuers (38 B), list of post keys (49 B)
//
int32_t ktk_capsule_open(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, digest header (428 B, the prefix of top part 0), term key (of the start at the header's
// (rotations, term), from the state view or the descriptor). The window rules of 9.1 and 9.4, the signer and
// the signature are checked. out: type u32 (1 daily, 2 running), rotations u32, term u32, start epoch, start
// period u32, end epoch, end period u32, start time u64, end time u64, end head pos, end head id, parts root,
// list u32, depth u32, list length u32, digest id. The keeper builds digests with ktk_keeper_digest, a
// member catches up with ktk_member_digest
//
int32_t ktk_digest_check(const uint8_t *inp,
                         size_t len,
                         uint8_t **out,
                         size_t *out_len);

// in: cid, store blob, now u64, voter seed, candidate admin key, new term key, base id (the proposal's),
// reason u32 (1 silence, 2 fork evidence, 3 keeper lost, 4 hand-off). The base must be the resolved head
// (TK-5: insert what the candidate's base rests on first; 18 otherwise, 6 at or past fork evidence in the
// newest term); the term is one above the head's, at the head's rotations; the voter and the candidate are in
// the voter set in force (6.2), 16 otherwise. out: vote (208 B). One vote per term (TK-4): the app keeps it
// at (cid, term) in ktk_out and sends that again, never calls twice for a term
//
int32_t ktk_vote_sign(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: cid, store blob, now u64, term key seed (the term in force's, 16 otherwise), candidate admin key, new
// term key, base id. The base must be the resolved head (18 otherwise), the old term its term (6.5). out:
// hand-off signature (64 B; the trailer value is kind 1 then these bytes). One per base: the app keeps it
//
int32_t ktk_hand_off_sign(const uint8_t *inp,
                          size_t len,
                          uint8_t **out,
                          size_t *out_len);

// in: content key (CK at ER), cid, stream id (16), ER epoch, ER period u32, pseudonym seed (the certificate's
// Mc, 16 otherwise), certificate (294), full certificate u32 (1: carry it, 0: carry its hash
// H(LBL("certificate hash") || certificate)), mention public key? (1,216 B; checked against the certificate's
// commitment), counter u64, head prefix (16), time u64, body (up to 65,535 B), notice key seed? (official
// communities: the second signature, last). The post id is drawn here; the whole post is one size class
// (8.7), zero padding inside the AEAD between body and signature. out: post, post id, post key, key
// commitment
//
int32_t ktk_post_seal(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: key kind u32 (1 content key at the post's ER, 2 post key from a mention wrap or a key list), key, cid,
// stream id (16), post, certificate? (the one a hash-only post names, as held; 29 when it is needed and not
// given or does not match), list of issuers (rotations u16 BE, term u32 BE, term key: 38 B each; the
// certificate's term and issuer kid must match one, 16 otherwise), notice key? (32). Commitment first (28),
// then the AEAD, flags (5), padding (27), the certificate under its issuer and the pseudonym's signature
// (14). out: flags u32, post id, ER epoch, ER period u32, certificate (294), mention public key?, counter
// u64, head prefix, time u64, body, notice u32 (0 none, 1 checked, 2 present but no notice key given)
//
int32_t ktk_post_open(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, period u32 (the window's start period: the clock's
// period now, at or after the newest rekey's). The digest window starts at the newest rekey's epoch at that
// period (29 before the first keying, 20 when a rekey came after it) and replaces a window the blob held. out:
// keeper blob (version 2: every keeper call takes it and keeps the window going, a rekey and a public join
// note what the digests need). Call it once on a keeper without a window (a version 1 blob: after the first
// keying, a takeover or a restore), right after the day's daily digest time; no digest is built before it
//
int32_t ktk_keeper_window_open(const uint8_t *inp,
                               size_t len,
                               uint8_t **out,
                               size_t *out_len);

// in: cid, community type u32, history u32, keeper blob (with a window, 29 otherwise), floor u32 (as
// ktk_keeper_first_keying), term key seed, type u32 (1 daily, 2 running), end time u64 (daily: 00:00 UTC of
// the next day; running: a whole hour of the day), end head pos, end head id (the newest entry held; for a
// daily digest the checkpoint written for it), period u32 (the build period, the floor), newest checkpoint id
// at or below the end head (zero for none). Salt, X_W and the empty seats' keys are drawn inside; history off
// with a daily digest or a running one ending at 3, 6, ... 21 UTC carries the cover and the missed-epoch list
// (9.4), unless the window holds more rekeys than the list does. out: keeper blob (after a daily digest the
// next window starts at its end; a running digest leaves it as it was), digest header (428 B), digest id,
// list of parts (whole signed parts in the order of 8.4, top part 0 first). Store the blob and the digest
// before publishing (AO-4)
//
int32_t ktk_keeper_digest(const uint8_t *inp,
                          size_t len,
                          uint8_t **out,
                          size_t *out_len);

// in: cid, history u32, member blob, term key (of the digest's (rotations, term), from the state view), top
// part 0 (whole, it carries the header), list of the other parts fetched (whole: the member's wrap bucket, the
// top and its own bucket of the cover, every list part), the end epoch's rekey entry (wire; empty when the
// end epoch is the blob's), that entry's term key? Every part is checked under the term key and the parts
// root. A digest whose end head is before the blob's entry is 19; a member removed in the window opens
// nothing (29); the new root must match the KCV (34). out: member blob (at the end ER, renumbered to the
// digest's depth), list status u32 (0 the digest has no list, 1 opened, 2 not present throughout the window
// or no list parts given: replay the window's rekeys for the posts of its epochs), list of missed epochs
// (68 B each: epoch id, period u32 big endian, root; keep them as a blob and open with ktk_missed_keys).
// Apply the digests of a gap oldest first, and each daily digest while online too: the list opens from the
// start root the blob kept (a daily digest keeps its end ER's root, the next window's start, until the next
// daily; member blob version 2, history off only; member_apply and member_advance carry it, a rebuild drops
// it) or from a path still at the
// start epoch at or below the start period. An end period more than 32,768 periods past the blob's is 20
// before any key work: step with ktk_member_advance first, no further than the start period
//
int32_t ktk_member_digest(const uint8_t *inp,
                          size_t len,
                          uint8_t **out,
                          size_t *out_len);

// in: cid, history u32, missed epoch (68 B from ktk_member_digest), period u32 (at or after its own, 20
// otherwise), list of room ids (16 B). out: content key, log key, mention seed, list of room keys, as
// ktk_epoch_keys for that epoch at that period
//
int32_t ktk_missed_keys(const uint8_t *inp,
                        size_t len,
                        uint8_t **out,
                        size_t *out_len);

// in: checkpoint plaintext (from ktk_entry_open), the checkpoint entry's time u64, the state after the
// previous checkpoint as four lists of items (9.2: roles 65 B, settings, bans 33 B, timeouts 40 B, each
// ascending, all empty before the first checkpoint). The delta is applied (role 0, an empty value, a lift,
// an end time 0 take an item out; timeouts that end by the time go) and the four roots must match: 6
// otherwise, then replay the window; an incomplete delta is 29 (replay). out: previous checkpoint id, depth
// u32, the state after it as the four lists
//
int32_t ktk_checkpoint_read(const uint8_t *inp,
                            size_t len,
                            uint8_t **out,
                            size_t *out_len);

// in: cid, floor u32 (as stored), term key seed (the one that signed the entry, 16 otherwise), rekey entry
// (wire), type u32 (1 wrap parts, 6 rebuild seals), list: for 1 every part of the rekey as
// ktk_keeper_rekey or ktk_keeper_first_keying gave it (bucket u32, index u32, count u32, items; any order),
// for 6 a page of seal items as ktk_keeper_rebuild_seals gave them (a kind 3 rekey only). Call it once the
// rekey and its parts are stored. Wrap parts must give back the entry's part count, wrap count and parts
// root (6 otherwise); a repair gives 6 (no ffi call makes one). An entry period above the floor gives 92;
// below it is fine, the part carries no period of its own. Same input, same bytes. out: list of whole parts
// (8.4): type 1 in the order of 8.4, top part 0 first with the leaf list; type 6 one per seal, window end =
// its leaf, in the order given
//
int32_t ktk_parts_sign(const uint8_t *inp,
                       size_t len,
                       uint8_t **out,
                       size_t *out_len);

// in: cid, term key (32, the public key the member checks the rekey entry under, as for ktk_member_apply),
// rekey entry (wire), leaf u32 (the member's leaf in the tree the rekey makes), list of whole parts (8.4) of
// that rekey as relays gave them, at most 256. Each part is checked as 8.4 says against the entry: its
// signature under the term key, cid (12), object = the entry's id (6), item sizes and padding, and its place
// in the leaf list of top part 0 under the parts root. Only the parts the member needs: type 1 of the top
// bucket and of its own bucket, type 7 of a repair, and the type 6 seal whose window end is its leaf for a
// rebuild; anything else gives 6. A part sent twice with the same bytes counts once; two different parts at one
// (type, bucket, index) give 8. Every part the leaf list names in the top bucket and its own bucket, and for a
// rebuild its seal, must be there: 1 when one is missing (fetch it again, from another relay), 29 for a
// repair (a withheld part: fetch the leaf list's parts, from other relays too, and retry; never read it as a
// removal). out: leaf list
// (top part 0's), list of wrap parts (bucket u32, index u32, count u32, items; top bucket first) as
// ktk_member_apply and ktk_member_rebuilt take them, voided epoch link items (empty but for a repair with
// history on), seal item (empty but for a rebuild)
//
int32_t ktk_part_open(const uint8_t *inp,
                      size_t len,
                      uint8_t **out,
                      size_t *out_len);

// in: cid, community type u32, history u32, keeper blob, floor u32 (as ktk_keeper_first_keying), term key
// seed, pos, prev (the newest entry held: the checkpoint is the last entry before a daily digest), time u64,
// period u32 (the floor: the daily digest's build period), previous checkpoint id (the newest in this chain,
// zero for the first), the state at the previous checkpoint as four lists (as ktk_checkpoint_read gives
// them; empty before the first), the state after prev as four lists (roles 65 B, settings, bans 33 B,
// timeouts 40 B, each ascending), list of removed keys (32 B, ascending). The epoch is the keeper's newest
// rekey's (29 before the first keying), the depth its tree's; prev equal to the previous checkpoint is 6
// (nothing written since: no checkpoint). The delta is the net change (role 0, an empty value, a lift as ban
// kind 0, an end time 0 for a timeout ended early); one the delta cannot say (a frozen line unfrozen, a line
// frozen and banned or lifted in one window) or the sealed body cannot hold is left out, complete 0, and
// members replay that window. Sealed under the log key of (epoch, period), salt drawn inside. out: entry
// (wire), entry id, complete u32, the state to keep for the next checkpoint as four lists (timeouts that end
// by the time left out). Store the entry, the state and the floor before publishing (AO-4); the daily
// digest then takes this entry as its end head and its id as the newest checkpoint, at the same period
//
int32_t ktk_keeper_checkpoint(const uint8_t *inp,
                              size_t len,
                              uint8_t **out,
                              size_t *out_len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* KRYFO_KTK_H */
