//! C ABI for Kryfo Tree Key (KTK). Every call is
//!
//! `int32_t ktk_<op>(const uint8_t *in, size_t in_len, uint8_t **out, size_t *out_len)`
//!
//! with framed fields both ways (u32 LE length, then the bytes), an error code back, and the output made
//! here and given back through `ktk_free`, which wipes it. No handles, no callbacks, no state between calls.
//! The core stays no_std and safe; this crate holds the only unsafe code and catches every panic.

#[cfg(panic = "abort")]
compile_error!("kryfo-ktk-ffi catches panics at the boundary: build it with panic = \"unwind\"");

use std::panic::{AssertUnwindSafe, catch_unwind};

mod adminlog;
mod capsule;
mod card;
mod catchup;
mod certissue;
mod chain;
mod create;
mod desc;
mod digest;
mod door;
mod entries;
mod keeper;
mod keys;
mod latelist;
mod modroute;
mod newest;
mod outside;
mod owner;
mod parts;
mod post;
mod rand;
mod repair;
mod sign;
mod tree;
mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_abi3;
#[cfg(test)]
mod tests_adminlog;
#[cfg(test)]
mod tests_card;
#[cfg(test)]
mod tests_catchup;
#[cfg(test)]
mod tests_certissue;
#[cfg(test)]
mod tests_crates;
#[cfg(test)]
mod tests_create;
#[cfg(test)]
mod tests_entries;
#[cfg(test)]
mod tests_fuzz;
#[cfg(test)]
mod tests_keeper;
#[cfg(test)]
mod tests_latelist;
#[cfg(test)]
mod tests_modroute;
#[cfg(test)]
mod tests_newest;
#[cfg(test)]
mod tests_outside;
#[cfg(test)]
mod tests_partopen;
#[cfg(test)]
mod tests_parts;
#[cfg(test)]
mod tests_readauth2;
#[cfg(test)]
mod tests_repair2;
#[cfg(test)]
mod tests_replytag;

/// moves on any change to a call's fields or to what a call refuses
pub const KTK_ABI_VERSION: u32 = 4;
/// the protocol version the core speaks (the genesis version byte)
pub const KTK_PROTOCOL_VERSION: u32 = 1;

/// success
pub const KTK_OK: i32 = 0;
/// shorter than its lengths say
pub const KTK_ERR_TRUNCATED: i32 = 1;
/// bytes left over after the last field
pub const KTK_ERR_TRAILING: i32 = 2;
/// a length or count above its cap (2.4)
pub const KTK_ERR_CAP: i32 = 3;
/// unknown version byte
pub const KTK_ERR_VERSION: i32 = 4;
/// a reserved byte or unused flag bit is not zero
pub const KTK_ERR_RESERVED: i32 = 5;
/// a field holds a value its rule does not allow
pub const KTK_ERR_VALUE: i32 = 6;
/// text that is not zero-padded or holds a zero before the padding
pub const KTK_ERR_TEXT: i32 = 7;
/// a list that is not sorted ascending or has a repeat
pub const KTK_ERR_ORDER: i32 = 8;
/// an unknown trailer tag, a tag twice or out of order
pub const KTK_ERR_TAG: i32 = 9;
/// an entry type a version 1 device must refuse
pub const KTK_ERR_REFUSED_TYPE: i32 = 10;
/// an entry type below 0x80 this version does not know: stop, update needed
pub const KTK_ERR_UNKNOWN_TYPE: i32 = 11;
/// community id does not match
pub const KTK_ERR_CID: i32 = 12;
/// body length or body hash does not match the body
pub const KTK_ERR_BODY: i32 = 13;
/// the signature does not verify under SIG-1
pub const KTK_ERR_SIGNATURE: i32 = 14;
/// a key at issue is not canonical or of small order (2.1)
pub const KTK_ERR_KEY_AT_ISSUE: i32 = 15;
/// the signer kid names the wrong key
pub const KTK_ERR_SIGNER: i32 = 16;
/// position not allowed for this type, or not after its prev
pub const KTK_ERR_POSITION: i32 = 17;
/// prev does not name the entry it must
pub const KTK_ERR_PREV: i32 = 18;
/// epoch id is not the epoch in force after prev
pub const KTK_ERR_EPOCH: i32 = 19;
/// period field does not follow the clock rules (5.6, 4.1)
pub const KTK_ERR_PERIOD: i32 = 20;
/// owner chain commitment does not match
pub const KTK_ERR_COMMITMENT: i32 = 21;
/// predecessor id does not match the held rotation
pub const KTK_ERR_PREDECESSOR: i32 = 22;
/// a term start that is not valid by FK-0
pub const KTK_ERR_TERM_START: i32 = 23;
/// votes missing, invalid or below a strict majority
pub const KTK_ERR_VOTES: i32 = 24;
/// trigger proof missing, invalid or not allowed for this reason
pub const KTK_ERR_TRIGGER: i32 = 25;
/// trailer item not allowed on this entry
pub const KTK_ERR_TRAILER: i32 = 26;
/// padding is not zero or the object is not one size class
pub const KTK_ERR_PADDING: i32 = 27;
/// aead open failed
pub const KTK_ERR_AEAD: i32 = 28;
/// object needs something the caller has not given or the store does not hold
pub const KTK_ERR_NOT_HELD: i32 = 29;
/// a feature this version does not use
pub const KTK_ERR_UNSUPPORTED: i32 = 30;
/// fork evidence that does not show a fork
pub const KTK_ERR_EVIDENCE: i32 = 31;
/// state blob for another community, another type or another version
pub const KTK_ERR_BLOB: i32 = 32;
/// descriptor not newer than the one held
pub const KTK_ERR_NOT_NEWER: i32 = 33;
/// the root a member derived does not match the key check value
pub const KTK_ERR_KCV: i32 = 34;
/// the X-Wing decapsulation refused the enc
pub const KTK_ERR_KEM: i32 = 35;
/// the call's framing: a missing field, a field of the wrong width, bytes left over, a null pointer
pub const KTK_ERR_FRAMING: i32 = 90;
/// the output would pass its cap
pub const KTK_ERR_OUTPUT_CAP: i32 = 91;
/// a keeper call would sign above the floor it was given: prepare and store the floor first; nothing signed
pub const KTK_ERR_UNSAVED: i32 = 92;
/// a request this call does not take: ktk_keeper_door_check takes joins only, a rollover goes to
/// ktk_door_rollover_check
pub const KTK_ERR_JOINS_ONLY: i32 = 93;
/// ktk_keeper_entry: the store already holds an entry this term key signed at that position or later in its
/// term; signing again would fork the chain. Publish the stored entry instead; nothing signed
pub const KTK_ERR_SIGNED: i32 = 94;
/// ktk_late_list: a node of the tree still holds a root the list would carry (spec 18 O-5 b, fail closed); no
/// list, the join stays a normal one
pub const KTK_ERR_LIVE_ROOT: i32 = 95;
/// a panic stopped at the boundary
pub const KTK_ERR_PANIC: i32 = 98;
/// the os gave no random bytes, or another failure that is no refusal
pub const KTK_ERR_INTERNAL: i32 = 99;

/// one input never passes two state blobs (the keeper and the store blob of one call) and a page
pub const KTK_MAX_INPUT: usize = 144 * 1024 * 1024;
/// one output never passes the member state blob cap plus framing
pub const KTK_MAX_OUTPUT: usize = 65 * 1024 * 1024;

const _: () = assert!(KTK_MAX_INPUT == 2 * ktk::caps::STATE_BLOB + (16 << 20));
const _: () = assert!(KTK_MAX_OUTPUT == ktk::caps::STATE_BLOB + (1 << 20));

/// an error code; never carries data
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Code(pub(crate) i32);

pub(crate) const FRAMING: Code = Code(KTK_ERR_FRAMING);
pub(crate) const CAP: Code = Code(KTK_ERR_CAP);
pub(crate) const VALUE: Code = Code(KTK_ERR_VALUE);
pub(crate) const INTERNAL: Code = Code(KTK_ERR_INTERNAL);

impl From<ktk::Error> for Code {
    fn from(e: ktk::Error) -> Self {
        Code(i32::from(e.code()))
    }
}

pub(crate) type Out = zeroize::Zeroizing<Vec<u8>>;
pub(crate) type Op = fn(&[u8]) -> Result<Out, Code>;

/// `op` on the input, its output handed over through `out`. never unwinds
///
/// # Safety
/// `inp` is null with `len` 0, or points at `len` readable bytes that stay unchanged during the call;
/// `out` and `out_len` are null or point at writable slots
pub(crate) unsafe fn call(op: Op, inp: *const u8, len: usize, out: *mut *mut u8, out_len: *mut usize) -> i32 {
    // the default hook prints a panic's text, which may carry a value; tests keep it
    #[cfg(not(test))]
    {
        static QUIET: std::sync::Once = std::sync::Once::new();
        QUIET.call_once(|| std::panic::set_hook(Box::new(|_| {})));
    }
    if out.is_null() || out_len.is_null() {
        return KTK_ERR_FRAMING;
    }
    // SAFETY: both slots are writable by the caller's contract and not null
    unsafe {
        *out = std::ptr::null_mut();
        *out_len = 0;
    }
    if inp.is_null() && len != 0 {
        return KTK_ERR_FRAMING;
    }
    // the cap is checked before a slice is made or anything is read
    if len > KTK_MAX_INPUT {
        return KTK_ERR_CAP;
    }
    let input: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: inp is not null and points at len readable bytes by the caller's contract; len is below
        // isize::MAX by the cap
        unsafe { std::slice::from_raw_parts(inp, len) }
    };
    match catch_unwind(AssertUnwindSafe(|| op(input))) {
        Ok(Ok(v)) if v.len() > KTK_MAX_OUTPUT => KTK_ERR_OUTPUT_CAP,
        // an empty output stays null: an empty box's pointer is no address
        Ok(Ok(v)) if v.is_empty() => KTK_OK,
        Ok(Ok(v)) => {
            let n = v.len();
            let b = boxed(&v);
            drop(v);
            let base = Box::into_raw(b) as *mut u8;
            // SAFETY: both slots are writable and not null, checked above; base holds HEAD + n bytes
            unsafe {
                *out = base.add(HEAD);
                *out_len = n;
            }
            KTK_OK
        }
        Ok(Err(e)) => e.0,
        Err(_) => KTK_ERR_PANIC,
    }
}

/// an output carries its own length in front of it, so the free never trusts the caller's
const HEAD: usize = 16;
const MAGIC: [u8; 8] = *b"ktk out\0";

/// the output in one box: magic, length u64 LE, then the bytes
fn boxed(v: &[u8]) -> Box<[u8]> {
    let mut b = vec![0u8; HEAD + v.len()].into_boxed_slice();
    b[..8].copy_from_slice(&MAGIC);
    b[8..HEAD].copy_from_slice(&(v.len() as u64).to_le_bytes());
    b[HEAD..].copy_from_slice(v);
    b
}

/// gives back the output of any call, wiped first. null is a no-op. the length freed is the one stored with
/// the output; `n` is only the caller's copy of it, and a pointer whose header is not an output's is left
/// alone
///
/// # Safety
/// `p` as a call handed it out, freed once
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_free(p: *mut u8, n: usize) {
    let _ = n;
    if p.is_null() {
        return;
    }
    let _ = catch_unwind(|| {
        // SAFETY: p came from call, HEAD bytes after the start of a box whose first HEAD bytes hold the magic
        // and the length of what follows; the box is HEAD + len bytes and freed once
        unsafe {
            let base = p.sub(HEAD);
            let mut head = [0u8; HEAD];
            std::ptr::copy_nonoverlapping(base, head.as_mut_ptr(), HEAD);
            if head[..8] != MAGIC {
                return;
            }
            let len = u64::from_le_bytes(head[8..].try_into().expect("8 B")) as usize;
            let all = HEAD + len;
            for i in 0..all {
                std::ptr::write_volatile(base.add(i), 0);
            }
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(base, all)));
        }
    });
}

/// the abi version this library speaks; a binding refuses a library of another
#[unsafe(no_mangle)]
pub extern "C" fn ktk_abi_version() -> u32 {
    KTK_ABI_VERSION
}

macro_rules! doc_call {
    () => {
        "# Safety\n`inp` is null with `len` 0 or points at `len` readable bytes; `out` and `out_len` point at \
         writable slots. A non-empty output goes back through `ktk_free`."
    };
}

/// in: nothing. out: abi version u32, protocol version u32, library version text
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_version(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keys::version, inp, len, out, out_len) }
}

/// in: cid. out: store blob
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_store_new(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::store_new, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, list of wire entries, list of fork evidence.
/// out: store blob, results (2 B per object: status 0 new 1 copy 2 duplicate 3 refused, then the code),
/// state view (see ktk_store_state)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_store_insert(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::store_insert, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64. out: the state view: has state u32, then with a state: genesis id, head
/// pos, head id, term start?, term key?, keeper admin?, voters, epoch, period u32, settled pos?, settled
/// id?, fork at u64?, flags u32 (1 disputed, 2 update needed, 4 frozen), held ahead u32, wanted ids, owner
/// count u32, owner key, list of evidence
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_store_state(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::store_state, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, list of entries as (pos, id) (46 B each, at most 1,024). out: one byte per
/// entry, in order: 0 unresolved (above the head, off the common prefix of a disputed newest term, an owner
/// dispute, an owner step, or no state yet), 1 on the resolved chain, 2 on it at or below the settled line,
/// 3 off: the path reaches past its position on another entry or another term, or the store holds it under
/// a term start that is off (an outranked start), so a later term voided it (FK-5). Off is proven from the path alone, not from the settled line, and needs no copy of the entry in
/// the store; never treat 0 as off. A later insert can move the chain again: ask after every insert. An id
/// on the chain at another position gives 6
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_store_on_chain(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::store_on_chain, inp, len, out, out_len) }
}

/// in: log key, term key (from the state view; never a key picked by the entry's signer kid), wire entry.
/// The signature is checked under the term key before anything is opened. out: entry type u32, pos, entry
/// id, plaintext of a sealed body or the clear body
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_entry_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::entry_open, inp, len, out, out_len) }
}

/// in: cid, day u32, term key seed. out: door seed, door public, signed door key item (descriptor form)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_door_key(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::door_key, inp, len, out, out_len) }
}

/// in: cid, invite token, mention commitment, name (up to 64 B), avatar seed, time u64, note.
/// out: request, request hash, pseudonym seed, rollover seed, x-wing seed, reply secret
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_join_request(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::join_request, inp, len, out, out_len) }
}

/// in: cid, door public, day u32, gate type u32 (1 work, 2 token), gate bytes (nonce 16 and difficulty 1,
/// or the token), request. out: door content (3,584 B)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_door_seal(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::door_seal, inp, len, out, out_len) }
}

/// in: cid, door seed, door content. out: request, request hash, kind u32 (1 join, 2 rollover), pseudonym,
/// day u32, gate type u32, gate bytes
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_door_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::door_open, inp, len, out, out_len) }
}

/// in: cid, history u32, x-wing seed, request, enc, ciphertext, term key.
/// out: member blob, epoch, period u32, display epoch u32, leaf u32, depth u32, certificate, head pos, head
/// id, read-auth seed, mention seed, list of state items, list of post keys (room 1, post id 16, key 32)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_join_packet_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::join_packet_open, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob. out: leaf u32, depth u32, period u32, bucket u32, epoch id the path is
/// at, chain position of that epoch's entry
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_info(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::member_info, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob, term key (from the state view; never a key picked by the entry's
/// signer kid), rekey entry (wire), leaf list of top part 0 (35 B items, empty with one part), list of wrap
/// parts as the keeper gave them (bucket u32, index u32, count u32, items: the top part and the member's
/// bucket; 56 B repair wraps for a kind 2). The entry's signature is checked under the term key and the parts
/// against its parts root before any key work. A kind 2 also needs every wrap part the leaf list names in the
/// top bucket and the member's bucket (29 otherwise: fetch them and retry before taking the member as removed) and no more wraps than the header's wrap count (6); give
/// it the list and parts ktk_part_open gave. The rekey must replace the epoch the member is at; after a void
/// a repair may instead rest on another branch, in a later (rotations, term) than the member's entry, or in
/// the same one under another term key (6.1, FK-6). 19 otherwise. The term key is the only check of which
/// start may rescue at one (rotations, term), so it comes from the state view. Pass only entries the store
/// holds on the resolved chain: a signature does not show a fork. A rekey more than 32,768 periods past the
/// member's is 20 before any key work: step with ktk_member_advance, then apply. out: member blob
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_apply(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::member_apply, inp, len, out, out_len) }
}

/// in: cid, history u32, first u32 (1 the tree's first keying), term key (from the state view; never a key
/// picked by the entry's signer kid), pseudonym, member blob (empty only before the first keying), rekey
/// entry (wire), leaf u32, x-wing seed, rebuild seal item, leaf list, list of wrap parts. The entry's
/// signature, the parts, the epoch it replaces (the member's, or after a void one in a later (rotations,
/// term) than the member's entry, or in the same one under another term key, 6.1) and the sealed certificate
/// (this cid, signed by the term key in the rebuild's term, naming the pseudonym) are checked. The term key
/// is the only check of which start may rescue at one (rotations, term), so it comes from the state view.
/// Pass only entries the store holds on the resolved chain: a signature does not show a fork. out: member
/// blob, certificate
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_rebuilt(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::member_rebuilt, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob, period u32 (from the state view or a checked entry, never a post
/// header: a period moved ahead ticks the keys for good). At most 32,768 periods past the blob's (2.4), 20
/// otherwise: a member further behind a rekey or digest steps there with this first. out: member blob
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_advance(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::member_advance, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob. The read-auth key pairs of 8.5 the member holds, as the keeper's
/// descriptor lists them (11.2): the seed is derived from the new root at the rekey's own period whenever
/// ktk_member_apply or ktk_member_rebuilt takes a rekey, given by ktk_join_packet_open, or opened from a
/// digest's extras (ktk_member_digest), and kept in the blob; the one held before moves back when the rekey
/// replaced the member's own epoch. out: current seed (32), sk (32), x-only public key (32: the rekey's 8.1
/// offset 60), then previous seed, sk, public key (three empty fields when the member never saw it: a
/// joiner, or after a jump). A blob from before (versions 1 and 2) holds none: 29 until its next rekey, join
/// or a digest that moves its epoch. A removed member's apply fails, so its blob keeps the keys it had
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_read_auth(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::member_read_auth, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob, epoch id (the blob's own, 19 otherwise), list of room ids (16 B). out:
/// content key, log key, mention seed, list of room keys
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_epoch_keys(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keys::epoch_keys, inp, len, out, out_len) }
}

/// in: content key, cid, stream id (16), epoch id, period u32, post id (16). out: post key, key commitment
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_post_key(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keys::post_key, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob. out: depth u32, capacity u32, members u32, period
/// u32, epoch?, a free leaf u32 (drawn at random, empty when full)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_info(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_info, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, depth u32, leaves (u32 LE each), then the rekey entry fields:
/// term key seed, pos (rotations u32, term u32, seq u64), prev, time u64, epoch in force, period u32,
/// display epoch u32, read-auth public (32, ignored: the library puts the key it derives from the fresh
/// root's read-auth seed at 8.1 offset 60, as ktk_read_auth_key gives it), floor u32 (as stored after
/// ktk_keeper_prepare for that period). A period below the floor gives 20, above it 92. out: keeper blob,
/// then the rekey (see ktk_keeper_rekey)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_first_keying(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_first_keying, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, kind u32 (1 path, 3 rebuild, 4 grow), removed
/// leaves, joined leaves, then the rekey entry fields as ktk_keeper_first_keying. out: keeper blob, rekey
/// entry (wire), epoch id, parts root, wrap count u32, list of parts (bucket u32, index u32, count u32,
/// items), leaf list of top part 0. The entry's epoch must be the keeper's newest (19), and its period the
/// floor given (5.6, as ktk_keeper_first_keying). Persist the whole output before publishing it and
/// republish the same bytes after a crash (AO-4)
/// ABI 3: kind 1 with no leaf removed or joined is the root-only rekey of a link reset (node 1 alone,
/// wrapped under nodes 2 and 3, 10.8); ABI 2 refused it (8)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_rekey(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_rekey, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, list of (leaf u32, x-wing public, certificate).
/// out: list of rebuild seal items, one per member of the page, for the keeper's newest rebuild
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_rebuild_seals(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_rebuild_seals, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, term key seed, join u32 (1: a public tree takes
/// the leaf here), leaf u32, request, period u32, display epoch u32, role u32, term u32, issued u64, name
/// (up to 64 B), avatar seed, head pos, head id, mention seed, list of state items, list of post keys.
/// The request's signatures are checked; for a rollover, its RK against the old certificate and the old
/// pseudonym being live stay the caller's (10.3). out: keeper blob, enc, ciphertext, certificate
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_join_packet(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_join_packet, inp, len, out, out_len) }
}

/// in: chain seed, salt, first owner key, k u32. out: owner seed s_k, owner key O_k, post-quantum seed q_k
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_owner_key(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::owner_key, inp, len, out, out_len) }
}

/// in: chain seed, salt, first owner key, 64 post-quantum key hashes (2,048 B). out: chain heads c_1 to c_65
/// (32 B each)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_owner_chain(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::owner_chain, inp, len, out, out_len) }
}

/// in: cid, n u32, time u64, revealed owner key, pq hash, next commitment, base pos, base id, predecessor,
/// new owner key, new chain head, new salt. out: transfer body, its entry id
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_transfer_prepare(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::transfer_prepare, inp, len, out, out_len) }
}

/// the new owner's pin. in: cid, n u32, transfer time u64, transfer body, new owner seed, term u32, time
/// u64, epoch, period u32, keeper admin, term key, relay write key, silence minutes u32, step minutes u32,
/// vote wait seconds u32, voters (32 B each). out: pin entry (wire)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_transfer_pin(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::transfer_pin, inp, len, out, out_len) }
}

/// the old owner's signature. in: cid, n u32, time u64, transfer body, owner seed s_n, pin entry (wire).
/// out: transfer entry (wire), carrying the pin
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_transfer_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::transfer_sign, inp, len, out, out_len) }
}

/// the successor's recovery file check. in: chain seed, 64 post-quantum key hashes, transfer body. out:
/// nothing
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_transfer_check_file(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(owner::transfer_check_file, inp, len, out, out_len) }
}

/// in: cid, floor u32, ban record (empty for none), now u64, P u32 (0 with history on), in force u32 (1: the
/// state view's term key is this keeper's), own head u32 (1: the newest entry held is in this term), since
/// u64 (when the term began here), start period u32, last heartbeat time? u64, last daily digest start? u64,
/// last running digest end? u64, ban since? u64 (when the named set last stopped being empty; empty after a
/// restart), removal since? u64 (the oldest leave or removal not yet rekeyed), members u32, ban window
/// setting? u32, batch setting? u32, then optionally repair period u32 (the newest repair this keeper signed
/// in its term; left out or 0 for none: later entries are stamped no lower, 5.6). The "last" times are of objects stored to publish. out: wait u32 (1:
/// the clock is below the floor, sign nothing before wake), period u32 and time u64 to sign at, heartbeat
/// u32, daily digest start? u64, running digest end? u64, list u32, rekey u32, wake u64, named lines (32 B
/// each)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_due(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_due, inp, len, out, out_len) }
}

/// in: cid, floor u32 (the stored one, 0 for a new term key), ban record, period u32. Step one of every
/// signature by the term key (5.6): a period below the floor gives 20. out: the floor given u32, the floor
/// to store u32. Store it where the floor is still the one given, in the same transaction as what the call
/// before it changed, then make the signing call with the stored floor. A crash before that call leaves the
/// floor raised with nothing signed at it, which is safe
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_prepare(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_prepare, inp, len, out, out_len) }
}

/// in: cid, floor u32 (as stored after ktk_keeper_prepare), ban record, term key seed, head pos, head id, ER
/// epoch, ER period u32, time u64, KCV (16). Signs only at the stored floor: an ER period below it gives
/// 20, above it 92 (its prepare was not stored). The library cannot see the store: the floor passed is the
/// app's word that it was stored. out: heartbeat (211 B)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_heartbeat(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_heartbeat, inp, len, out, out_len) }
}

/// in: cid, floor u32, ban record, request, signer public key. The request's signature is checked under the
/// key; its role at "made at" is the caller's. A lift of a line not banned gives 6. out: the ban record to
/// store (the one given when the action is no ban or lift), named lines (32 B each). The ban counts once
/// that record is stored, in the transaction that marks the request applied
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_apply(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_apply, inp, len, out, out_len) }
}

/// in: cid, floor u32, ban record, the lines the stored rekey shut out (32 B each: the lines given to
/// ktk_keeper_removal, not the named set read again, so a ban applied since stays named). Call it only once
/// that rekey is stored (AO-4). out: the ban record to store, lines still named (32 B each). A crash before
/// that record is stored names the lines again, and ktk_keeper_removal finds them gone
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_rekeyed(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_rekeyed, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, ban record, list of (line head (32), then its leaf
/// u32 from the roster, or nothing once a stored rekey removed it), one per named line. out: the leaves the
/// next rekey removes (u32 LE each, ascending), the lines already shut out (32 B each) by a rekey whose
/// ktk_keeper_rekeyed a crash lost. Once the rekey is stored, or at once when no leaf is left, every line
/// given goes to ktk_keeper_rekeyed. A list that is not the named set, or gives two lines one leaf, gives 6
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_removal(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(tree::keeper_removal, inp, len, out, out_len) }
}

/// in: cid, ban record (empty for none), door request (without padding, as ktk_door_open gives it). out:
/// nothing. A join whose pseudonym key is a line head in the ban set (kind 1 or 2) gives 6 (Amendment 44):
/// call it for every join, public and ask to join alike, and again at an approval. Joins only: a rollover
/// gives 93 here whatever the record holds. Check a rollover with ktk_door_rollover_check: its ban is by line
/// head, and old Mc must be live (10.3)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_door_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_door_check, inp, len, out, out_len) }
}

/// in: cid, ban record (empty for none), door request (a rollover, without padding), line head (32, the
/// roster's line for old Mc), live key (32, that line's live key on the resolved chain: a rollover applied
/// only in a voided branch does not move it), leaf out u32 (why the line's leaf is out of the tree: 0 it is
/// in, 1 a removal, a leave or a dispute's removed keys, 2 a ban's rekey, lifted or not, 3 the restate of a
/// voided rollover alone; a line also out for a removal or a ban passes 1 or 2, never 3). out: nothing. 6 when old Mc is not the live key, the line head or old Mc is in the ban
/// set (kind 1 or 2), the live key is in the removed set (codes 1 and 2), the request is a join, or the code
/// is unknown. Code 3 puts nothing in the removed set (Amendment 43): an innocent voided rollover sent again
/// is taken, a banned line's refused (10.3)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_door_rollover_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::door_rollover_check, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, the entry that applied a request the door already took (its continuity
/// entry for a rollover, its requests entry for a join) as (pos, id), 46 B, or empty while none is stored.
/// out: again u32: 1 when that entry is off the resolved chain (ktk_store_on_chain 3), so the same request
/// bytes are taken once more (FK-5, Amendment 43); 0 drops them (none stored yet, on the chain, or not
/// proven off). Store the new applying entry in the same transaction as the take: a replay is then dropped
/// until a later term voids that entry too. Run the door checks again on every take
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_door_again(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(chain::door_again, inp, len, out, out_len) }
}

/// in: cid, floor u32, ban record, dispute plaintext (10.7), term key (32, of the term the dispute's
/// certificate names), applied rollover (kind 2: the rollover the continuity entry carries; empty for kind
/// 1). The dispute is checked as 10.7 says (both claims, their signatures, the certificate under the term
/// key, claim A against the applied rollover); one that fails gives its code and changes nothing. out: the
/// ban record to store, named lines (32 B each). The line goes into the ban set as kind 2 (a ban of it
/// becomes kind 2) and is named for the next rekey; the record counts once stored, in the transaction that
/// writes the dispute entry
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_dispute(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_dispute, inp, len, out, out_len) }
}

/// in: cid, dispute plaintext (10.7, from an opened dispute entry), term key (32, of the term the
/// certificate names), applied rollover (kind 2: the one the held continuity entry carries; empty for kind
/// 1). out: kind u32, line head, claimed key, removed keys (32 B each). A dispute that fails a check gives
/// its code; a member skips it and moves on. A valid one: the line is frozen (kind 2, replacing a ban of it)
/// and the removed keys go into the removed set, from the next entry on
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_dispute_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::dispute_check, inp, len, out, out_len) }
}

/// in: cid, ban record (empty for none), the signer's line head (32, from the roster). out: nothing. A line
/// frozen by a dispute (kind 2) gives 6: its keys are refused as post and request signers from the entry
/// after the dispute on (10.7). A kind 1 ban is not refused here
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_signer_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keeper::keeper_signer_check, inp, len, out, out_len) }
}

/// in: cid, signer seed (the acting admin's key, or the member's pseudonym for a leave), made at (head pos,
/// head id), time u64, action code u32, action body (7.1). The action body is parsed by its code's rules
/// before anything is signed; the request id is drawn here. out: request, request id (16)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_request_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::request_sign, inp, len, out, out_len) }
}

/// in: cid, old pseudonym seed, rollover seed RK, new mention commitment, last head pos, last head id, time
/// u64. The new pseudonym, the next RK, the x-wing key and the reply secret are drawn here. out: request,
/// request hash, new pseudonym seed, new rollover seed, x-wing seed, reply secret (as ktk_join_request;
/// ktk_door_seal takes the request)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_rollover_request(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::rollover_request, inp, len, out, out_len) }
}

/// in: nothing. out: term key seed, term key. Made on the device that will hold the term and kept there
/// (AO-3); the public key goes into a proposal or to the owner for an owner start
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_term_key_new(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::term_key_new, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, signer seed (the owner key of the head's rotations, or the keeper admin key
/// of the term in force; 16 otherwise), time u64. Reports the head's (rotations, term) (6.6). out: keeper
/// lost report (119 B)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_lost_report_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::lost_report_sign, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, owner seed (the newest count's owner key, 16 otherwise), keeper admin key,
/// term key (from ktk_term_key_new on the keeper's device), relay write key, pinned step? (empty when the
/// line holds one version at the count), silence minutes u32, step minutes u32, vote wait seconds u32, voters
/// (32 B each). Base: the resolved head; term: one above it; time: now, stamped as 5.6 with history off;
/// period: the base's. Handed out only when the store takes it as the new term's start. out: owner start
/// (wire). One start per term: the app keeps it at (cid, term)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_term_start_owner(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::term_start_owner, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, candidate admin seed, term key seed (from ktk_term_key_new, the key the
/// votes name), relay write key, reason u32 (1 to 4), list of votes (208 B each), trigger kind u32 (0 none, 1
/// hand-off, 2 keeper lost report), trigger bytes (the 64 B hand-off signature or the 119 B report). Every
/// vote must be for this start (24) and is indexed into the parent owner start's voter list. Handed out only
/// when the store takes it as the new term's start (FK-0; 24 below a strict majority, 25 a missing or wrong
/// trigger). out: quorum start (wire). One start per term: the app keeps it at (cid, term)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_term_start_quorum(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::term_start_quorum, inp, len, out, out_len) }
}

/// in: cid, descriptor. Every length, signature and chain rule of 11.2 is checked. out: sequence u64, genesis
/// id, community type u32, history u32, period u32, owner steps carried u32, term rotations u32, term u32,
/// term key, keeper admin key, list of door keys (day u32 LE, then the 1,216 B public key), read-auth public
/// keys (64), rounded member count u32, door difficulty alone u32, beside a token u32, door rate u32, minimum
/// protocol u32, entitlement
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_descriptor_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(desc::descriptor_check, inp, len, out, out_len) }
}

/// in: cid, offered descriptor, held descriptor (empty for none). Both are checked as ktk_descriptor_check.
/// out: newer u32 (1: keep the offered one), dispute count? u32 (the owner count where the two lines split
/// with a transfer there: neither is newer, and the two steps there are an owner dispute to hold as evidence,
/// 4.3, 11.2)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_descriptor_newer(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(desc::descriptor_newer, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, term key seed (the term in force's, 16 otherwise), sequence u64 (1 in a new
/// term, then one above the last this term signed), list of 3 door key items (yesterday, today, tomorrow:
/// ktk_door_key's third field), read-auth public keys (64: current, then previous), member count u32 (rounded
/// here), door difficulty alone u32, beside a token u32, door rate u32, minimum protocol u32, entitlement (up
/// to 512 B). The genesis, every owner step the line holds and the start chain come from the store. Handed
/// out only when it checks as a reader checks it. out: descriptor. The app keeps it at (cid, term, sequence)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_descriptor_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(desc::descriptor_sign, inp, len, out, out_len) }
}

/// in: cid, community type u32 (2 public, 3 official; 1 gives 6), history u32, keeper blob, term key seed,
/// reader key L (32, from setting 0x0107), head pos, head id (the newest entry the store holds), time u64, P
/// u32 (0 with history on), capsule sequence u32 (1 in a new term, then one above the last stored), name (up
/// to 64 B), about (up to 512 B), avatar? (64), list of rooms (slot u8 then the 90 B slot value), list of
/// issuers (rotations u16 BE, term u32 BE, term key: 38 B, ascending, the head's term among them under this
/// key), list of post keys (room u8, post id 16, key 32; history off only). The keys are the keeper's newest
/// epoch at ER, ER period 0 with history on and floor(time / P) with history off; the salt is drawn here.
/// out: capsule (4,455 B), ER epoch, ER period u32. Store it before publishing and republish the same bytes
/// after a crash (AO-4)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_capsule_seal(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(capsule::capsule_seal, inp, len, out, out_len) }
}

/// in: cid, descriptor (checked as ktk_descriptor_check), reader key L (32, from the link), capsule. The
/// signer must be the term key of the descriptor's start at the capsule head's (rotations, term) (16), then
/// the signature (14), KR from L and the plaintext (28), its counts, issuer order, text and padding, and the
/// history fields against the genesis (10.8). out: head pos, head id, ER epoch, ER period u32, sequence u32,
/// time u64, content key, read-auth seed, history secret (zero with history off), name (64), about (512),
/// avatar (64), list of rooms (91 B), list of issuers (38 B), list of post keys (49 B)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_capsule_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(capsule::capsule_open, inp, len, out, out_len) }
}

/// in: cid, digest header (428 B, the prefix of top part 0), term key (of the start at the header's
/// (rotations, term), from the state view or the descriptor). The window rules of 9.1 and 9.4, the signer and
/// the signature are checked. out: type u32 (1 daily, 2 running), rotations u32, term u32, start epoch, start
/// period u32, end epoch, end period u32, start time u64, end time u64, end head pos, end head id, parts
/// root, list u32, depth u32, list length u32, digest id. The keeper builds digests with ktk_keeper_digest, a
/// member catches up with ktk_member_digest
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_digest_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(digest::digest_check, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, voter seed, candidate admin key, new term key, base id (the proposal's),
/// reason u32 (1 silence, 2 fork evidence, 3 keeper lost, 4 hand-off). The base must be the resolved head
/// (TK-5: insert what the candidate's base rests on first; 18 otherwise, 6 at or past fork evidence in the
/// newest term); the term is one above the head's, at the head's rotations; the voter and the candidate are
/// in the voter set in force (6.2), 16 otherwise. out: vote (208 B). One vote per term (TK-4): the app keeps
/// it at (cid, term) in ktk_out and sends that again, never calls twice for a term
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_vote_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::vote_sign, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64, term key seed (the term in force's, 16 otherwise), candidate admin key, new
/// term key, base id. The base must be the resolved head (18 otherwise), the old term its term (6.5). out:
/// hand-off signature (64 B; the trailer value is kind 1 then these bytes). One per base: the app keeps it
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_hand_off_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(sign::hand_off_sign, inp, len, out, out_len) }
}

/// in: content key (CK at ER), cid, stream id (16), ER epoch, ER period u32, pseudonym seed (the
/// certificate's Mc, 16 otherwise), certificate (294), full certificate u32 (1: carry it, 0: carry its hash
/// H(LBL("certificate hash") || certificate)), mention public key? (1,216 B; checked against the
/// certificate's commitment), counter u64, head prefix (16), time u64, body (up to 65,535 B), notice key
/// seed? (official communities: the second signature, last). The post id is drawn here; the whole post is one
/// size class (8.7), zero padding inside the AEAD between body and signature. out: post, post id, post key,
/// key commitment
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_post_seal(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(post::post_seal, inp, len, out, out_len) }
}

/// in: key kind u32 (1 content key at the post's ER, 2 post key from a mention wrap or a key list), key, cid,
/// stream id (16), post, certificate? (the one a hash-only post names, as held; 29 when it is needed and not
/// given or does not match), list of issuers (rotations u16 BE, term u32 BE, term key: 38 B each; the
/// certificate's term and issuer kid must match one, 16 otherwise), notice key? (32). Commitment first (28),
/// then the AEAD, flags (5), padding (27), the certificate under its issuer and the pseudonym's signature
/// (14). out: flags u32, post id, ER epoch, ER period u32, certificate (294), mention public key?, counter
/// u64, head prefix, time u64, body, notice u32 (0 none, 1 checked, 2 present but no notice key given)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_post_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(post::post_open, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, period u32 (the window's start period: the clock's
/// period now, at or after the newest rekey's). The digest window starts at the newest rekey's epoch at that
/// period (29 before the first keying, 20 when a rekey came after it) and replaces a window the blob held. out:
/// keeper blob (version 2: every keeper call takes it and keeps the window going, a rekey and a public join
/// note what the digests need). Call it once on a keeper without a window (a version 1 blob: after the first
/// keying, a takeover or a restore), right after the day's daily digest time; no digest is built before it
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_window_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::keeper_window_open, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob (with a window, 29 otherwise), floor u32 (as
/// ktk_keeper_first_keying), term key seed, type u32 (1 daily, 2 running), end time u64 (daily: 00:00 UTC of
/// the next day; running: a whole hour of the day), end head pos, end head id (the newest entry held; for a
/// daily digest the checkpoint written for it), period u32 (the build period, the floor), newest checkpoint id
/// at or below the end head (zero for none). Salt, X_W and the empty seats' keys are drawn inside; history off
/// with a daily digest or a running one ending at 3, 6, ... 21 UTC carries the cover and the missed-epoch list
/// (9.4), unless the window holds more rekeys than the list does. out: keeper blob (after a daily digest the
/// next window starts at its end; a running digest leaves it as it was), digest header (428 B), digest id,
/// list of parts (whole signed parts in the order of 8.4, top part 0 first). Store the blob and the digest
/// before publishing (AO-4)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_digest(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::keeper_digest, inp, len, out, out_len) }
}

/// in: cid, history u32, member blob, term key (of the digest's (rotations, term), from the state view), top
/// part 0 (whole, it carries the header), list of the other parts fetched (whole: the member's wrap bucket, the
/// top and its own bucket of the cover, every list part), the end epoch's rekey entry (wire; empty when the
/// end epoch is the blob's), that entry's term key? Every part is checked under the term key and the parts
/// root. A digest whose end head is before the blob's entry is 19; a member removed in the window opens
/// nothing (29); the new root must match the KCV (34). out: member blob (at the end ER, renumbered to the
/// digest's depth), list status u32 (0 the digest has no list, 1 opened, 2 not present throughout the window
/// or no list parts given: replay the window's rekeys for the posts of its epochs), list of missed epochs
/// (68 B each: epoch id, period u32 big endian, root; keep them as a blob and open with ktk_missed_keys).
/// Apply the digests of a gap oldest first, and each daily digest while online too: the list opens from the
/// start root the blob kept (a daily digest keeps its end ER's root, the next window's start, until the next
/// daily; member blob version 2, history off only; member_apply and member_advance carry it, a rebuild drops
/// it) or from a path still at the
/// start epoch at or below the start period. An end period more than 32,768 periods past the blob's is 20
/// before any key work: step with ktk_member_advance first, no further than the start period
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_member_digest(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::member_digest, inp, len, out, out_len) }
}

/// in: cid, history u32, missed epoch (68 B from ktk_member_digest), period u32 (at or after its own, 20
/// otherwise), list of room ids (16 B). out: content key, log key, mention seed, list of room keys, as
/// ktk_epoch_keys for that epoch at that period
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_missed_keys(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::missed_keys, inp, len, out, out_len) }
}

/// in: checkpoint plaintext (from ktk_entry_open), the checkpoint entry's time u64, the state after the
/// previous checkpoint as four lists of items (9.2: roles 65 B, settings, bans 33 B, timeouts 40 B, each
/// ascending, all empty before the first checkpoint). The delta is applied (role 0, an empty value, a lift,
/// an end time 0 take an item out; timeouts that end by the time go) and the four roots must match: 6
/// otherwise, then replay the window; an incomplete delta is 29 (replay). out: previous checkpoint id, depth
/// u32, the state after it as the four lists
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_checkpoint_read(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::checkpoint_read, inp, len, out, out_len) }
}

/// in: cid, floor u32 (as stored), term key seed (the one that signed the entry, 16 otherwise), rekey entry
/// (wire), type u32 (1 wrap parts, 6 rebuild seals), list: for 1 every part of the rekey as
/// ktk_keeper_rekey or ktk_keeper_first_keying gave it (bucket u32, index u32, count u32, items; any order),
/// for 6 a page of seal items as ktk_keeper_rebuild_seals gave them (a kind 3 rekey only). Call it once the
/// rekey and its parts are stored. Wrap parts must give back the entry's part count, wrap count and parts
/// root (6 otherwise); a repair gives 6 (no ffi call makes one). An entry period above the floor gives 92;
/// below it is fine, the part carries no period of its own. Same input, same bytes. out: list of whole parts
/// (8.4): type 1 in the order of 8.4, top part 0 first with the leaf list; type 6 one per seal, window end =
/// its leaf, in the order given
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_parts_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(parts::parts_sign, inp, len, out, out_len) }
}

/// in: cid, term key (32, the public key the member checks the rekey entry under, as for ktk_member_apply),
/// rekey entry (wire), leaf u32 (the member's leaf in the tree the rekey makes), list of whole parts (8.4) of
/// that rekey as relays gave them, at most 256. Each part is checked as 8.4 says against the entry: its
/// signature under the term key, cid (12), object = the entry's id (6), item sizes and padding, and its place
/// in the leaf list of top part 0 under the parts root. Only the parts the member needs: type 1 of the top
/// bucket and of its own bucket, type 7 of a repair, and the type 6 seal whose window end is its leaf for a
/// rebuild; anything else gives 6. A part sent twice with the same bytes counts once; two different parts at one
/// (type, bucket, index) give 8. Every part the leaf list names in the top bucket and its own bucket, and for a
/// rebuild its seal, must be there: 1 when one is missing (fetch it again, from another relay), 29 for a
/// repair (a withheld part: fetch the leaf list's parts, from other relays too, and retry; never read it as a
/// removal). out: leaf list
/// (top part 0's), list of wrap parts (bucket u32, index u32, count u32, items; top bucket first) as
/// ktk_member_apply and ktk_member_rebuilt take them, voided epoch link items (empty but for a repair with
/// history on), seal item (empty but for a rebuild)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_part_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(parts::part_open, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, floor u32 (as ktk_keeper_first_keying), term key
/// seed, pos, prev (the newest entry held: the checkpoint is the last entry before a daily digest), time u64,
/// period u32 (the floor: the daily digest's build period), previous checkpoint id (the newest in this chain,
/// zero for the first), the state at the previous checkpoint as four lists (as ktk_checkpoint_read gives
/// them; empty before the first), the state after prev as four lists (roles 65 B, settings, bans 33 B,
/// timeouts 40 B, each ascending), list of removed keys (32 B, ascending). The epoch is the keeper's newest
/// rekey's (29 before the first keying), the depth its tree's; prev equal to the previous checkpoint is 6
/// (nothing written since: no checkpoint). The delta is the net change (role 0, an empty value, a lift as ban
/// kind 0, an end time 0 for a timeout ended early); one the delta cannot say (a frozen line unfrozen, a line
/// frozen and banned or lifted in one window) or the sealed body cannot hold is left out, complete 0, and
/// members replay that window. Sealed under the log key of (epoch, period), salt drawn inside. out: entry
/// (wire), entry id, complete u32, the state to keep for the next checkpoint as four lists (timeouts that end
/// by the time left out). Store the entry, the state and the floor before publishing (AO-4); the daily
/// digest then takes this entry as its end head and its id as the newest checkpoint, at the same period
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_checkpoint(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(catchup::keeper_checkpoint, inp, len, out, out_len) }
}

/// in: cid, role seed (the admin key the roles log names for this device), seat u32 (1, the admin seat: the
/// only one, moderators sit on no channel), channel key (32, X25519: the device's signal identity and wrap
/// key for this community), made u64, bundle (the device's signal card, 1 to 8,192 B, opaque here). The card
/// is signed under "admin channel card" (7.1a); a seat other than 1 or an empty bundle gives 6, a longer
/// bundle 3, a channel key not canonical or of small order 15. Same input, same bytes. out: card (172 B plus
/// the bundle), card hash (what the grant carries, 7.1 action 1)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_card_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(card::card_sign, inp, len, out, out_len) }
}

/// in: cid, role key (32: the target of the grant in force), grant card hash (32: what that grant carries,
/// never zero), card. Fields are read in order, each checked where it is read (7.1a): version 4, seat 6,
/// bundle length 3 or 6, a field cut short 1, bytes after the signature 2; then cid 12, role key not the one
/// given 16, role key at issue 15, channel key 15, signature 14, then the grant 21: the grant must carry this
/// card's hash.
/// The bundle is not read: the app checks that its signal identity is the channel key. out: seat u32, channel
/// key, made u64, bundle, card hash
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_card_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(card::card_check, inp, len, out, out_len) }
}

/// in: cid, door public key (1,216: the door key of the day from the descriptor), day u32, gate kind u32 (1 work,
/// 2 token), gate bytes (17 or 354), request (7.1, signed by the moderator's own role key, 179 to 796 B). One try
/// of the moderator route (7.1a): door request type 3 with a fresh reply key and reply secret, sealed to the door
/// key like a join and zero-padded to a 3,584 B door content (relay kind 4316). A request for another cid gives
/// 12, one over 796 B 3 (a ban, lift or remove of 20 or more: split it), one under 179 B 6. out: door content,
/// request hash, reply seed, reply secret, reply tag (16, the answer's `r` tag), door key id. Keep the seed and
/// secret with the request until it ends; each try calls again for a new key and secret
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_mod_request(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(modroute::mod_request, inp, len, out, out_len) }
}

/// in: cid, door seed (of the day the content names), door content. The keeper's side of a moderator request
/// (7.1a): call it when ktk_door_open gives 10 (door request type 3). Another door request type gives 6, a
/// plaintext or request for another cid 12, a reply key not at issue 15. The actor's signature is not checked
/// here: ktk_mod_answer checks it with the key the signer kid names. out: plaintext (without padding), request
/// hash, request (7.1), signer kid, request id, action u32, day u32, reply tag, gate kind u32, gate bytes
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_mod_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(modroute::mod_open, inp, len, out, out_len) }
}

/// in: cid, term seed (the current term's), actor key (32, the role key the signer kid names), plaintext (from
/// ktk_mod_open), verdict u32 (1 applied, 2 refused), reason u32 (0 with applied; 1 no permission, 2 rank, 3
/// nothing to act on, 4 not valid, 5 too old with refused; else 6), head pos (14), head id (applied: the
/// requests entry that carries it; refused: the keeper's head at the check), time u64. The moderator answer
/// (7.1a, 209 B) signed under "moderator answer" and sealed to the try's reply key, padded to 2,048 B. A request
/// whose signature does not verify under the actor key gets no answer (16 or 14). out: sealed answer (2,048, the
/// door answer's content, relay kind 4317), reply tag (its `r` tag)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_mod_answer(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(modroute::mod_answer, inp, len, out, out_len) }
}

/// in: cid, reply seed, reply secret, request (7.1, as sent), term key (32, of a start held at the head's
/// rotations and term), sealed answer. The moderator's side (7.1a): another length than 2,048 B or padding that
/// is not zero gives 27, an answer for another request hash or request id 6, a verdict or reason out of rule 6,
/// a signer kid that is not this term key 16, a bad signature 14. "applied" counts once the request id is seen
/// in a requests entry at or below the head. out: verdict u32, reason u32, head pos (14), head id, time u64,
/// request id, request hash
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_mod_answer_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(modroute::mod_answer_open, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, floor u32 (as stored after ktk_keeper_prepare), ban
/// record (the one stored with this entry: as ktk_keeper_apply or ktk_keeper_dispute gave it), term key seed,
/// store blob (the keeper's own, which holds every entry it signed before publishing it), entry type u32 (4
/// requests, 6 continuity, 7 dispute; another gives 6), pos, prev, time u64, period u32, plaintext, term key
/// (32, of the term the dispute's certificate names; empty but for 7), applied rollover (7 kind 2: the one
/// the continuity entry carries; empty otherwise). Signs only at the stored floor (20 below, 92 above), at
/// seq 1 and up (17), and only where the store holds nothing this term key signed at pos or later in its
/// term (94: a second signature forks the chain; publish the stored entry). prev must be held at seq - 1
/// (18), the term start at seq 0 must name this key (16), the keeper's newest epoch must be the one in force
/// after prev (19), and the period must be that of the time (the genesis P, 0 with history on) and not below
/// prev's (20): with history off stamp time = max(clock, P x start period, P x repair period) as
/// ktk_keeper_due gives it (5.6). The plaintext, at most 32,736 B (3), is checked by its type: requests 7.2
/// (1 to 64 by the 7.1 rules, this cid, no request id twice; a line whose last ban or lift here is a ban is
/// in the ban record, one lifted is not, else 6); continuity 10.3 (1,705 B, version 1, a rollover for this
/// cid with its three signatures; the door checks old Mc); dispute 10.7 as ktk_keeper_dispute (claim keys
/// at issue 15) and its line frozen in the record (6). Sealed under the log key of (newest epoch, period),
/// salt drawn inside. out: entry (wire), entry id. Store the entry, the record and the floor before
/// publishing (AO-4)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_entry(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(entries::keeper_entry, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, store blob (the keeper's own, holding the void),
/// now u64. Where ktk_keeper_repair signs after a void (8.2, 5.6, Amendment 41): the keeper's rekeys from its
/// newest epoch back to the resolved one are walked through the store (29 when one is not held, 19 when the
/// walk never meets the resolved epoch, 3 past 64 voided rekeys), and the period is the highest of the
/// clock's, the resolved head's and that of every rekey off the resolved path the store holds (the walk's
/// and any other branch members may have applied) whose time is within D of now. out: period u32,
/// time u64, pos (14, the head's next), prev (the resolved head), epoch (the resolved one), voided rekeys
/// u32 (0 when the tree is still on the resolved chain). Store the period as the floor, then call
/// ktk_keeper_repair
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_repair_stamp(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(repair::keeper_repair_stamp, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob (its tree may be a voided branch's), store blob,
/// now u64, floor u32 (as stored after ktk_keeper_repair_stamp), term key seed (the key in force, else 16),
/// display epoch u32, read auth (32, ignored as in ktk_keeper_first_keying), ban record (empty for none),
/// lines the resolved chain keeps (each 68 B: line head, live key, leaf u32), shut out (32 B keys,
/// concatenated: the removed set, the restate's shut out keys, every voided rollover's old key). The
/// keeper's fallback after a void (8.2, 7.4): a rebuild (kind 3) of a tree at the blob's depth that holds
/// only the lines' leaves, resting on the resolved epoch after the resolved head, stamped as
/// ktk_keeper_repair_stamp (signed at the floor: 92 below the stamp's period). Every key is fresh: a removed
/// line, a voided newcomer and a voided rollover's old leaf hold nothing that opens it. A line whose head is
/// in the ban set or named there, or whose head or live key is shut out, gives 6, as does a leaf twice; no
/// lines gives 6. With history on its link carries the resolved epoch's keys, opened back through the voided
/// rekeys' links. The digest window is dropped (open a new one after it). Handed out only when the store
/// takes it as the new head (19 if not). out: as ktk_keeper_rekey; then seal to each kept line with
/// ktk_keeper_rebuild_seals (certificates of this term, as ktk_keeper_certificates issues them)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_repair(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(repair::keeper_repair, inp, len, out, out_len) }
}

/// in: cid, continuity plaintext (1,705 B), old certificate (294 B), term key (32, of the term the
/// certificate names). A member's check of another member's continuity entry (10.3): version 1, a rollover
/// for this cid with its three signatures, the certificate for this cid and old Mc under that term key, RK
/// opening its rollover commitment; any failure gives 6. That old Mc is a live line is the caller's roster
/// check. out: old Mc, Mc', new rollover commitment, new mention commitment
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_continuity_check(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(repair::continuity_check, inp, len, out, out_len) }
}

/// in: cid, store blob (the keeper's own, as after ktk_keeper_repair), now u64, floor u32 (as stored), term
/// key seed (the key in force, else 16), issued u64, period u32, ban record (empty for none), shut out (32 B
/// keys, concatenated, as ktk_keeper_repair takes them), list of lines (at most 1,024), each: line head (32),
/// the line's prior certificate (294, of any term whose start is on the resolved chain), role u32, name (up to
/// 64 B), avatar seed (16). Issues each line a certificate (10.4) under the term key in force, in the term of
/// the start in force: Mc, mention commitment and rollover commitment are the prior certificate's (it must
/// verify under the term key of its own term, 16 if none on the resolved chain), role, name and avatar seed
/// the caller's, issued time the one given. The period must be the issued time's (genesis P; 0 with history
/// on), not below the resolved head's (20) and equal to the floor (20 below it, 92 above: store the higher
/// floor first), as for the keeper's entries (5.6). A line whose head is banned, frozen or named in the ban
/// record, or whose head or live key (the prior Mc) is shut out, gives 6, as do a live key twice, a role code
/// not in 1.4, a frozen or disputed chain and no term start in force. The X-Wing key is not in a certificate:
/// it goes to ktk_keeper_rebuild_seals beside the certificate. out: list of certificates (294 each), in input
/// order
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_certificates(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(certissue::keeper_certificates, inp, len, out, out_len) }
}

/// in: first owner key seed (32, signs the genesis as O_0), chain seed S (32), genesis salt (16), community
/// type u32 (1 private tree, 2 public, 3 official), history u32 (0 off, 1 on), clock period P u32 (history off:
/// 300, 900 or 3,600; history on: 0; 20 otherwise), the 64 ML-DSA-65 public keys pk_1 to pk_64 (1,952 B each,
/// concatenated, 124,928 B), each from KeyGen_internal(q_k) with q_k as ktk_owner_key gives it. The library
/// hashes them to r_k, builds the owner chain to c_1 (4.2) and signs the genesis (4.1) with O_0; it cannot
/// check that a pk_k is the key of its q_k, and a wrong one is in the genesis for good. out: genesis entry
/// (wire, 350 B), cid, genesis entry id
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_genesis(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(create::genesis, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, clock period P u32 (as in the genesis: 0 with history
/// on, 20 otherwise), the keeper's newest rekey entry (wire, as ktk_keeper_first_keying, ktk_keeper_rekey or
/// ktk_keeper_repair gave it; 29 when its id is not the blob's newest epoch), day u32 (UTC day number). The
/// mention seed M_d of 8.8 for a join packet built on day d while the keeper holds no member path: the
/// rekey's own ER when it is a rebuild (kind 3, also the first keying) made on day d, the ER in force at
/// 00:00:00 UTC of day d when the rekey was made before that day; 29 when that ER is older than the newest
/// rekey (a path, grow or repair rekey made on day d, or a day before the rekey's). out: mention seed, epoch
/// id, period u32 of the ER it is from
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_keeper_mention_seed(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(create::keeper_mention_seed, inp, len, out, out_len) }
}

/// in: cid, offered descriptor, held descriptor (empty for none), now u64 (the caller's corrected clock, unix
/// seconds). Both are checked as ktk_descriptor_check. ktk_descriptor_newer at a clock (5.6): an offered one
/// whose time (the newest owner step or start header it carries) is more than D = 3 h after now is held:
/// neither judged nor taken, even with nothing held; keep it and offer it again once the clock is within D.
/// out: newer u32 (1: keep the offered one), dispute count? u32 (as ktk_descriptor_newer), held u32 (1: the
/// offered one is held)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_descriptor_newer_at(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(newest::descriptor_newer_at, inp, len, out, out_len) }
}

/// in: cid, kept descriptor (the one the app acts on, checked as ktk_descriptor_check; empty for none), now
/// u64 (corrected clock, unix seconds), list of offered descriptors (up to 1,024, as relays serve them). From
/// the kept one, the newest by the spec order (11.2) among the offered ones not held (5.6), step by step along
/// the line; the kept one stays on a tie or an owner dispute. Offered ones that do not check or are another
/// community's are counted, not refused. The pick does not depend on the list's order. out: pick? u32 (the
/// index of the offered one now current; empty: the kept one stays), dispute count? u32 (the lowest owner
/// count where an offered one splits from the current one with a transfer there, 4.3), held u32 (offered ones
/// more than D ahead: keep them, offer them again later), bad u32
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_descriptor_current(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(newest::descriptor_current, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64 (corrected clock, unix seconds), kept heartbeat (the newest the app keeps;
/// empty for none), list of offered heartbeats (up to 1,024). A heartbeat counts when it is this cid's, under
/// the start in force (its head at the start's rotations and term, TK-8) and signed by its term key, keeper
/// admin key or a voter in the set (11.1); one whose time (with history off the start of its ER's period too,
/// whichever is later) is more than D = 3 h after now is held (5.6). The newest offered one not held replaces
/// the kept one only when later; of two at one time the smaller bytes win, whatever the order. No start in
/// force: 29. out: pick? u32 (index of the offered one now newest; empty: the kept one stays), kept u32 (1:
/// the kept one still counts), held u32, bad u32, time? u64 (of the newest that counts)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_heartbeat_newest(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(newest::heartbeat_newest, inp, len, out, out_len) }
}

/// in: cid, store blob, now u64 (corrected clock, unix seconds), kept running digest header (428 B, empty
/// for none), list of offered headers (428 B each, from the prefix of top part 0; up to 1,024). A header counts when it is
/// this cid's, running (a daily one is counted bad) and signed by the term key of the start at its
/// (rotations, term) on the resolved chain (9.1); one whose window end (with history off the start of its
/// end ER's period too, whichever is later) is more than D = 3 h after now is held (5.6). The latest window
/// end not held replaces the kept one only when later; of two with one end the smaller bytes win. out: pick?
/// u32, kept u32, held u32, bad u32, window end? u64 (of the newest that counts)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_digest_newest(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(newest::digest_newest, inp, len, out, out_len) }
}

/// in: cid, read-auth seed (32, as the member path, a join packet, a digest or a reader capsule holds it).
/// The read-auth key pair of 8.5: sk = HKDF(seed, salt = cid, LBL("read-auth key") || u8 i), the first i
/// with 0 < sk < n (the secp256k1 order). out: sk (32: answers a relay's NIP-42 challenge as a BIP-340 key),
/// x-only public key (32: the one the rekey carries at 8.1 offset 60)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_read_auth_key(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(keys::read_auth_key, inp, len, out, out_len) }
}

/// in: chain seed S (32), genesis salt (16), first owner key O_0 (32). The owner chain's ML-DSA-65 keys from
/// S alone (4.2): q_k as ktk_owner_key gives it, pk_k = KeyGen_internal(q_k) (FIPS 204 alg. 6), k = 1 to 64;
/// no signing key leaves the call. out: pk_1 to pk_64 (1,952 B each, concatenated, 124,928 B: ktk_genesis's
/// last field as it is), r_1 to r_64 (32 B each, H(LBL("owner pq") || pk_k): the hashes ktk_owner_chain
/// takes)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_owner_pq_keys(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(create::owner_pq_keys, inp, len, out, out_len) }
}

/// in: cid, door public key (1,216: the door key of the day from the descriptor), day u32, gate kind u32 (1 work,
/// 2 token), gate bytes (17 or 354), holder seed (32, the role key that holds bit 10 "view admin log"), time u64
/// (the holder's clock), cursor u64 (0 from the newest entry), filter u32 (0 all, 1 about the filter key, 2 done
/// by the filter key), filter key (32, zero with filter 0, not zero with 1 and 2), from u64, to u64 (0 no bound;
/// both set, from at or below to). One try of an admin log page request (7.1a point 10): door request type 4,
/// 1,435 B, with a fresh reply key, reply secret and request id under the holder's signature ("admin log
/// request"), sealed to the door key like a join and zero-padded to a 3,584 B door content (relay kind 4316). A
/// filter or bound out of rule gives 6. out: door content, request (1,435), request hash, request id, reply seed,
/// reply secret, reply tag (16, the page's `r` tag), door key id. Keep the seed and request until the page comes
/// or an hour passes; each try calls again
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_log_request(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(adminlog::log_request, inp, len, out, out_len) }
}

/// in: cid, door seed (of the day the content names), door content. The keeper's side of an admin log page
/// request (7.1a point 10): call it when ktk_door_open gives 10 (door request type 4). Another door request type
/// gives 6, a cut request 1, a non-zero byte after it 27, a plaintext for another cid 12, a reply key not at issue
/// 15, a filter or bound out of rule 6. The holder's signature is not checked here: ktk_log_page checks it with the
/// key the holder kid names (a role key, the owner key, a code 5 key, or a roster key when the everyone role
/// holds bit 10); a kid that names none gets no answer. out: request (1,435), request hash, holder kid, request
/// id, time u64, cursor u64, filter u32, filter key, from u64, to u64, day u32, reply tag, gate kind u32, gate
/// bytes
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_log_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(adminlog::log_open, inp, len, out, out_len) }
}

/// in: cid, term seed (the current term's), holder key (32, the key the holder kid names), request (1,435, from
/// ktk_log_open), now u64 (the keeper's clock), may read u32 (1 when the key holds bit 10 at the keeper's current
/// roles, the owner key and code 5 always; 0 otherwise; else 6), seen ids (16 B each: the request ids answered in
/// the last 4 hours), head pos (14), head id (the keeper's head as it reads the log), log entries (a list, each as
/// 7.1a point 10 c, any order; entries above the cursor or outside the filter may be left out). The keeper's
/// checks in the order of 7.1a point 10 b: a kid that is not this key 16 or a bad signature 14 (no answer); time
/// more than 3 h ahead refused reason 4, older than 1 h refused reason 5; a seen id 6 (no answer); may read 0
/// refused reason 1; else a page: newest first, entries at or below a non-zero cursor that match the filter and
/// bounds, at most 8 and 692 B. Entries carry no reason yet (one with a reason gives 6); a seq twice gives 8. The
/// rate per holder kid stays the caller's. Signed by the term key ("admin log page"), sealed to the try's reply
/// key, padded to 2,048 B, with the keeper's clock. out: verdict u32 (1 page, 2 refused), reason u32 (0, 1, 4 or
/// 5), sealed page (2,048, the door answer's content, relay kind 4317), reply tag (its `r` tag), count u32, next
/// cursor u64 (0 none)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_log_page(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(adminlog::log_page, inp, len, out, out_len) }
}

/// in: cid, reply seed, request (1,435, as sent), term key (32, of a start held at the head's rotations and
/// term), sealed page. The holder's side (7.1a point 10): another length than 2,048 B or padding that is not
/// zero gives 27, a page for another request hash or request id 6, a verdict or reason out of rule 6, more than 8
/// entries or 692 B 3, an entry out of rule 6, 3 or 7, seq not falling or above the cursor 8, an entry outside
/// the filter or bounds 6, a signer kid that is not this term key 16, a bad signature 14. A new term in the head:
/// start again from cursor 0. out: verdict u32, reason u32, head pos (14), head id, time u64 (the keeper's
/// clock), next cursor u64, entries (a list, each as 7.1a point 10 c, newest first)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_log_page_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(adminlog::log_page_open, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob, rekey entry (wire: the keeper's newest, as
/// ktk_keeper_first_keying or ktk_keeper_rekey just gave it). The keeper's record of that rekey for late member
/// keys (spec 18 O-5 f): call it after every keying while the move's late set is not empty and keep the records in
/// keeper-local storage only (no backup, no device move, never on the admin channel or a second keeper device).
/// Drop them all when the late set is empty, at the first keying's time + 14 days, or at any term start. An entry
/// that is not the blob's newest gives 19, a root that does not match its KCV 34. out: record (131 B: kind u8, pos
/// (14), time u64, signer kid (8), replaced epoch id, epoch id, period u32, root; integers big endian)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_late_root(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(latelist::late_root, inp, len, out, out_len) }
}

/// in: cid, community type u32, history u32, keeper blob (after the late join's own path rekey),
/// term key seed, leaf u32 (the late member's), request (its join request), period u32 (its join packet's), now u64
/// (the keeper's clock), list of records (ktk_late_root, from the first keying to the join's own rekey, in chain
/// order). The `tl` of spec 18 O-5 d for one late member; whether it is in the late set (C1) is the caller's. Any
/// refusal means a normal join (from the join on): history on 30, a rollover or a bad request 6 or 14, more than 900
/// listed 3, no first keying first 6, a record not replacing the one before 18, another (rotations, term) 6 or term
/// key 16, a last record that is not the blob's newest 19 or not a path rekey 6, now at or past the first keying's
/// time + 14 days or a period below the join's 20, a leaf that is not a member 29, a node that still holds a listed
/// root KTK_ERR_LIVE_ROOT (fail closed). out: list of pieces (1 to 6, 12,288 B each but the last): send each as a
/// photo slice over the pairwise session only, never through the door; a resend of the same request sends the same
/// bytes. LT binds the packet's ER, so a call after another rekey seals under another key; still keep the pieces
/// and resend those
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_late_list(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(latelist::late_list, inp, len, out, out_len) }
}

/// in: cid, history u32, x-wing seed, request, enc, ciphertext (the late member's own join packet,
/// as for ktk_join_packet_open), term key (the packet's), list of pieces (in order), list of rekey entries (wire,
/// from the first keying to the one that made the packet's epoch, in chain order). The member's checks of spec 18
/// O-5 e; any refusal drops the whole list and the member keeps its normal join: pieces out of shape 6 or 3, a rekey
/// entry not signed by the term key 16 or 14, a list signature 14, another cid 12, ER or request 6, a length that is
/// not one class or padding not zero 27, an open that fails 28, count 0 6 or above 900 3, entries that are not the
/// chain from the first keying up to the packet's epoch 6, 18 or 19, a root not matching its header's KCV 34. out:
/// list of entries (68 B each: epoch id, period u32 big endian, root; open each with ktk_missed_keys). Keep them out
/// of every backup; drop each once that epoch's posts are fetched and opened, or at the first keying + 14 days.
/// Keep the seed, enc and ciphertext of the join packet until the list is read or given up
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_late_open(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(latelist::late_open, inp, len, out, out_len) }
}

/// in: cid, reply secret (32, the try's: a join's or rollover's from ktk_join_request or ktk_rollover_request,
/// a moderator's from ktk_mod_request, a log try's from ktk_log_request). The door answer's `r` tag (10.2, 3
/// `reply`): the first 16 B of H(LBL("reply") || cid || reply secret), one rule for every door request type. Ask
/// the door stream (relay kind 4317) for this tag only. A cid or secret of another length gives 90. out: reply tag (16)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_reply_tag(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(door::reply_tag, inp, len, out, out_len) }
}

/// in: owner seed s_r (the seed of O(r), the owner key of the newest owner step the app has seen in a published
/// descriptor), label u32 (1 discover listing, 2 discover withdraw), msg (34 to 65,536 B: cid, count r u16 big
/// endian, then the object's own bytes). Signs `Sign(O(r), label, msg)` under SIG-1 (spec 11.4); any other label
/// gives 6, a msg over 65,536 B 3, one under 34 B 1. The library does not read the cid or the count: sign at count
/// r only once a descriptor carries step r. Same input, same bytes. out: signature (64)
///
#[doc = doc_call!()]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ktk_outside_sign(
    inp: *const u8,
    len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller's contract is call's
    unsafe { call(outside::outside_sign, inp, len, out, out_len) }
}
