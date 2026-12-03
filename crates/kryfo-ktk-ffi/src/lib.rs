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

mod capsule;
mod catchup;
mod chain;
mod desc;
mod digest;
mod door;
mod keeper;
mod keys;
mod owner;
mod parts;
mod post;
mod rand;
mod sign;
mod tree;
mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_abi3;
#[cfg(test)]
mod tests_catchup;
#[cfg(test)]
mod tests_fuzz;
#[cfg(test)]
mod tests_keeper;
#[cfg(test)]
mod tests_partopen;
#[cfg(test)]
mod tests_parts;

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
/// display epoch u32, read-auth public, floor u32 (as stored after ktk_keeper_prepare for that period). A
/// period below the floor gives 20, above it 92. out: keeper blob, then the rekey (see ktk_keeper_rekey)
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
/// setting? u32, batch setting? u32. The "last" times are of objects stored to publish. out: wait u32 (1:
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
