//! late member keys of a moved group (spec 18 O-5, Kryfo profile): the `tl` object a keeper sends a member
//! that was left out of the first keying, beside its unchanged join packet (10.5). it holds the root of every
//! epoch from the first keying to the one before the packet's ER, sealed under LT and signed by the term key,
//! and goes over the pairwise session in 12,288 B pieces. who is late (the late set, C1), when the keeper
//! drops its roots (C7) and when the member drops what it read (C9) are the caller's; the roots are kept
//! only as the records here, keeper-local.

use crate::codec::{Put, Reader, size_class};
use crate::entry::{Entry, types};
use crate::epoch::{Key, MAX_TICKS, kcv_matches, tick_n};
use crate::error::{Error, Result};
use crate::label::hkdf;
use crate::missed::ListEntry;
use crate::rekey::{KIND_PATH, KIND_REBUILD, RekeyHeader};
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::tree::{History, KeeperTree};
use crate::types::{Cid, Er, Id, Kid, Pos};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const VERSION: u8 = 1;
/// epoch id, period u32, root (the 9.4 list entry form)
pub const ENTRY_LEN: usize = 68;
/// a hard cap: a list that needs more is not sent
pub const MAX_ENTRIES: usize = 900;
/// version, cid, ER, request hash, ciphertext length
pub const HEAD_LEN: usize = 1 + 32 + Er::LEN + 32 + 4;
const TAG_LEN: usize = 16;
const SIG_LEN: usize = 64;
/// head, tag and signature: 185 B
pub const OVERHEAD: usize = HEAD_LEN + TAG_LEN + SIG_LEN;
/// the largest object: the 64 KB class (8.7)
pub const MAX_LEN: usize = 65_536;
/// one piece on the pairwise wire, the size of a photo slice
pub const PIECE_LEN: usize = 12_288;
pub const MAX_PIECES: usize = MAX_LEN.div_ceil(PIECE_LEN);
/// cut + 14 days: no list after it (the first keying's entry time stands for the cut, so it ends early, never late)
pub const KEEP_SECS: u64 = 14 * 86_400;

const _: () = assert!(OVERHEAD == 185);
const _: () = assert!(MAX_PIECES == 6);
const _: () = assert!(OVERHEAD + 2 + ENTRY_LEN * MAX_ENTRIES <= MAX_LEN);

/// LT = HKDF(ikm = the joiner's leaf key at the packet's ER and period, salt = cid, LBL("late list") || ER ||
/// request hash). ER binds the list's last epoch: a path rekey after the join leaves the leaf key as it is, so
/// without it a second build in the period would seal another plaintext under the same key. the first epoch
/// needs no field: each rekey's id commits to the epoch it replaces (5.1), so ER fixes the whole chain back to
/// the first keying, and equal inputs give equal bytes
pub fn late_key(leaf_key: &Key, cid: &Cid, er: &Er, request_hash: &Id) -> Zeroizing<Key> {
    let mut e = Vec::with_capacity(Er::LEN);
    er.put(&mut e);
    Zeroizing::new(hkdf(leaf_key, cid, "late list", &[&e, request_hash]))
}

fn aad(cid: &Cid, er: &Er, request_hash: &Id) -> Vec<u8> {
    let mut a = Vec::with_capacity(32 + Er::LEN + 32);
    a.put(cid);
    er.put(&mut a);
    a.put(request_hash);
    a
}

/// the whole object over a plaintext as given (count, entries and padding already in it), so a refusal can
/// be made with a valid seal and signature. build is the keeper's
pub fn seal(
    cid: &Cid,
    er: &Er,
    request_hash: &Id,
    plaintext: &[u8],
    leaf_key: &Key,
    term: &Keypair,
) -> Result<Vec<u8>> {
    if OVERHEAD + plaintext.len() > MAX_LEN {
        return Err(Error::Cap);
    }
    let lt = late_key(leaf_key, cid, er, request_hash);
    let ct = crate::entry::aead_seal(&lt, plaintext, &aad(cid, er, request_hash));
    let mut v = Vec::with_capacity(HEAD_LEN + ct.len() + SIG_LEN);
    v.put_u8(VERSION);
    v.put(cid);
    er.put(&mut v);
    v.put(request_hash);
    v.put_u32(ct.len() as u32);
    v.put(&ct);
    let s = term.sign("late list sig", &v);
    v.put(&s);
    Ok(v)
}

/// the plaintext of n entries: count u16, entries, zero padding to the smallest class that holds the object
pub fn plaintext(entries: &[ListEntry]) -> Result<Zeroizing<Vec<u8>>> {
    let n = entries.len();
    if n == 0 {
        return Err(Error::Value);
    }
    if n > MAX_ENTRIES {
        return Err(Error::Cap);
    }
    let class = class_for(n);
    let mut pt = Zeroizing::new(Vec::with_capacity(class - OVERHEAD));
    pt.put_u16(n as u16);
    for e in entries {
        pt.put(&e.epoch);
        pt.put_u32(e.period);
        pt.put(&*e.root);
    }
    pt.resize(class - OVERHEAD, 0);
    Ok(pt)
}

/// the 8.7 class of a list of n entries
pub fn class_for(n: usize) -> usize {
    size_class(OVERHEAD + 2 + ENTRY_LEN * n).expect("900 entries fit 64 KB")
}

/// the `tl` of these entries for one late join
pub fn build(
    cid: &Cid,
    er: &Er,
    request_hash: &Id,
    entries: &[ListEntry],
    leaf_key: &Key,
    term: &Keypair,
) -> Result<Vec<u8>> {
    let pt = plaintext(entries)?;
    seal(cid, er, request_hash, &pt, leaf_key, term)
}

/// what the keeper keeps of one rekey it wrote while the late set is not empty (O-5 f): keeper-local only,
/// in no backup, no device move, never on the admin channel, never on a second keeper device
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub kind: u8,
    pub pos: Pos,
    pub time: u64,
    pub signer: Kid,
    /// the epoch the rekey replaced (zero for the first keying)
    pub replaces: Id,
    /// the rekey's own epoch, its header period and its root at that period
    pub entry: ListEntry,
}

impl core::fmt::Debug for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Record")
            .field("kind", &self.kind)
            .field("pos", &self.pos)
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

impl Record {
    pub const LEN: usize = 1 + Pos::LEN + 8 + 8 + 32 + ENTRY_LEN;

    /// the record of a rekey entry the keeper wrote, with the root it holds at the entry's period; the root
    /// must match the header's KCV
    pub fn of(cid: &Cid, wire: &Entry, root: &Key) -> Result<Record> {
        let p = &wire.header.prefix;
        if &p.cid != cid {
            return Err(Error::Cid);
        }
        if wire.etype() != types::REKEY {
            return Err(Error::Value);
        }
        let h = RekeyHeader::parse(&wire.body)?;
        if !kcv_matches(root, cid, p.period, &h.kcv) {
            return Err(Error::Kcv);
        }
        Ok(Record {
            kind: h.kind,
            pos: p.pos,
            time: p.time,
            signer: p.signer,
            replaces: p.epoch,
            entry: ListEntry {
                epoch: wire.id(),
                period: p.period,
                root: Zeroizing::new(*root),
            },
        })
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(Self::LEN));
        v.put_u8(self.kind);
        self.pos.put(&mut v);
        v.put_u64(self.time);
        v.put(&self.signer);
        v.put(&self.replaces);
        v.put(&self.entry.epoch);
        v.put_u32(self.entry.period);
        v.put(&*self.entry.root);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Record> {
        if b.len() != Self::LEN {
            return Err(Error::Value);
        }
        let mut r = Reader::new(b);
        let rec = Record {
            kind: r.u8()?,
            pos: Pos::read(&mut r)?,
            time: r.u64()?,
            signer: r.array()?,
            replaces: r.array()?,
            entry: ListEntry {
                epoch: r.array()?,
                period: r.u32()?,
                root: Zeroizing::new(r.array()?),
            },
        };
        r.finish()?;
        Ok(rec)
    }
}

/// what the keeper's list takes besides the records
pub struct KeeperInput<'a> {
    /// the tree after the late join's own path rekey
    pub tree: &'a KeeperTree,
    /// the keeper's newest epoch: the join's own, the packet's ER epoch
    pub newest: &'a Id,
    pub term: &'a Keypair,
    pub leaf: u32,
    pub request_hash: &'a Id,
    /// the join packet's period
    pub period: u32,
    /// the keeper's clock
    pub now: u64,
}

/// the keeper's side (O-5 b to d): records holds one record per rekey from the first keying to the late
/// join's own path rekey, in chain order. refused, so the join stays a normal one: history on (30), more than
/// 900 listed (3), fewer than two records or a first record that is not the first keying (6), a record that
/// does not replace the one before it (18), records of more than one (rotations, term) (6) or signed by
/// another key (16), a last record that is not the newest epoch (19) or not a path rekey (6), now at or past
/// the first keying's time + 14 days or a period below a record's (20), a leaf that is not a member (29), and
/// any node that still holds a listed root (6, fail closed; the ffi gives it its own code)
pub fn keeper_list(x: &KeeperInput, records: &[Record]) -> Result<Vec<u8>> {
    keeper_checks(x, records)?;
    if live_root(x.tree, &records[..records.len() - 1], x.period)? {
        return Err(Error::Value);
    }
    keeper_build(x, records)
}

/// every keeper check of keeper_list but the fail-closed one, in its order
pub fn keeper_checks(x: &KeeperInput, records: &[Record]) -> Result<()> {
    let t = x.tree;
    if t.history() != History::Off {
        return Err(Error::Unsupported);
    }
    if records.len() > MAX_ENTRIES + 1 {
        return Err(Error::Cap);
    }
    let (first, last) = match records {
        [f, .., l] => (f, l),
        _ => return Err(Error::Value),
    };
    if first.kind != KIND_REBUILD || first.replaces != [0u8; 32] {
        return Err(Error::Value);
    }
    for w in records.windows(2) {
        if w[1].replaces != w[0].entry.epoch {
            return Err(Error::Prev);
        }
        if w[1].entry.period < w[0].entry.period {
            return Err(Error::Period);
        }
    }
    if records
        .iter()
        .any(|r| (r.pos.rotations, r.pos.term) != (first.pos.rotations, first.pos.term))
    {
        return Err(Error::Value);
    }
    if records.iter().any(|r| r.signer != x.term.kid()) {
        return Err(Error::Signer);
    }
    if &last.entry.epoch != x.newest {
        return Err(Error::Epoch);
    }
    if last.kind != KIND_PATH {
        return Err(Error::Value);
    }
    if x.now >= first.time.saturating_add(KEEP_SECS) || x.period < last.entry.period {
        return Err(Error::Period);
    }
    if !t.is_member(x.leaf) {
        return Err(Error::NotHeld);
    }
    Ok(())
}

/// the `tl` once keeper_checks and the fail-closed check have passed
pub fn keeper_build(x: &KeeperInput, records: &[Record]) -> Result<Vec<u8>> {
    let t = x.tree;
    let listed = records.split_last().ok_or(Error::Value)?.1;
    let leaf_key = t.key_at(t.capacity() + x.leaf, x.period)?;
    let entries: Vec<ListEntry> = listed.iter().map(|r| r.entry.clone()).collect();
    let er = Er {
        epoch: *x.newest,
        period: x.period,
    };
    build(t.cid(), &er, x.request_hash, &entries, &leaf_key, x.term)
}

/// C2: no node of the tree holds a listed root. every held key and every listed root are taken to period p and
/// compared; a match is the left edge after a grow with no path through it since (8.9, 8.2), wherever it is
pub fn no_live_root(t: &KeeperTree, listed: &[Record], p: u32) -> Result<()> {
    if live_root(t, listed, p)? {
        return Err(Error::Value);
    }
    Ok(())
}

/// whether a node of the tree holds a listed root at period p (the check of no_live_root)
pub fn live_root(t: &KeeperTree, listed: &[Record], p: u32) -> Result<bool> {
    let cap = t.capacity();
    let mut held: Vec<Zeroizing<Key>> = Vec::with_capacity(2 * cap as usize);
    for v in 1..2 * cap {
        if v >= cap && !t.is_member(v - cap) {
            continue;
        }
        held.push(t.key_at(v, p)?);
    }
    held.sort_unstable_by(|a, b| a.as_slice().cmp(b.as_slice()));
    for r in listed {
        let n = p.checked_sub(r.entry.period).ok_or(Error::Period)?;
        if n > MAX_TICKS {
            return Err(Error::Period);
        }
        let k = tick_n(t.cid(), &r.entry.root, n)?;
        if held.binary_search_by(|h| h.as_slice().cmp(k.as_slice())).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// a rekey header on the chain as the member checks a list against it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderRef {
    pub id: Id,
    pub replaces: Id,
    pub kind: u8,
    pub period: u32,
    pub kcv: [u8; 16],
}

impl HeaderRef {
    /// a rekey entry (wire) checked under the term key of the join packet: one term holds every listed
    /// epoch, since the late set ends at any term start
    pub fn checked(cid: &Cid, term: &PublicKey, wire: &[u8]) -> Result<HeaderRef> {
        let e = Entry::parse(wire)?;
        let p = &e.header.prefix;
        if &p.cid != cid {
            return Err(Error::Cid);
        }
        e.verify_sig(term)?;
        if e.etype() != types::REKEY {
            return Err(Error::Value);
        }
        let h = RekeyHeader::parse(&e.body)?;
        Ok(HeaderRef {
            id: e.id(),
            replaces: p.epoch,
            kind: h.kind,
            period: p.period,
            kcv: h.kcv,
        })
    }
}

/// the parsed object before the signature is checked
struct Parsed<'a> {
    cid: Cid,
    er: Er,
    request_hash: Id,
    ct: &'a [u8],
    signed: &'a [u8],
    sig: Sig,
}

fn parse(b: &[u8]) -> Result<Parsed<'_>> {
    if b.len() > MAX_LEN {
        return Err(Error::Cap);
    }
    let mut r = Reader::new(b);
    if r.u8()? != VERSION {
        return Err(Error::Version);
    }
    let cid = r.array()?;
    let er = Er::read(&mut r)?;
    let request_hash = r.array()?;
    let c = r.len_u32(MAX_LEN)?;
    let ct = r.bytes(c)?;
    let n = r.offset();
    let sig = r.array()?;
    r.finish()?;
    if size_class(b.len()) != Some(b.len()) || c < TAG_LEN + 2 {
        return Err(Error::Padding);
    }
    Ok(Parsed {
        cid,
        er,
        request_hash,
        ct,
        signed: &b[..n],
        sig,
    })
}

/// what the member holds from its own join: its packet's ER, its request's hash, its leaf key at that ER
pub struct MemberInput<'a> {
    pub cid: &'a Cid,
    pub er: &'a Er,
    pub request_hash: &'a Id,
    pub leaf_key: &'a Key,
    /// the term key that signed the join packet
    pub term: &'a PublicKey,
}

/// the member's checks (O-5 e) in the spec's order; any failure drops the whole list and the member keeps
/// its normal join. headers: the rekey headers from the first keying to the one that made the packet's epoch,
/// in chain order, each checked under the term key (HeaderRef::checked). refused: a bad signature (14); a list
/// for another cid (12), ER or request (6); a length that is not one class (27); an open that fails (28);
/// count 0 (6) or above 900 (3); a class that is not the smallest for the count or padding not zero (27);
/// headers that are not count + 1 or do not start at the first keying (6), do not follow each other (18) or
/// do not end at the packet's epoch (19); an entry whose epoch or period is not its header's (6) or whose
/// root does not match the header's KCV (34)
pub fn open(x: &MemberInput, tl: &[u8], headers: &[HeaderRef]) -> Result<Vec<ListEntry>> {
    let p = parse(tl)?;
    sig::verify(x.term, "late list sig", p.signed, &p.sig)?;
    if &p.cid != x.cid {
        return Err(Error::Cid);
    }
    if &p.er != x.er || &p.request_hash != x.request_hash {
        return Err(Error::Value);
    }
    let lt = late_key(x.leaf_key, x.cid, x.er, x.request_hash);
    let pt = crate::entry::aead_open(&lt, p.ct, &aad(x.cid, x.er, x.request_hash))?;
    let mut r = Reader::new(&pt);
    let n = r.u16()? as usize;
    if n == 0 {
        return Err(Error::Value);
    }
    if n > MAX_ENTRIES {
        return Err(Error::Cap);
    }
    let body = r.bytes(ENTRY_LEN * n)?;
    if class_for(n) != tl.len() {
        return Err(Error::Padding);
    }
    if r.bytes(r.remaining())?.iter().any(|&b| b != 0) {
        return Err(Error::Padding);
    }
    if headers.len() != n + 1 {
        return Err(Error::Value);
    }
    if headers[0].kind != KIND_REBUILD || headers[0].replaces != [0u8; 32] {
        return Err(Error::Value);
    }
    if headers.windows(2).any(|w| w[1].replaces != w[0].id) {
        return Err(Error::Prev);
    }
    if headers[n].id != x.er.epoch {
        return Err(Error::Epoch);
    }
    let mut out = Vec::with_capacity(n);
    let mut e = Reader::new(body);
    for h in &headers[..n] {
        let entry = ListEntry {
            epoch: e.array()?,
            period: e.u32()?,
            root: Zeroizing::new(e.array()?),
        };
        if entry.epoch != h.id || entry.period != h.period {
            return Err(Error::Value);
        }
        if !kcv_matches(&entry.root, x.cid, entry.period, &h.kcv) {
            return Err(Error::Kcv);
        }
        out.push(entry);
    }
    Ok(out)
}

/// the finished `tl` cut into pieces of 12,288 B, the last one shorter when the class is not a multiple
/// (the 64 KB class: five of 12,288 and one of 4,096). each piece goes as a photo slice does; the app's
/// frame carries the order
pub fn cut(tl: &[u8]) -> Result<Vec<&[u8]>> {
    if tl.is_empty() {
        return Err(Error::Value);
    }
    if tl.len() > MAX_LEN {
        return Err(Error::Cap);
    }
    Ok(tl.chunks(PIECE_LEN).collect())
}

/// the pieces in order back into one `tl`: 1 to 6 pieces, all but the last 12,288 B, the last 1 to 12,288 B,
/// at most 64 KB in all. a missing piece: ask again with the same `tj` or keep the normal join
pub fn join(pieces: &[&[u8]]) -> Result<Vec<u8>> {
    let (last, full) = pieces.split_last().ok_or(Error::Value)?;
    if pieces.len() > MAX_PIECES {
        return Err(Error::Cap);
    }
    if full.iter().any(|p| p.len() != PIECE_LEN) || last.is_empty() || last.len() > PIECE_LEN {
        return Err(Error::Value);
    }
    let n = PIECE_LEN * full.len() + last.len();
    if n > MAX_LEN {
        return Err(Error::Cap);
    }
    let mut v = Vec::with_capacity(n);
    for p in pieces {
        v.put(p);
    }
    Ok(v)
}
