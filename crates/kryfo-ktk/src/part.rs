//! the part envelope (8.4), its size classes (8.7), the leaf list of top part 0, and the checks a member or
//! relay makes on a part without opening anything. the relay checker's parts.go and objects.go are the
//! other implementation of these checks: the order and the codes match it.

use crate::codec::{Put, Reader, size_class};
use crate::digest::{DIGEST_DAILY, DigestHeader, HEADER_LEN as DIGEST_LEN};
use crate::epoch::VOIDED_LEN;
use crate::error::{Error, Result};
use crate::label::h;
use crate::rekey::{KIND_REBUILD, KIND_REPAIR, RekeyHeader};
use crate::sig::{self, Keypair, PublicKey};
use crate::types::{Cid, Id};
use crate::wrap::{self, PART_CAP, PART_HEAD, PART_SIG, REPAIR_WRAP_LEN, RepairWrap, WRAP_LEN};
use alloc::vec::Vec;

pub const VERSION: u8 = 1;

pub const TYPE_REKEY: u8 = 1;
pub const TYPE_DAILY: u8 = 2;
pub const TYPE_RUNNING: u8 = 3;
pub const TYPE_MISSED: u8 = 4;
pub const TYPE_COVER: u8 = 5;
pub const TYPE_SEAL: u8 = 6;
pub const TYPE_LINKS: u8 = 7;

pub const BUCKET_TOP: u8 = wrap::TOP;
pub const BUCKET_LIST: u8 = 0xFD;
pub const BUCKET_SEAL: u8 = 0xFE;

/// one leaf list item: part type, bucket, index, leaf hash
pub const LEAF_ITEM: usize = 35;
/// a rebuild seal item (10.6): leaf u32, enc, ciphertext
pub const SEAL_ITEM: usize = 4 + 1_120 + 342;
/// voided epoch link items in the one type 7 part (8.4, the repair limit)
pub const LINKS_MAX: usize = 64;
/// list entries in one missed-epoch list part, and list parts in one digest (9.4)
pub const LIST_PART_MAX: u32 = 961;
pub const LIST_PARTS: u32 = 16;
/// list entry: epoch id, period u32, root
pub const LIST_ENTRY: usize = 68;
/// list part item before its entries: entry count u16 and the tag
pub const LIST_FIXED: usize = 2 + 16;

/// the group of a part type under a parts root (8.4): wraps, voided epoch links, cover wraps, the list.
/// rebuild seals are under no root
fn group(t: u8) -> Option<u8> {
    match t {
        TYPE_REKEY | TYPE_DAILY | TYPE_RUNNING => Some(0),
        TYPE_LINKS => Some(1),
        TYPE_COVER => Some(2),
        TYPE_MISSED => Some(3),
        _ => None,
    }
}

/// a part envelope as read: the items are not split here, their size comes from the part type
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub ptype: u8,
    pub cid: Cid,
    pub object: Id,
    pub window_end: u64,
    pub bucket: u8,
    pub index: u8,
    pub count: u8,
    pub item_count: u16,
    pub prefix: Vec<u8>,
    /// items and padding
    pub rest: Vec<u8>,
    pub sig: [u8; 64],
    /// the whole envelope as it came
    pub raw: Vec<u8>,
}

/// the bucket each part type may take, and the fixed fields of types 6 and 7 (8.3, 8.4, 10.6)
fn bucket_ok(t: u8, bucket: u8, index: u8, count: u8, items: u16) -> bool {
    match t {
        TYPE_MISSED => bucket == BUCKET_LIST,
        TYPE_SEAL => bucket == BUCKET_SEAL && index == 0 && count == 1 && items == 1,
        TYPE_LINKS => bucket == BUCKET_TOP && index == 0 && count == 1,
        _ => bucket <= 63 || bucket == BUCKET_TOP,
    }
}

/// top part 0: the part of the first group at bucket 0xFF, index 0, the only one with a prefix
fn top0(t: u8, bucket: u8, index: u8) -> bool {
    bucket == BUCKET_TOP && index == 0 && group(t) == Some(0)
}

impl Part {
    /// the envelope (8.4): one size class of at most 64 KB, version 1, a known type, the bucket its type
    /// allows, index below count, a prefix only on top part 0, and a window end of 0 where the type has none
    pub fn parse(b: &[u8]) -> Result<Part> {
        if b.len() > PART_CAP {
            return Err(Error::Cap);
        }
        if b.len() < PART_HEAD + PART_SIG || size_class(b.len()) != Some(b.len()) {
            return Err(Error::Padding);
        }
        let body = &b[..b.len() - PART_SIG];
        let mut r = Reader::new(body);
        if r.u8()? != VERSION {
            return Err(Error::Version);
        }
        let ptype = r.u8()?;
        if !(TYPE_REKEY..=TYPE_LINKS).contains(&ptype) {
            return Err(Error::Value);
        }
        let cid = r.array()?;
        let object = r.array()?;
        let window_end = r.u64()?;
        let bucket = r.u8()?;
        let index = r.u8()?;
        let count = r.u8()?;
        let item_count = r.u16()?;
        if !bucket_ok(ptype, bucket, index, count, item_count) || count == 0 || index >= count {
            return Err(Error::Value);
        }
        // a rekey's wrap parts and its voided epoch links carry no window end (8.4)
        if (ptype == TYPE_REKEY || ptype == TYPE_LINKS) && window_end != 0 {
            return Err(Error::Value);
        }
        let m = usize::from(r.u16()?);
        let prefix = r.bytes(m)?.to_vec();
        if m > 0 && !top0(ptype, bucket, index) {
            return Err(Error::Value);
        }
        let rest = body[r.offset()..].to_vec();
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&b[b.len() - PART_SIG..]);
        Ok(Part {
            ptype,
            cid,
            object,
            window_end,
            bucket,
            index,
            count,
            item_count,
            prefix,
            rest,
            sig,
            raw: b.to_vec(),
        })
    }

    pub fn is_top0(&self) -> bool {
        top0(self.ptype, self.bucket, self.index)
    }

    /// the signature under the term key of the object's term
    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        sig::verify(
            term_key,
            "part",
            &self.raw[..self.raw.len() - PART_SIG],
            &self.sig,
        )
    }

    /// the item size of this part for a rekey of this kind or a digest: every wrap of a repair is kind 4
    /// (8.2), list part i holds 18 + 68 n_i bytes, n_i = min(961, L - 961 i), L the header's list length
    /// (9.4). a list part past the entries is refused; an empty list has one part of no entries
    pub fn item_size(&self, rekey_kind: u8, list_len: u32) -> Result<usize> {
        match self.ptype {
            TYPE_REKEY if rekey_kind == KIND_REPAIR => Ok(REPAIR_WRAP_LEN),
            TYPE_REKEY | TYPE_DAILY | TYPE_RUNNING | TYPE_COVER => Ok(WRAP_LEN),
            TYPE_SEAL => Ok(SEAL_ITEM),
            TYPE_LINKS => Ok(VOIDED_LEN),
            TYPE_MISSED => {
                let done = u32::from(self.index) * LIST_PART_MAX;
                if self.item_count != 1 || (done > 0 && list_len <= done) {
                    return Err(Error::Value);
                }
                let n = LIST_PART_MAX.min(list_len.saturating_sub(done)) as usize;
                Ok(LIST_FIXED + LIST_ENTRY * n)
            }
            _ => Err(Error::Value),
        }
    }

    /// the items at a fixed size; the padding after them is zero and the part is the smallest class that
    /// holds them (8.7)
    pub fn items(&self, n: usize) -> Result<Vec<&[u8]>> {
        let need = n * usize::from(self.item_count);
        if need > self.rest.len() {
            return Err(Error::Truncated);
        }
        if self.rest[need..].iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        let used = self.raw.len() - self.rest.len() + need;
        if size_class(used) != Some(self.raw.len()) {
            return Err(Error::Padding);
        }
        Ok(self.rest[..need]
            .chunks_exact(n.max(1))
            .take(self.item_count.into())
            .collect())
    }
}

/// what a keeper puts in one part before the envelope: its place under the root and its items
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    pub ptype: u8,
    pub bucket: u8,
    pub index: u8,
    pub count: u8,
    pub item_count: u16,
    pub items: Vec<u8>,
}

/// items of one part type, each item_len bytes and sorted by child, into parts: the top bucket first, then
/// buckets 0 to 63, each split where a part is full (keeper-local, members check the root only)
pub fn split(ptype: u8, items: &[&[u8]], item_len: usize) -> Result<Vec<Body>> {
    if item_len < 4 {
        return Err(Error::Value);
    }
    let per = (PART_CAP - PART_HEAD - PART_SIG) / item_len;
    let mut by: Vec<Vec<&[u8]>> = (0..65).map(|_| Vec::new()).collect();
    for it in items {
        if it.len() != item_len {
            return Err(Error::Value);
        }
        let child = u32::from_be_bytes([it[0], it[1], it[2], it[3]]);
        if child == 0 {
            return Err(Error::Value);
        }
        let b = wrap::bucket(child);
        by[if b == BUCKET_TOP { 0 } else { usize::from(b) + 1 }].push(it);
    }
    let mut out = Vec::new();
    for (slot, its) in by.iter().enumerate() {
        let n = its.len().div_ceil(per);
        if n > 255 {
            return Err(Error::Cap);
        }
        for (i, chunk) in its.chunks(per).enumerate() {
            out.push(Body {
                ptype,
                bucket: if slot == 0 { BUCKET_TOP } else { (slot - 1) as u8 },
                index: i as u8,
                count: n as u8,
                item_count: chunk.len() as u16,
                items: chunk.concat(),
            });
        }
    }
    Ok(out)
}

/// the parts of a rekey under its parts root: its wrap parts, and for a repair its kind 4 wraps and the
/// one type 7 part of voided epoch links (8.2, 8.4)
pub fn rekey_bodies(r: &crate::tree::Rekey) -> Result<Vec<Body>> {
    if r.kind != KIND_REPAIR {
        return Ok(r
            .parts
            .iter()
            .map(|p| Body {
                ptype: TYPE_REKEY,
                bucket: p.bucket,
                index: p.index,
                count: p.count,
                item_count: (p.items.len() / WRAP_LEN) as u16,
                items: p.items.clone(),
            })
            .collect());
    }
    repair_bodies(&r.repair_wraps, &r.voided)
}

/// a repair's parts: its kind 4 wraps, sorted by child, hint, then ciphertext (8.3), and the one type 7 part of
/// voided epoch links
pub fn repair_bodies(repair_wraps: &[RepairWrap], voided: &[[u8; VOIDED_LEN]]) -> Result<Vec<Body>> {
    let wraps: Vec<[u8; REPAIR_WRAP_LEN]> = repair_wraps.iter().map(|w| w.encode()).collect();
    let items: Vec<&[u8]> = wraps.iter().map(|w| w.as_slice()).collect();
    let mut out = split(TYPE_REKEY, &items, REPAIR_WRAP_LEN)?;
    if voided.len() > LINKS_MAX {
        return Err(Error::Cap);
    }
    if !voided.is_empty() {
        out.push(Body {
            ptype: TYPE_LINKS,
            bucket: BUCKET_TOP,
            index: 0,
            count: 1,
            item_count: voided.len() as u16,
            items: voided.concat(),
        });
    }
    Ok(out)
}

/// the RFC 6962 leaf hash of a part's items
pub fn leaf_hash(items: &[u8]) -> Id {
    h(&[&[0u8], items])
}

/// the RFC 6962 tree hash over leaf hashes
pub fn tree_of(hs: &[Id]) -> Id {
    match hs.len() {
        0 => h(&[]),
        1 => hs[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            h(&[&[1u8], &tree_of(&hs[..k]), &tree_of(&hs[k..])])
        }
    }
}

/// the parts root over parts in the order of 8.4
pub fn root_of(bodies: &[Body]) -> Id {
    let hs: Vec<Id> = bodies.iter().map(|b| leaf_hash(&b.items)).collect();
    tree_of(&hs)
}

/// one leaf list item
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafEntry {
    pub ptype: u8,
    pub bucket: u8,
    pub index: u8,
    pub hash: Id,
}

/// the order of 8.4: by group, then the top bucket first, the other buckets ascending, each by index
fn leaf_key(e: &LeafEntry) -> (u8, i16, u8) {
    let b = if e.bucket == BUCKET_TOP {
        -1
    } else {
        i16::from(e.bucket)
    };
    (group(e.ptype).unwrap_or(u8::MAX), b, e.index)
}

/// the leaf list top part 0 carries: one 35 B item per part when there are two or more, else nothing
pub fn leaf_list(bodies: &[Body]) -> Vec<u8> {
    let mut v = Vec::new();
    if bodies.len() < 2 {
        return v;
    }
    for b in bodies {
        v.put_u8(b.ptype);
        v.put_u8(b.bucket);
        v.put_u8(b.index);
        v.put(&leaf_hash(&b.items));
    }
    v
}

/// reads a leaf list and checks it against the parts root: two or more items in the order of 8.4, the
/// parts of one (type, bucket) at indexes 0 to count - 1, and a tree hash equal to the root. want is the
/// part count for a rekey, 0 where nothing fixes it (a digest)
pub fn parse_leaf_list(b: &[u8], root: &Id, want: usize) -> Result<Vec<LeafEntry>> {
    if !b.len().is_multiple_of(LEAF_ITEM) {
        return Err(Error::Value);
    }
    let n = b.len() / LEAF_ITEM;
    if n < 2 || (want > 0 && n != want) {
        return Err(Error::Value);
    }
    let mut out: Vec<LeafEntry> = Vec::with_capacity(n);
    for x in b.chunks_exact(LEAF_ITEM) {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&x[3..]);
        let e = LeafEntry {
            ptype: x[0],
            bucket: x[1],
            index: x[2],
            hash,
        };
        if group(e.ptype).is_none() {
            return Err(Error::Value);
        }
        match out.last() {
            Some(p) => {
                if leaf_key(p) >= leaf_key(&e) {
                    return Err(Error::Order);
                }
                // a new (type, bucket) starts at index 0, and one goes on without a gap
                let same = p.ptype == e.ptype && p.bucket == e.bucket;
                if (same && u16::from(e.index) != u16::from(p.index) + 1) || (!same && e.index != 0) {
                    return Err(Error::Order);
                }
            }
            None if e.index != 0 => return Err(Error::Order),
            None => {}
        }
        out.push(e);
    }
    let hs: Vec<Id> = out.iter().map(|e| e.hash).collect();
    if tree_of(&hs) != *root {
        return Err(Error::Value);
    }
    Ok(out)
}

/// what a part's object gives the checks
#[derive(Clone, Copy, Debug)]
pub struct Object {
    pub root: Id,
    /// the rekey's part count, 0 for a digest
    pub parts: usize,
    pub kind: u8,
    pub list_len: u32,
    pub end: u64,
    pub digest: bool,
    pub term_key: PublicKey,
}

/// what the caller holds for the checks: rekeys valid, kept or signed in their term, and term keys
pub trait Held {
    /// a held rekey by entry id: its header and the term key that signed it
    fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)>;
    /// the term key of (rotations, term) whose kid is signer, from a start on the chain (an earlier keeper's
    /// too) or kept, never from a refused or disputed one
    fn term_key(&self, rotations: u16, term: u32, signer: &[u8; 8]) -> Option<PublicKey>;
}

/// the object of a part: a held rekey for types 1, 6 and 7, the digest header top part 0 carries for
/// types 2 to 5
fn object(p: &Part, tp: Option<&Part>, cid: &Cid, held: &impl Held) -> Result<Object> {
    if matches!(p.ptype, TYPE_REKEY | TYPE_SEAL | TYPE_LINKS) {
        let (rh, term_key) = held.rekey(&p.object).ok_or(Error::NotHeld)?;
        if tp.is_some_and(|t| rh.part_count <= 1 && !t.prefix.is_empty()) {
            return Err(Error::Value);
        }
        return Ok(Object {
            root: rh.parts_root,
            parts: usize::from(rh.part_count),
            kind: rh.kind,
            list_len: 0,
            end: 0,
            digest: false,
            term_key,
        });
    }
    let tp = tp.ok_or(Error::NotHeld)?;
    if tp.prefix.len() < DIGEST_LEN {
        return Err(Error::Value);
    }
    let dh = DigestHeader::parse(&tp.prefix[..DIGEST_LEN])?;
    if dh.cid != *cid {
        return Err(Error::Cid);
    }
    // a digest's top part 0 is type 2 for a daily digest, 3 for a running one, never a rekey part
    let want = if dh.dtype == DIGEST_DAILY {
        TYPE_DAILY
    } else {
        TYPE_RUNNING
    };
    if dh.id() != p.object || tp.ptype != want {
        return Err(Error::Value);
    }
    let term_key = held
        .term_key(dh.rotations, dh.term, &dh.signer)
        .ok_or(Error::NotHeld)?;
    dh.verify(&term_key)?;
    if p.ptype == TYPE_MISSED && !dh.list {
        return Err(Error::Value);
    }
    Ok(Object {
        root: dh.parts_root,
        parts: 0,
        kind: 0,
        list_len: dh.list_len,
        end: dh.end_time,
        digest: true,
        term_key,
    })
}

/// a part as a member or relay checks it without opening anything (8.4): the envelope, an object held, the
/// signature under that term's key, the item sizes and zero padding, and, once top part 0 is held (top),
/// the part's entry in its leaf list. a digest part needs its top part 0, which carries the header. a
/// rebuild seal is for a kind 3 rekey and names in its window end the leaf its item starts with
pub fn check(b: &[u8], top: Option<&[u8]>, cid: &Cid, held: &impl Held) -> Result<Checked> {
    let p = Part::parse(b)?;
    if p.cid != *cid {
        return Err(Error::Cid);
    }
    let parsed;
    let tp = if p.is_top0() {
        Some(&p)
    } else if let Some(t) = top {
        parsed = Part::parse(t)?;
        if !parsed.is_top0() || parsed.object != p.object || parsed.cid != p.cid {
            return Err(Error::Value);
        }
        Some(&parsed)
    } else {
        None
    };
    let o = object(&p, tp, cid, held)?;
    p.verify(&o.term_key)?;
    // a top part 0 handed in beside the part is checked as itself: its list labels are signed only there
    if let Some(t) = tp.filter(|_| !p.is_top0()) {
        t.verify(&o.term_key)?;
    }
    if o.digest && p.window_end != o.end {
        return Err(Error::Value);
    }
    let n = p.item_size(o.kind, o.list_len)?;
    let items = p.items(n)?;
    if p.ptype == TYPE_SEAL {
        let leaf = items
            .first()
            .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]));
        if o.kind != KIND_REBUILD || leaf.map(u64::from) != Some(p.window_end) {
            return Err(Error::Value);
        }
        // not under the parts root (Amendment 9)
        return Ok(Checked::Full(p));
    }
    // voided epoch links come with a repair only, at most 64 (8.1, 8.4)
    if p.ptype == TYPE_LINKS && (o.kind != KIND_REPAIR || items.len() > LINKS_MAX) {
        return Err(Error::Value);
    }
    // the wrap parts of one object are of one type: a digest is daily or running
    if let Some(t) = tp {
        if group(p.ptype) == Some(0) && p.ptype != t.ptype {
            return Err(Error::Value);
        }
        check_leaf(&p, t, &o, &items.concat())?;
    }
    Ok(match tp {
        Some(_) => Checked::Full(p),
        None => Checked::Pending(p),
    })
}

/// a checked part
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    /// every check passed, the part's place under the parts root included (a rebuild seal is not under it)
    Full(Part),
    /// no top part 0 was given: the envelope, signature and item sizes are checked but not the part's place
    /// under the parts root. a relay may keep it (8.4), a member must not use it
    Pending(Part),
}

impl Checked {
    /// the part, only when it was checked in full
    pub fn full(self) -> Option<Part> {
        match self {
            Checked::Full(p) => Some(p),
            Checked::Pending(_) => None,
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self, Checked::Pending(_))
    }
}

/// top part 0's leaf list against the root, and the part's own entry in it
fn check_leaf(p: &Part, tp: &Part, o: &Object, items: &[u8]) -> Result<()> {
    let list = if o.digest {
        &tp.prefix[DIGEST_LEN..]
    } else {
        &tp.prefix[..]
    };
    if list.is_empty() {
        // one part: the root is its own leaf hash, and it is top part 0. a rekey counts it, a digest counts none
        let one = if o.digest { 0 } else { 1 };
        if o.parts != one || !p.is_top0() || leaf_hash(items) != o.root {
            return Err(Error::Value);
        }
        return Ok(());
    }
    let entries = parse_leaf_list(list, &o.root, o.parts)?;
    // the list starts at top part 0 itself and names only the types of its object: a digest's wrap type, the
    // cover and the list; a rekey's wraps and voided epoch links
    let first = &entries[0];
    let types: &[u8] = if o.digest {
        &[tp.ptype, TYPE_COVER, TYPE_MISSED]
    } else {
        &[TYPE_REKEY, TYPE_LINKS]
    };
    if (first.ptype, first.bucket, first.index) != (tp.ptype, BUCKET_TOP, 0)
        || entries.iter().any(|e| !types.contains(&e.ptype))
    {
        return Err(Error::Value);
    }
    let mut count = 0usize;
    let mut mine = None;
    for e in &entries {
        if e.ptype == p.ptype && e.bucket == p.bucket {
            count += 1;
            if e.index == p.index {
                mine = Some(e);
            }
        }
    }
    match mine {
        Some(e) if usize::from(p.count) == count && e.hash == leaf_hash(items) => Ok(()),
        _ => Err(Error::Value),
    }
}

/// a part's bytes: header, prefix, items, zero padding to the smallest class that holds them and the
/// signature (8.4, 8.7)
pub fn build(
    cid: &Cid,
    object: &Id,
    window_end: u64,
    b: &Body,
    prefix: &[u8],
    key: &Keypair,
) -> Result<Vec<u8>> {
    if prefix.len() > usize::from(u16::MAX) {
        return Err(Error::Cap);
    }
    let mut v = Vec::with_capacity(PART_HEAD + prefix.len() + b.items.len() + PART_SIG);
    v.put_u8(VERSION);
    v.put_u8(b.ptype);
    v.put(cid);
    v.put(object);
    v.put_u64(window_end);
    v.put_u8(b.bucket);
    v.put_u8(b.index);
    v.put_u8(b.count);
    v.put_u16(b.item_count);
    v.put_u16(prefix.len() as u16);
    v.put(prefix);
    v.put(&b.items);
    let total = size_class(v.len() + PART_SIG).ok_or(Error::Cap)?;
    v.resize(total - PART_SIG, 0);
    let s = key.sign("part", &v);
    v.put(&s);
    Ok(v)
}

/// every part of one object under its root, in the order of 8.4: top part 0 carries the prefix (for a
/// digest the header) and, with two or more parts, the leaf list
pub fn build_all(
    cid: &Cid,
    object: &Id,
    window_end: u64,
    bodies: &[Body],
    header: &[u8],
    key: &Keypair,
) -> Result<Vec<Vec<u8>>> {
    let mut prefix = header.to_vec();
    prefix.extend_from_slice(&leaf_list(bodies));
    bodies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let pre = if i == 0 { prefix.as_slice() } else { &[][..] };
            build(cid, object, window_end, b, pre, key)
        })
        .collect()
}
