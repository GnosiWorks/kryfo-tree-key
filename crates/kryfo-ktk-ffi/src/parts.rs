//! whole parts (8.4) of a rekey the keeper has stored: its wrap parts as ktk_keeper_rekey and
//! ktk_keeper_first_keying gave them, or the rebuild seals ktk_keeper_rebuild_seals gave for a kind 3 rekey
//! (10.6). signed by the term key that signed the rekey entry, so the call signs only parts of an object that
//! key already signed: wrap parts must give back the entry's own part count, wrap count and parts root

use std::collections::BTreeMap;

use ktk::Error;
use ktk::entry::{Entry, types};
use ktk::part::{
    self, BUCKET_SEAL, BUCKET_TOP, Body, Held, Part, SEAL_ITEM, TYPE_LINKS, TYPE_REKEY, TYPE_SEAL,
};
use ktk::rekey::{KIND_REBUILD, KIND_REPAIR, RekeyHeader};
use ktk::sig::{Keypair, PublicKey};
use ktk::types::Id;
use ktk::wrap::{self, WRAP_LEN};
use zeroize::Zeroizing;

use crate::chain::PAGE;
use crate::wire::{Reader, Writer};
use crate::{CAP, Code, KTK_ERR_TRUNCATED, KTK_ERR_UNSAVED, Out, VALUE};

/// the part count field is a u16
const PARTS_MAX: usize = u16::MAX as usize;

/// the order of 8.4 inside the wrap group: the top bucket first, then buckets ascending, each by index
fn place(b: &Body) -> (u16, u8) {
    let bucket = if b.bucket == BUCKET_TOP {
        0
    } else {
        u16::from(b.bucket) + 1
    };
    (bucket, b.index)
}

/// one stored wrap part: bucket u32, index u32, count u32, items
fn stored(p: &[u8]) -> Result<Body, Code> {
    let mut r = Reader::new(p);
    let bucket = r.u8()?;
    let index = r.u8()?;
    let count = r.u8()?;
    let items = r.bytes()?;
    r.end()?;
    if (bucket > 63 && bucket != BUCKET_TOP) || items.is_empty() || !items.len().is_multiple_of(WRAP_LEN) {
        return Err(VALUE);
    }
    let n = u16::try_from(items.len() / WRAP_LEN).map_err(|_| CAP)?;
    Ok(Body {
        ptype: TYPE_REKEY,
        bucket,
        index,
        count,
        item_count: n,
        items: items.to_vec(),
    })
}

/// the wrap parts in the order of 8.4, checked against the entry: every bucket at indexes 0 to count - 1 with
/// that count, and together the header's part count, wrap count and parts root
fn wrap_bodies(hd: &RekeyHeader, list: &[&[u8]]) -> Result<Vec<Body>, Code> {
    let mut bodies = list.iter().map(|p| stored(p)).collect::<Result<Vec<_>, _>>()?;
    bodies.sort_by_key(place);
    if bodies.windows(2).any(|w| place(&w[0]) == place(&w[1])) {
        return Err(Error::Order.into());
    }
    for (i, b) in bodies.iter().enumerate() {
        let first = i == 0 || bodies[i - 1].bucket != b.bucket;
        let next = bodies.get(i + 1).filter(|n| n.bucket == b.bucket);
        let index_ok = if first {
            b.index == 0
        } else {
            u16::from(b.index) == u16::from(bodies[i - 1].index) + 1
        };
        let count_ok = match next {
            Some(n) => n.count == b.count,
            None => u16::from(b.index) + 1 == u16::from(b.count),
        };
        if !index_ok || !count_ok {
            return Err(VALUE);
        }
    }
    let wraps: usize = bodies.iter().map(|b| usize::from(b.item_count)).sum();
    if bodies.len() != usize::from(hd.part_count)
        || wraps != hd.wrap_count as usize
        || part::root_of(&bodies) != hd.parts_root
    {
        return Err(VALUE);
    }
    Ok(bodies)
}

/// one type 6 part per seal: object the kind 3 rekey, window end the leaf the item starts with (10.6)
fn seal_body(item: &[u8], depth: u8) -> Result<(u64, Body), Code> {
    if item.len() != SEAL_ITEM {
        return Err(VALUE);
    }
    let leaf = u32::from_be_bytes([item[0], item[1], item[2], item[3]]);
    if u64::from(leaf) >= 1u64 << depth {
        return Err(VALUE);
    }
    Ok((
        u64::from(leaf),
        Body {
            ptype: TYPE_SEAL,
            bucket: BUCKET_SEAL,
            index: 0,
            count: 1,
            item_count: 1,
            items: item.to_vec(),
        },
    ))
}

/// in: cid, floor u32 (as stored), term key seed, rekey entry (wire), type u32 (1 wrap parts, 6 rebuild
/// seals), list: for 1 every part of the rekey as the keeper call gave it, for 6 a page of seal items. out:
/// list of whole parts
pub(crate) fn parts_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid: [u8; 32] = r.array()?;
    let floor = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let e = Entry::parse(r.bytes()?)?;
    let ptype = r.u8()?;
    let list = r.list(PARTS_MAX)?;
    r.end()?;
    let p = &e.header.prefix;
    if p.cid != cid {
        return Err(Error::Cid.into());
    }
    let key = Keypair::from_seed(&seed);
    e.verify_sig(&key.public())?;
    if e.etype() != types::REKEY {
        return Err(VALUE);
    }
    // the rekey was signed after its prepare was stored; a later prepare only raises the floor
    if p.period > floor {
        return Err(Code(KTK_ERR_UNSAVED));
    }
    let hd = RekeyHeader::parse(&e.body)?;
    let id = e.id();
    let parts = match ptype {
        // a repair's voided epoch links (type 7) share the top bucket: the ffi makes no repairs
        TYPE_REKEY if hd.kind == KIND_REPAIR => return Err(VALUE),
        TYPE_REKEY => part::build_all(&cid, &id, 0, &wrap_bodies(&hd, &list)?, &[], &key)?,
        TYPE_SEAL if hd.kind != KIND_REBUILD => return Err(VALUE),
        TYPE_SEAL => {
            if list.len() > PAGE {
                return Err(CAP);
            }
            list.iter()
                .map(|x| {
                    let (leaf, b) = seal_body(x, hd.depth)?;
                    Ok(part::build(&cid, &id, leaf, &b, &[], &key)?)
                })
                .collect::<Result<Vec<_>, Code>>()?
        }
        _ => return Err(VALUE),
    };
    let mut w = Writer::default();
    w.list(parts.iter().map(|x| x.as_slice()));
    if w.len() > crate::KTK_MAX_OUTPUT {
        return Err(Code(crate::KTK_ERR_OUTPUT_CAP));
    }
    Ok(w.done())
}

/// whole parts one member call takes: the top bucket, its own bucket, the voided epoch links and its seal
const OPEN_MAX: usize = 256;

/// a needed part is not among those given: fetch again (from another relay)
const SHORT: Code = Code(KTK_ERR_TRUNCATED);

/// the one rekey a member opens parts of, under the term key that signed its entry
struct OneRekey(Id, RekeyHeader, PublicKey);

impl Held for OneRekey {
    fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)> {
        (id == &self.0).then(|| (self.1.clone(), self.2))
    }
    fn term_key(&self, _: u16, _: u32, _: &[u8; 8]) -> Option<PublicKey> {
        None
    }
}

/// the bucket a member at this leaf fetches beside the top bucket in a tree of this depth
pub(crate) fn own_bucket(depth: u8, leaf: u32) -> Result<u8, Code> {
    if depth == 0 || u64::from(leaf) >= 1u64 << depth {
        return Err(VALUE);
    }
    Ok(if u32::from(depth) <= wrap::TOP_LEVELS {
        BUCKET_TOP
    } else {
        wrap::bucket((1u32 << depth) + leaf)
    })
}

/// in: cid, term key (public, the one the member checks the entry under), rekey entry (wire), leaf u32 (the
/// member's, in the tree the rekey makes), list of whole parts (8.4) as relays gave them. out: leaf list,
/// list of wrap parts (bucket u32, index u32, count u32, items) as ktk_member_apply and ktk_member_rebuilt
/// take them, voided epoch link items, seal item
pub(crate) fn part_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid: [u8; 32] = r.array()?;
    let term: PublicKey = r.array()?;
    let e = Entry::parse(r.bytes()?)?;
    let leaf = r.u32()?;
    let given = r.list(OPEN_MAX)?;
    r.end()?;
    if e.header.prefix.cid != cid {
        return Err(Error::Cid.into());
    }
    e.verify_sig(&term)?;
    if e.etype() != types::REKEY {
        return Err(VALUE);
    }
    let hd = RekeyHeader::parse(&e.body)?;
    // a header that names no part has nothing a member may take (an old repair header)
    if hd.part_count == 0 {
        return Err(VALUE);
    }
    let mine = own_bucket(hd.depth, leaf)?;
    let id = e.id();
    // one copy per (type, bucket, index): a resend is the same bytes, two different ones at one place are not
    let mut by: BTreeMap<(u8, u8, u8), (&[u8], Part)> = BTreeMap::new();
    for b in &given {
        let p = Part::parse(b)?;
        if p.cid != cid {
            return Err(Error::Cid.into());
        }
        if p.object != id {
            return Err(VALUE);
        }
        let wanted = match p.ptype {
            TYPE_REKEY => p.bucket == BUCKET_TOP || p.bucket == mine,
            TYPE_LINKS => hd.kind == KIND_REPAIR,
            TYPE_SEAL => hd.kind == KIND_REBUILD && p.window_end == u64::from(leaf),
            _ => false,
        };
        if !wanted {
            return Err(VALUE);
        }
        match by.get(&(p.ptype, p.bucket, p.index)) {
            Some((x, _)) if *x == *b => {}
            Some(_) => return Err(Error::Order.into()),
            None => {
                by.insert((p.ptype, p.bucket, p.index), (b, p));
            }
        }
    }
    // a part withheld from a repair is not held (29): the member fetches the leaf list's parts, from other
    // relays too, and never reads it as a removal; anything else missing is fetched again (1)
    let short = if hd.kind == KIND_REPAIR {
        Code::from(Error::NotHeld)
    } else {
        SHORT
    };
    let top = by.get(&(TYPE_REKEY, BUCKET_TOP, 0)).ok_or(short)?.0;
    let held = OneRekey(id, hd.clone(), term);
    let mut parts = Vec::new();
    let mut links = Vec::new();
    let mut seal = Vec::new();
    for (&(t, bucket, index), (b, _)) in &by {
        let p = part::check(b, Some(top), &cid, &held)?.full().ok_or(VALUE)?;
        let n = p.item_size(hd.kind, 0)?;
        let items = p.items(n)?.concat();
        match t {
            // the top bucket first, then its own: a repair's wraps go in one (child, hint) order
            TYPE_REKEY => parts.push(((bucket != BUCKET_TOP, index), p_tuple(&p, &items))),
            TYPE_LINKS => links = items,
            _ => seal = items,
        }
    }
    // every part of the top bucket and of its own named in the leaf list, so no level of its path is left
    // out; with one part the root is top part 0's own leaf
    let tp = Part::parse(top)?;
    if hd.part_count > 1 {
        for x in part::parse_leaf_list(&tp.prefix, &hd.parts_root, usize::from(hd.part_count))? {
            let need = x.bucket == BUCKET_TOP || (x.ptype == TYPE_REKEY && x.bucket == mine);
            if need && !by.contains_key(&(x.ptype, x.bucket, x.index)) {
                return Err(short);
            }
        }
    }
    parts.sort_by_key(|x| x.0);
    if hd.kind == KIND_REBUILD && seal.is_empty() {
        return Err(SHORT);
    }
    let mut w = Writer::default();
    w.bytes(&tp.prefix)
        .list(parts.iter().map(|x| x.1.as_slice()))
        .bytes(&links)
        .bytes(&seal);
    Ok(w.done())
}

/// a checked wrap part as the member calls take it
fn p_tuple(p: &Part, items: &[u8]) -> Vec<u8> {
    Writer::default()
        .u32(u32::from(p.bucket))
        .u32(u32::from(p.index))
        .u32(u32::from(p.count))
        .bytes(items)
        .done()
        .to_vec()
}
