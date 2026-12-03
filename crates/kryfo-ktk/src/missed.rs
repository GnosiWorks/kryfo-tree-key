//! the wraps and the missed-epoch list of a digest: the keys the window's rekeys made fresh (9.1), and for
//! history off (9.4) who was present throughout the window, the present-throughout key X_W wrapped to the
//! cover, and the window's rekeys sealed under X_W.

use crate::codec::{Put, Reader};
use crate::digest::{DIGEST_DAILY, DIGEST_RUNNING};
use crate::entry::{aead_open, aead_seal};
use crate::epoch::Key;
use crate::error::{Error, Result};
use crate::label::hkdf;
use crate::part::{
    BUCKET_LIST, BUCKET_TOP, Body, LIST_ENTRY, LIST_FIXED, LIST_PART_MAX, LIST_PARTS, TYPE_COVER, TYPE_DAILY,
    TYPE_MISSED, TYPE_RUNNING, split,
};
use crate::tree::{KeeperTree, capacity, level};
use crate::types::{Cid, Er, Id};
use crate::wrap::{KIND_COVER, KIND_DIGEST, WRAP_LEN, Wrap};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// the cover of a window at this depth: every node with no joined leaf under it whose parent has one,
/// ascending; the root alone when nothing joined. joined leaves are leaf indexes, which a grow keeps
pub fn cover(depth: u8, joined: &[u32]) -> Result<Vec<u32>> {
    let cap = capacity(depth)?;
    if joined.iter().any(|&j| j >= cap) {
        return Err(Error::Value);
    }
    if joined.is_empty() {
        return Ok(alloc::vec![1]);
    }
    let mut hot = alloc::vec![false; 2 * cap as usize];
    for &j in joined {
        let mut v = cap + j;
        while v >= 1 && !hot[v as usize] {
            hot[v as usize] = true;
            v >>= 1;
        }
    }
    Ok((2..2 * cap)
        .filter(|&v| !hot[v as usize] && hot[(v >> 1) as usize])
        .collect())
}

/// the cover nodes that are empty seats: leaves with no member at the window end, ascending
pub fn empty_seats(tree: &KeeperTree, nodes: &[u32]) -> Vec<u32> {
    let cap = tree.capacity();
    nodes
        .iter()
        .copied()
        .filter(|&v| v >= cap && v < 2 * cap && !tree.is_member(v - cap))
        .collect()
}

/// one kind 3 wrap per cover node, X_W under the node's key at the window end period p. an empty seat's
/// leftover key is the zero key ticked, which anyone can compute, so each empty seat (empty_seats, in that
/// order) takes one of the caller's throwaway keys instead. they must be fresh random keys on every call:
/// they are taken by value and zeroized, and a zero or repeated key is refused (Value), as is a zero X_W
#[allow(clippy::too_many_arguments)]
pub fn cover_wraps(
    tree: &KeeperTree,
    nodes: &[u32],
    p: u32,
    salt: &[u8; 16],
    cid: &Cid,
    end_head: &Id,
    x_w: &Key,
    throwaway: Vec<Key>,
) -> Result<Vec<Wrap>> {
    let throwaway = Zeroizing::new(throwaway);
    if x_w == &[0u8; 32] {
        return Err(Error::Value);
    }
    if nodes.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Order);
    }
    let cap = tree.capacity();
    if nodes.iter().any(|&v| v == 0 || v >= 2 * cap) {
        return Err(Error::Value);
    }
    if empty_seats(tree, nodes).len() != throwaway.len()
        || throwaway.contains(&[0u8; 32])
        || throwaway
            .iter()
            .enumerate()
            .any(|(i, k)| throwaway[..i].contains(k))
    {
        return Err(Error::Value);
    }
    let mut spare = throwaway.iter();
    nodes
        .iter()
        .map(|&v| {
            let w = if v >= cap && !tree.is_member(v - cap) {
                let u = spare.next().ok_or(Error::Value)?;
                Wrap::seal(u, salt, cid, KIND_COVER, end_head, v, x_w)
            } else {
                Wrap::seal(&*tree.key_at(v, p)?, salt, cid, KIND_COVER, end_head, v, x_w)
            };
            Ok(w)
        })
        .collect()
}

/// the kind 2 wraps of a digest (9.1): every node a rekey in the window gave a fresh key (inner nodes,
/// numbered as at the window end), its key at p wrapped once under each child with a member under it.
/// a child with no member gets no wrap: someone removed in the window can know its key
pub fn digest_wraps(
    tree: &KeeperTree,
    fresh: &[u32],
    p: u32,
    salt: &[u8; 16],
    cid: &Cid,
    end_head: &Id,
) -> Result<Vec<Wrap>> {
    let cap = tree.capacity();
    let mut nodes = fresh.to_vec();
    nodes.sort_unstable();
    nodes.dedup();
    if nodes.iter().any(|&v| v == 0 || v >= cap) {
        return Err(Error::Value);
    }
    let mut out = Vec::new();
    for v in nodes {
        let k = tree.key_at(v, p)?;
        for c in [2 * v, 2 * v + 1] {
            if tree.members_under(c) == 0 {
                continue;
            }
            out.push(Wrap::seal(
                &*tree.key_at(c, p)?,
                salt,
                cid,
                KIND_DIGEST,
                end_head,
                c,
                &k,
            ));
        }
    }
    out.sort_by_key(|w| w.child);
    Ok(out)
}

/// the wrap parts of a digest (type 2 daily, 3 running), bucketed as 8.3, sorted by child; top part 0 is
/// there with 0 items when no wrap falls in the top bucket, since it carries the header
pub fn digest_bodies(dtype: u8, wraps: &[Wrap]) -> Result<Vec<Body>> {
    let ptype = match dtype {
        DIGEST_DAILY => TYPE_DAILY,
        DIGEST_RUNNING => TYPE_RUNNING,
        _ => return Err(Error::Value),
    };
    let items: Vec<[u8; WRAP_LEN]> = wraps.iter().map(|w| w.encode()).collect();
    let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
    let mut out = split(ptype, &refs, WRAP_LEN)?;
    if out.first().is_none_or(|b| b.bucket != BUCKET_TOP) {
        out.insert(
            0,
            Body {
                ptype,
                bucket: BUCKET_TOP,
                index: 0,
                count: 1,
                item_count: 0,
                items: Vec::new(),
            },
        );
    }
    Ok(out)
}

/// the cover parts (type 5), bucketed as 8.3, items sorted by node
pub fn cover_bodies(wraps: &[Wrap]) -> Result<Vec<Body>> {
    let items: Vec<[u8; WRAP_LEN]> = wraps.iter().map(|w| w.encode()).collect();
    let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
    split(TYPE_COVER, &refs, WRAP_LEN)
}

/// the node a cover wrap is for, and whether a member at leaf (in a tree of this depth) sits under it
pub fn covers(depth: u8, node: u32, leaf: u32) -> bool {
    let Ok(cap) = capacity(depth) else {
        return false;
    };
    let l = level(node);
    let d = u32::from(depth);
    node != 0 && leaf < cap && l <= d && (cap + leaf) >> (d - l) == node
}

/// one list entry: a rekey written in the window, its header's period and its root at that period
#[derive(Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub epoch: Id,
    pub period: u32,
    pub root: Zeroizing<Key>,
}

impl core::fmt::Debug for ListEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListEntry")
            .field("epoch", &self.epoch)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

/// what the list keys take besides the part index
pub struct Window<'a> {
    pub cid: &'a Cid,
    pub start: &'a Er,
    pub end: &'a Er,
    pub end_head: &'a Id,
    pub salt: &'a [u8; 16],
}

/// ML_i = HKDF(ikm = R(start ER) || X_W, salt = S, LBL("missed") || cid || start ER || end ER || end head
/// entry id || u16 i)
fn list_key(w: &Window, start_root: &Key, x_w: &Key, i: u16) -> Zeroizing<Key> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(start_root);
    ikm[32..].copy_from_slice(x_w);
    let (mut s, mut e) = (Vec::with_capacity(Er::LEN), Vec::with_capacity(Er::LEN));
    w.start.put(&mut s);
    w.end.put(&mut e);
    Zeroizing::new(hkdf(
        &*ikm,
        w.salt,
        "missed",
        &[w.cid, &s, &e, w.end_head, &i.to_be_bytes()],
    ))
}

fn list_aad(w: &Window, i: u16) -> Vec<u8> {
    let mut a = Vec::with_capacity(32 + Er::LEN + 2);
    a.put(w.cid);
    w.end.put(&mut a);
    a.put_u16(i);
    a
}

/// the list parts (type 4, bucket 0xFD): at most 961 entries a part, all full but the last; an empty list
/// is one part of no entries. above 16 parts the keeper omits the list (Cap). a zero X_W is refused (Value)
pub fn list_bodies(w: &Window, start_root: &Key, x_w: &Key, entries: &[ListEntry]) -> Result<Vec<Body>> {
    if x_w == &[0u8; 32] {
        return Err(Error::Value);
    }
    let max = LIST_PART_MAX as usize;
    let n = entries.len().div_ceil(max).max(1);
    if n > LIST_PARTS as usize {
        return Err(Error::Cap);
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let chunk = &entries[(i * max).min(entries.len())..((i + 1) * max).min(entries.len())];
        let mut pt = Zeroizing::new(Vec::with_capacity(2 + LIST_ENTRY * chunk.len()));
        pt.put_u16(chunk.len() as u16);
        for e in chunk {
            pt.put(&e.epoch);
            pt.put_u32(e.period);
            pt.put(&*e.root);
        }
        let i = i as u16;
        let ct = aead_seal(&list_key(w, start_root, x_w, i), &pt, &list_aad(w, i));
        debug_assert_eq!(ct.len(), LIST_FIXED + LIST_ENTRY * chunk.len());
        out.push(Body {
            ptype: TYPE_MISSED,
            bucket: BUCKET_LIST,
            index: i as u8,
            count: n as u8,
            item_count: 1,
            items: ct,
        });
    }
    Ok(out)
}

/// a present member's side: opens list part i with R(start ER) and X_W
pub fn open_list(w: &Window, start_root: &Key, x_w: &Key, i: u16, item: &[u8]) -> Result<Vec<ListEntry>> {
    let pt = aead_open(&list_key(w, start_root, x_w, i), item, &list_aad(w, i))?;
    let mut r = Reader::new(&pt);
    let n = usize::from(r.u16()?);
    if n > LIST_PART_MAX as usize {
        return Err(Error::Cap);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(ListEntry {
            epoch: r.array()?,
            period: r.u32()?,
            root: Zeroizing::new(r.array()?),
        });
    }
    r.finish()?;
    Ok(out)
}
