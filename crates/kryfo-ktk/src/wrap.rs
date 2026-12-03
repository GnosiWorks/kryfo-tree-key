//! wraps, buckets and the parts root (8.2, 8.3, 8.4).

use crate::codec::Put;
use crate::entry::{TAG_LEN, aead_seal};
use crate::epoch::{Key, open32};
use crate::error::{Error, Result};
use crate::label::{hkdf, hl, mth};
use crate::tree::{level, node_count};
use crate::types::{Cid, Id};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const KIND_REKEY: u8 = 1;
pub const KIND_DIGEST: u8 = 2;
pub const KIND_COVER: u8 = 3;
pub const KIND_REPAIR: u8 = 4;

/// child u32 and the 48 B ciphertext of a 32 B key
pub const WRAP_LEN: usize = 4 + 32 + TAG_LEN;
/// child u32, key hint, ciphertext
pub const REPAIR_WRAP_LEN: usize = 4 + 4 + 32 + TAG_LEN;

/// whole part, before transport encoding (2.4)
pub const PART_CAP: usize = 65_536;
/// part header before the prefix (8.4) and the signature after the padding
pub const PART_HEAD: usize = 81;
pub const PART_SIG: usize = 64;
/// most rekey wraps one part takes when a bucket is split; keeper-local, members check the root only
pub const PART_ITEMS: usize = (PART_CAP - PART_HEAD - PART_SIG) / WRAP_LEN;

pub const TOP: u8 = 0xFF;
/// children in levels 1 to 6 go in the top part
pub const TOP_LEVELS: u32 = 6;

/// WK = HKDF(ikm = U, salt = S, LBL("wrap") || cid || kind || context || child)
pub fn wrap_key(u: &Key, salt: &[u8; 16], cid: &Cid, kind: u8, ctx: &Id, child: u32) -> Zeroizing<Key> {
    Zeroizing::new(hkdf(u, salt, "wrap", &[cid, &[kind], ctx, &child.to_be_bytes()]))
}

fn wrap_aad(cid: &Cid, kind: u8, ctx: &Id, child: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(32 + 1 + 32 + 4);
    a.put(cid);
    a.put_u8(kind);
    a.put(ctx);
    a.put_u32(child);
    a
}

/// first 4 B of H(LBL("key hint") || U)
pub fn key_hint(u: &Key) -> [u8; 4] {
    let d = hl("key hint", &[u]);
    [d[0], d[1], d[2], d[3]]
}

/// one wrap of kind 1, 2 or 3: a parent key sealed under one child's key; it holds no secret in the clear
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrap {
    pub child: u32,
    pub ct: [u8; 48],
}

impl Wrap {
    pub fn seal(u: &Key, salt: &[u8; 16], cid: &Cid, kind: u8, ctx: &Id, child: u32, parent: &Key) -> Self {
        let ct = aead_seal(
            &wrap_key(u, salt, cid, kind, ctx, child),
            parent,
            &wrap_aad(cid, kind, ctx, child),
        );
        let mut c = [0u8; 48];
        c.copy_from_slice(&ct);
        Wrap { child, ct: c }
    }

    pub fn open(&self, u: &Key, salt: &[u8; 16], cid: &Cid, kind: u8, ctx: &Id) -> Result<Zeroizing<Key>> {
        open32(
            &wrap_key(u, salt, cid, kind, ctx, self.child),
            &self.ct,
            &wrap_aad(cid, kind, ctx, self.child),
        )
    }

    pub fn encode(&self) -> [u8; WRAP_LEN] {
        let mut b = [0u8; WRAP_LEN];
        b[..4].copy_from_slice(&self.child.to_be_bytes());
        b[4..].copy_from_slice(&self.ct);
        b
    }
}

/// one repair wrap (kind 4, FK-6): a parent key sealed under one held version of a child's key, with that
/// version's hint so a member tries only the wraps for the version it holds
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairWrap {
    pub child: u32,
    pub hint: [u8; 4],
    pub ct: [u8; 48],
}

impl RepairWrap {
    pub fn seal(u: &Key, salt: &[u8; 16], cid: &Cid, ctx: &Id, child: u32, parent: &Key) -> Self {
        let w = Wrap::seal(u, salt, cid, KIND_REPAIR, ctx, child, parent);
        RepairWrap {
            child,
            hint: key_hint(u),
            ct: w.ct,
        }
    }

    pub fn open(&self, u: &Key, salt: &[u8; 16], cid: &Cid, ctx: &Id) -> Result<Zeroizing<Key>> {
        Wrap {
            child: self.child,
            ct: self.ct,
        }
        .open(u, salt, cid, KIND_REPAIR, ctx)
    }

    pub fn encode(&self) -> [u8; REPAIR_WRAP_LEN] {
        let mut b = [0u8; REPAIR_WRAP_LEN];
        b[..4].copy_from_slice(&self.child.to_be_bytes());
        b[4..8].copy_from_slice(&self.hint);
        b[8..].copy_from_slice(&self.ct);
        b
    }
}

/// the items of one wrap part: 52 B each, sorted by child with no repeats, every child a node of the tree
/// below the root
pub fn parse_items(b: &[u8], depth: u8) -> Result<Vec<Wrap>> {
    if b.len() > PART_CAP {
        return Err(Error::Cap);
    }
    if !b.len().is_multiple_of(WRAP_LEN) {
        return Err(Error::Truncated);
    }
    let nodes = node_count(depth)?;
    let mut out = Vec::with_capacity(b.len() / WRAP_LEN);
    for c in b.chunks_exact(WRAP_LEN) {
        let child = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        if child < 2 || child > nodes {
            return Err(Error::Value);
        }
        if out.last().is_some_and(|w: &Wrap| w.child >= child) {
            return Err(Error::Order);
        }
        let mut ct = [0u8; 48];
        ct.copy_from_slice(&c[4..]);
        out.push(Wrap { child, ct });
    }
    Ok(out)
}

/// the bucket of a wrap by its child: 0xFF for levels 1 to 6, else the level-6 ancestor's index
pub fn bucket(child: u32) -> u8 {
    let l = level(child);
    if l <= TOP_LEVELS {
        return TOP;
    }
    ((child >> (l - TOP_LEVELS)) - (1 << TOP_LEVELS)) as u8
}

/// one wrap part before its header, prefix, padding and signature
#[derive(Clone, PartialEq, Eq)]
pub struct Part {
    pub bucket: u8,
    pub index: u8,
    pub count: u8,
    pub items: Vec<u8>,
}

/// wraps sorted by child into parts: top part first, then the buckets ascending, each split at PART_ITEMS
pub fn split(wraps: &[Wrap]) -> Vec<Part> {
    // slot 0 is the top part, slot b + 1 bucket b
    let mut by: Vec<Vec<&Wrap>> = (0..65).map(|_| Vec::new()).collect();
    for w in wraps {
        let b = bucket(w.child);
        by[if b == TOP { 0 } else { b as usize + 1 }].push(w);
    }
    let mut out = Vec::new();
    for (slot, its) in by.iter().enumerate() {
        let b = if slot == 0 { TOP } else { (slot - 1) as u8 };
        let n = its.len().div_ceil(PART_ITEMS);
        for (i, chunk) in its.chunks(PART_ITEMS).enumerate() {
            let mut items = Vec::with_capacity(chunk.len() * WRAP_LEN);
            for w in chunk {
                items.put(&w.encode());
            }
            out.push(Part {
                bucket: b,
                index: i as u8,
                count: n as u8,
                items,
            });
        }
    }
    out
}

/// RFC 6962 tree hash, one leaf per part: its item bytes
pub fn parts_root(parts: &[Part]) -> Id {
    let leaves: Vec<&[u8]> = parts.iter().map(|p| p.items.as_slice()).collect();
    mth(&leaves)
}
