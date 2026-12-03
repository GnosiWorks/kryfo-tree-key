//! a keeper's digest window (9.1, 9.4) and a member's catch-up through a digest. the keeper keeps, from the
//! window's start to its end, the start ER and R(start ER), the inner nodes the window's rekeys made fresh
//! (renumbered across a grow), the leaves joined in it and one list entry per rekey. a daily digest closes the
//! window and the next one starts at its end ER; running digests build from the open window and change
//! nothing. a member applies the digest's wraps to its path and, present throughout, opens the list.

use crate::codec::{Put, Reader};
use crate::digest::{Build, DAY, DIGEST_DAILY, DIGEST_RUNNING, DigestHeader, Extras, list_hour};
use crate::epoch::{EpochKeys, Key, tick_n};
use crate::error::{Error, Result};
use crate::missed::{self, ListEntry, Window as ListWindow};
use crate::part::{Body, LIST_PART_MAX, LIST_PARTS, root_of};
use crate::rekey::KIND_GROW;
use crate::tree::{History, KeeperTree, MemberPath, Rekey, capacity, grow_map};
use crate::types::{Cid, Er, Head, Id};
use crate::wrap::{KIND_COVER, Wrap};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// list entries a digest carries at most (9.4): above it the list is omitted and members replay
pub const LIST_CAP: usize = (LIST_PART_MAX * LIST_PARTS) as usize;

const VERSION: u8 = 1;

/// what the keeper keeps of the window since its last daily digest
#[derive(Clone)]
pub struct Window {
    history: History,
    start: Er,
    /// R(start ER): the list keys take it, and with history off nothing ticks back to it later
    start_root: Zeroizing<Key>,
    /// the epoch of the newest rekey: the epoch in force at any end head
    epoch: Id,
    /// the depth the fresh nodes are numbered at
    depth: u8,
    fresh: BTreeSet<u32>,
    joined: BTreeSet<u32>,
    list: Vec<ListEntry>,
    /// more rekeys than the list holds: the list is omitted
    over: bool,
}

impl core::fmt::Debug for Window {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Window")
            .field("start", &self.start)
            .field("depth", &self.depth)
            .field("fresh", &self.fresh)
            .field("joined", &self.joined)
            .field("list", &self.list.len())
            .field("over", &self.over)
            .finish_non_exhaustive()
    }
}

/// what one digest build takes besides the window and the tree
pub struct DigestIn<'a> {
    pub dtype: u8,
    pub end_time: u64,
    /// the newest entry the keeper holds; for a daily digest the checkpoint written for it
    pub end_head: Head,
    /// the period of the keeper's corrected clock as it builds
    pub build_period: u32,
    pub salt: [u8; 16],
    /// the read-auth seed of the newest rekey
    pub read_auth_seed: &'a Key,
    /// the newest checkpoint at or below the end head
    pub checkpoint: Id,
    /// with the list (carries_list): X_W, random per digest; None without
    pub x_w: Option<&'a Key>,
    /// one fresh random key per empty seat of the cover (seats), empty without the list
    pub throwaway: Zeroizing<Vec<Key>>,
}

/// a built digest: the signed header and its parts in the order of 8.4; after a daily digest the window
/// that starts at its end
pub struct Built {
    pub header: DigestHeader,
    pub bodies: Vec<Body>,
    pub next: Option<Window>,
}

impl Window {
    /// a window that starts at the tree's newest epoch `epoch` (the caller's: the epoch of its newest rekey)
    /// at period p, with nothing in it yet. R(start ER) is the root at p: a root a rekey after p replaced is
    /// gone, so a window is opened before the period's first rekey
    pub fn open(tree: &KeeperTree, epoch: Id, p: u32) -> Result<Self> {
        Ok(Window {
            history: tree.history(),
            start: Er { epoch, period: p },
            start_root: tree.key_at(1, p)?,
            epoch,
            depth: tree.depth(),
            fresh: BTreeSet::new(),
            joined: BTreeSet::new(),
            list: Vec::new(),
            over: false,
        })
    }

    pub fn start(&self) -> &Er {
        &self.start
    }

    pub fn epoch(&self) -> &Id {
        &self.epoch
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// ascending, numbered at the window's depth
    pub fn fresh(&self) -> Vec<u32> {
        self.fresh.iter().copied().collect()
    }

    pub fn joined(&self) -> Vec<u32> {
        self.joined.iter().copied().collect()
    }

    pub fn list_len(&self) -> usize {
        self.list.len()
    }

    /// a rekey the keeper made (and stores with this window), its entry id and the leaves it joined (joins
    /// and the new leaves of rollovers). a grow renumbers what the window holds first (8.9)
    pub fn rekeyed(&mut self, r: &Rekey, epoch: Id, joined: &[u32]) -> Result<()> {
        if r.kind == KIND_GROW {
            if u32::from(r.depth) != u32::from(self.depth) + 1 {
                return Err(Error::Value);
            }
            self.fresh = self.fresh.iter().map(|&v| grow_map(v)).collect::<Result<_>>()?;
        } else if r.depth != self.depth {
            return Err(Error::Value);
        }
        let cap = capacity(r.depth)?;
        if r.fresh.iter().any(|&v| v == 0 || v >= cap) || joined.iter().any(|&j| j >= cap) {
            return Err(Error::Value);
        }
        self.depth = r.depth;
        self.fresh.extend(r.fresh.iter().copied());
        self.joined.extend(joined.iter().copied());
        if self.list.len() < LIST_CAP {
            // roots never move by a reallocation: a full buffer is copied and the old one wiped on drop
            if self.list.len() == self.list.capacity() {
                let mut v = Vec::with_capacity((2 * self.list.len()).clamp(4, LIST_CAP));
                v.extend(self.list.iter().cloned());
                self.list = v;
            }
            self.list.push(ListEntry {
                epoch,
                period: r.period,
                root: r.root.clone(),
            });
        } else {
            self.over = true;
        }
        self.epoch = epoch;
        Ok(())
    }

    /// a public join without a rekey (KeeperTree::join)
    pub fn join(&mut self, leaf: u32) -> Result<()> {
        if leaf >= capacity(self.depth)? {
            return Err(Error::Value);
        }
        self.joined.insert(leaf);
        Ok(())
    }

    /// a digest of this type and end time carries the missed-epoch list and the cover (9.4): history off,
    /// a daily digest or a running one at a list hour, and no more rekeys than the list holds
    pub fn carries_list(&self, dtype: u8, end_time: u64) -> bool {
        self.history == History::Off && !self.over && (dtype == DIGEST_DAILY || list_hour(end_time))
    }

    /// the cover of the window at its depth
    pub fn cover(&self) -> Result<Vec<u32>> {
        missed::cover(self.depth, &self.joined())
    }

    /// the empty seats of the cover: the throwaway keys a build with the list takes
    pub fn seats(&self, tree: &KeeperTree) -> Result<usize> {
        Ok(missed::empty_seats(tree, &self.cover()?).len())
    }

    /// builds the digest (9.1, 9.4) from this window and the tree as it stands; sign builds and signs the
    /// header (DigestHeader::build, or keeper::Keeper::build_digest with the floor). the window's start time
    /// is the end's day (daily: the day before the end), its start ER the window's. a daily digest hands back
    /// the next window, starting at this digest's end ER with R(end ER)
    pub fn build(
        &self,
        tree: &KeeperTree,
        d: DigestIn,
        sign: impl FnOnce(&Build) -> Result<DigestHeader>,
    ) -> Result<Built> {
        if tree.depth() != self.depth || tree.history() != self.history {
            return Err(Error::Value);
        }
        let start_time = match d.dtype {
            DIGEST_DAILY => d.end_time.checked_sub(DAY).ok_or(Error::Value)?,
            DIGEST_RUNNING => d.end_time - d.end_time % DAY,
            _ => return Err(Error::Value),
        };
        let cid: Cid = *tree.cid();
        let pe = d.build_period;
        let end = Er {
            epoch: self.epoch,
            period: pe,
        };
        if pe < self.start.period {
            return Err(Error::Period);
        }
        let end_root = tree.key_at(1, pe)?;
        let ctx = d.end_head.id;
        let wraps = missed::digest_wraps(tree, &self.fresh(), pe, &d.salt, &cid, &ctx)?;
        let mut bodies = missed::digest_bodies(d.dtype, &wraps)?;
        let list = self.carries_list(d.dtype, d.end_time);
        match (list, d.x_w) {
            (true, Some(x_w)) => {
                let nodes = self.cover()?;
                let tw = d.throwaway.to_vec();
                let cw = missed::cover_wraps(tree, &nodes, pe, &d.salt, &cid, &ctx, x_w, tw)?;
                bodies.extend(missed::cover_bodies(&cw)?);
                let lw = ListWindow {
                    cid: &cid,
                    start: &self.start,
                    end: &end,
                    end_head: &ctx,
                    salt: &d.salt,
                };
                bodies.extend(missed::list_bodies(&lw, &self.start_root, x_w, &self.list)?);
            }
            (false, None) if d.throwaway.is_empty() => {}
            _ => return Err(Error::Value),
        }
        let mention = if d.dtype == DIGEST_DAILY {
            EpochKeys::derive(&end_root, &cid, &end).mention
        } else {
            Zeroizing::new([0u8; 32])
        };
        let extras = Extras {
            read_auth_seed: Zeroizing::new(*d.read_auth_seed),
            mention_seed: mention,
            checkpoint: d.checkpoint,
        };
        let b = Build {
            dtype: d.dtype,
            cid,
            start_time,
            end_time: d.end_time,
            start_er: self.start,
            end_head: d.end_head,
            end_epoch: self.epoch,
            build_period: pe,
            end_root: &end_root,
            salt: d.salt,
            parts_root: root_of(&bodies),
            depth: self.depth,
            list: list.then_some(self.list.len() as u32),
            extras: &extras,
        };
        let header = sign(&b)?;
        let next = (d.dtype == DIGEST_DAILY).then(|| Window {
            history: self.history,
            start: end,
            start_root: end_root.clone(),
            epoch: self.epoch,
            depth: self.depth,
            fresh: BTreeSet::new(),
            joined: BTreeSet::new(),
            list: Vec::new(),
            over: false,
        });
        Ok(Built { header, bodies, next })
    }

    /// version, start epoch, start period, start root, newest epoch, depth, over, then the fresh nodes, the
    /// joined leaves (count u32 and u32 each, ascending) and the list entries (count u32, then epoch, period
    /// and root each)
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(
            115 + 4 * (self.fresh.len() + self.joined.len()) + 68 * self.list.len(),
        ));
        v.put_u8(VERSION);
        self.start.put(&mut v);
        v.put(&*self.start_root);
        v.put(&self.epoch);
        v.put_u8(self.depth);
        v.put_u8(u8::from(self.over));
        for set in [&self.fresh, &self.joined] {
            v.put_u32(set.len() as u32);
            for x in set.iter() {
                v.put_u32(*x);
            }
        }
        v.put_u32(self.list.len() as u32);
        for e in &self.list {
            v.put(&e.epoch);
            v.put_u32(e.period);
            v.put(&*e.root);
        }
        v
    }

    pub fn from_bytes(history: History, b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != VERSION {
            return Err(Error::Blob);
        }
        let start = Er::read(&mut r)?;
        let start_root = Zeroizing::new(r.array()?);
        let epoch = r.array()?;
        let depth = r.u8()?;
        let cap = capacity(depth)?;
        let over = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Value),
        };
        let set = |r: &mut Reader, lo: u32, hi: u32| -> Result<BTreeSet<u32>> {
            let n = r.u32()? as usize;
            if n > r.remaining() / 4 {
                return Err(Error::Truncated);
            }
            let mut s = BTreeSet::new();
            let mut last = None;
            for _ in 0..n {
                let x = r.u32()?;
                if x < lo || x >= hi || last.is_some_and(|l| l >= x) {
                    return Err(Error::Value);
                }
                last = Some(x);
                s.insert(x);
            }
            Ok(s)
        };
        let fresh = set(&mut r, 1, cap)?;
        let joined = set(&mut r, 0, cap)?;
        let n = r.u32()? as usize;
        if n > LIST_CAP || n > r.remaining() / 68 {
            return Err(Error::Value);
        }
        // one spare slot: the rekey a call notes goes in without a reallocation
        let mut list = Vec::with_capacity(n + 1);
        for _ in 0..n {
            list.push(ListEntry {
                epoch: r.array()?,
                period: r.u32()?,
                root: Zeroizing::new(r.array()?),
            });
        }
        r.finish()?;
        history.check_period(start.period)?;
        Ok(Window {
            history,
            start,
            start_root,
            epoch,
            depth,
            fresh,
            joined,
            list,
            over,
        })
    }
}

/// a member's catch-up through a digest's kind 2 wraps (MemberPath::apply_digest): the path at the end ER
pub fn catch_up(m: &MemberPath, h: &DigestHeader, wraps: &[Wrap]) -> Result<MemberPath> {
    m.apply_digest(h.depth, h.end_er.period, &h.salt, &h.end_head.id, &h.kcv, wraps)
}

/// R(start ER) from a path that holds the start epoch at or below the start period; the caller checks the
/// epoch. a path ticked past the start period holds it no more (Period)
pub fn start_root(before: &MemberPath, h: &DigestHeader) -> Result<Zeroizing<Key>> {
    let p = h.start_er.period;
    if before.period() > p {
        return Err(Error::Period);
    }
    tick_n(&h.cid, before.root(), p - before.period())
}

/// X_W from the cover wrap of the one cover node on the path at the end ER (after catch_up). no cover node
/// on it means the leaf was joined in the window: NotHeld, the member replays (9.4)
pub fn present_key(after: &MemberPath, h: &DigestHeader, cover: &[Wrap]) -> Result<Zeroizing<Key>> {
    for v in after.nodes() {
        if let Some(w) = cover.iter().find(|w| w.child == v) {
            let k = after.key_of(v).ok_or(Error::NotHeld)?;
            return w.open(k, &h.salt, &h.cid, KIND_COVER, &h.end_head.id);
        }
    }
    Err(Error::NotHeld)
}

/// the list parts of a digest (index and item each) opened with R(start ER) and X_W: every entry, in chain
/// order. the parts must be all of them, by index from 0 (9.4)
pub fn open_missed(h: &DigestHeader, start_root: &Key, x_w: &Key, items: &[&[u8]]) -> Result<Vec<ListEntry>> {
    if !h.list {
        return Err(Error::Value);
    }
    let lw = ListWindow {
        cid: &h.cid,
        start: &h.start_er,
        end: &h.end_er,
        end_head: &h.end_head.id,
        salt: &h.salt,
    };
    let mut out = Vec::with_capacity(h.list_len as usize);
    for (i, item) in items.iter().enumerate() {
        // cloned, so each part's entries are wiped as its buffer drops
        for e in missed::open_list(&lw, start_root, x_w, i as u16, item)?.iter() {
            out.push(e.clone());
        }
    }
    if out.len() != h.list_len as usize {
        return Err(Error::Value);
    }
    Ok(out)
}
