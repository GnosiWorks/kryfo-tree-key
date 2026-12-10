//! the key tree (outline 6, spec 8): node maths, the keeper's tree and a member's path. fresh draws, salts
//! and periods are the caller's; each node's key is its draw bound to the operation (epoch::fresh_key).
//! nothing here reads a clock or a random source.

use crate::codec::{Put, Reader};
use crate::epoch::{
    EpochKeys, Key, LINK_LEN, MAX_PATH_TICKS, VOIDED_LEN, fresh_key, history_secret, kcv, kcv_matches,
    read_auth_seed, rekey_salt, seal_history_link, seal_voided_link, tick_n,
};
use crate::error::{Error, Result};
use crate::label::lbl;
use crate::rekey::{KIND_GROW, KIND_PATH, KIND_REBUILD, KIND_REPAIR, RekeyHeader};
use crate::types::{Cid, Er, Id};
use crate::wrap::{
    KIND_DIGEST, KIND_REKEY, Part, RepairWrap, TOP, TOP_LEVELS, Wrap, bucket, key_hint, parts_root, split,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// capacity 2^18 leaves (2.4)
pub const MAX_DEPTH: u8 = 18;

/// voided rekeys a repair takes in place (FK-6). above it the keeper rebuilds
pub const REPAIR_LIMIT: usize = 64;

const BLOB_VERSION: u8 = 1;
const BLOB_MEMBER: u8 = 2;
const BLOB_KEEPER: u8 = 3;

/// level of a node, root 0; 0 for the unused id 0
pub fn level(v: u32) -> u32 {
    v.checked_ilog2().unwrap_or(0)
}

fn check_depth(depth: u8) -> Result<()> {
    if depth == 0 || depth > MAX_DEPTH {
        return Err(Error::Value);
    }
    Ok(())
}

pub fn capacity(depth: u8) -> Result<u32> {
    check_depth(depth)?;
    Ok(1u32 << depth)
}

/// the highest node id of a tree of this depth
pub fn node_count(depth: u8) -> Result<u32> {
    Ok(2 * capacity(depth)? - 1)
}

pub fn leaf_node(depth: u8, leaf: u32) -> Result<u32> {
    let cap = capacity(depth)?;
    if leaf >= cap {
        return Err(Error::Value);
    }
    Ok(cap + leaf)
}

/// node ids from the leaf to the root
pub fn path(depth: u8, leaf: u32) -> Result<Vec<u32>> {
    let mut v = leaf_node(depth, leaf)?;
    let mut out = Vec::with_capacity(depth as usize + 1);
    while v >= 1 {
        out.push(v);
        v >>= 1;
    }
    Ok(out)
}

/// a grow's renumbering: old node v at level l becomes v + 2^l (8.9); v is a node of a tree that can
/// still grow
pub fn grow_map(v: u32) -> Result<u32> {
    if v == 0 || level(v) >= u32::from(MAX_DEPTH) {
        return Err(Error::Value);
    }
    Ok(v + (1 << level(v)))
}

/// how a tree takes joiners, from the genesis community type (4.1)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// type 1: every join is in a path rekey, so a joiner holds no key from before its join
    Private,
    /// types 2 and 3: a joiner gets the current path
    Public,
}

impl Mode {
    pub fn from_community_type(t: u8) -> Result<Self> {
        match t {
            1 => Ok(Mode::Private),
            2 | 3 => Ok(Mode::Public),
            _ => Err(Error::Value),
        }
    }
}

/// history on or off, from the genesis (4.1, offset 82), fixed for life. with it on every period is 0 and
/// every rekey after the first keying carries the history link; with it off none does
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Off,
    On,
}

impl History {
    pub fn from_genesis(b: u8) -> Result<Self> {
        match b {
            0 => Ok(History::Off),
            1 => Ok(History::On),
            _ => Err(Error::Value),
        }
    }

    pub(crate) fn check_period(self, p: u32) -> Result<()> {
        if self == History::On && p != 0 {
            return Err(Error::Period);
        }
        Ok(())
    }

    /// a rekey carries the link exactly when history is on, except the tree's first keying
    fn check_link(self, link: bool, first: bool) -> Result<()> {
        if link != (self == History::On && !first) {
            return Err(Error::Value);
        }
        Ok(())
    }
}

/// what a history link carries back: the previous epoch's content key and history secret
#[derive(Clone, Copy)]
pub struct Back<'a> {
    pub ck: &'a Key,
    pub hs: &'a Key,
}

/// what one rekey takes from the caller besides the fresh keys
pub struct RekeyInput<'a> {
    /// the caller's random salt; the rekey publishes one derived from it and the fresh root
    pub salt: [u8; 16],
    /// the rekey entry's prev: the wraps' context
    pub prev: Id,
    pub period: u32,
    /// history on: the previous epoch's content key and history secret, sealed into the history link;
    /// none at the first keying and with history off. the core cannot check them: take both from
    /// Rekey::back_keys of the epoch this rekey rests on
    pub back: Option<Back<'a>>,
}

/// a rekey as the keeper builds it, before the entry and the part envelopes
#[derive(Clone)]
pub struct Rekey {
    pub kind: u8,
    pub depth: u8,
    pub period: u32,
    pub salt: [u8; 16],
    pub prev: Id,
    /// sorted by child
    pub wraps: Vec<Wrap>,
    pub parts: Vec<Part>,
    pub parts_root: Id,
    pub root: Zeroizing<Key>,
    pub kcv: [u8; 16],
    pub read_auth_seed: Zeroizing<Key>,
    /// this epoch's history secret: the next rekey's link carries it back
    pub history_secret: Zeroizing<Key>,
    pub history_link: Option<[u8; LINK_LEN]>,
    /// a repair's wraps (kind 4), sorted by child, then hint. empty for the other kinds
    pub repair_wraps: Vec<RepairWrap>,
    /// a repair with history on: one voided epoch link item per voided epoch, by epoch id
    pub voided: Vec<[u8; VOIDED_LEN]>,
    /// the inner nodes this rekey gave fresh keys, ascending, numbered at its depth: what a digest of its
    /// window wraps (9.1). a fresh node with no member under it has no wrap, so the wraps cannot tell
    pub fresh: Vec<u32>,
    /// a repair's part count under its parts root, as repair() made them. 0 for the other kinds
    pub repair_parts: u16,
}

impl Rekey {
    fn finish(
        cid: &Cid,
        kind: u8,
        depth: u8,
        input: &RekeyInput,
        salt: [u8; 16],
        mut wraps: Vec<Wrap>,
        root: Key,
    ) -> Rekey {
        wraps.sort_by_key(|w| w.child);
        let parts = split(&wraps);
        let hs = history_secret(&root, &salt, cid, &input.prev);
        Rekey {
            kind,
            depth,
            period: input.period,
            salt,
            prev: input.prev,
            parts_root: parts_root(&parts),
            parts,
            wraps,
            kcv: kcv(&root, cid, input.period),
            read_auth_seed: read_auth_seed(&root, &salt, cid),
            history_link: input
                .back
                .map(|b| seal_history_link(&hs, cid, &input.prev, b.ck, b.hs)),
            history_secret: hs,
            root: Zeroizing::new(root),
            repair_wraps: Vec::new(),
            voided: Vec::new(),
            fresh: Vec::new(),
            repair_parts: 0,
        }
    }

    /// the 8.1 body; the read-auth public key is the profile's, from the read-auth seed. a repair counts its
    /// kind 4 wrap parts and its voided epoch link part, all under its parts root
    pub fn header(&self, display_epoch: u32, read_auth: [u8; 32]) -> RekeyHeader {
        let part_count = if self.kind == KIND_REPAIR {
            usize::from(self.repair_parts)
        } else {
            self.parts.len()
        };
        RekeyHeader {
            salt: self.salt,
            kind: self.kind,
            display_epoch,
            depth: self.depth,
            wrap_count: (self.wraps.len() + self.repair_wraps.len()) as u32,
            part_count: part_count as u16,
            parts_root: self.parts_root,
            read_auth,
            kcv: self.kcv,
            history_link: self.history_link,
        }
    }

    /// what the next rekey's history link carries back from this epoch, entry id epoch: its content key
    /// and history secret, both from this rekey, so the pair cannot come from two epochs
    pub fn back_keys(&self, cid: &Cid, epoch: Id) -> (Zeroizing<Key>, Zeroizing<Key>) {
        let er = Er {
            epoch,
            period: self.period,
        };
        let ck = EpochKeys::derive(&self.root, cid, &er).content;
        (ck, self.history_secret.clone())
    }

    pub fn reference(&self) -> RekeyRef {
        RekeyRef {
            kind: self.kind,
            depth: self.depth,
            salt: self.salt,
            prev: self.prev,
            period: self.period,
            kcv: self.kcv,
            link: self.history_link.is_some(),
            wrap_count: (self.wraps.len() + self.repair_wraps.len()) as u32,
        }
    }
}

/// a voided epoch a repair carries on (history on): its entry id and Rekey::back_keys of its rekey
#[derive(Clone, Copy)]
pub struct Voided<'a> {
    pub epoch: Id,
    pub ck: &'a Key,
    pub hs: &'a Key,
}

/// what a repair keys: members after it, nodes it must not wrap under, the fresh nodes
struct RepairPlan {
    count: Vec<u32>,
    hot: Vec<bool>,
    fresh: Vec<u32>,
}

/// what a member needs of a rekey: its header fields and the entry's prev and period
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RekeyRef {
    pub kind: u8,
    pub depth: u8,
    pub salt: [u8; 16],
    pub prev: Id,
    pub period: u32,
    pub kcv: [u8; 16],
    /// whether the header carries a history link
    pub link: bool,
    /// the header's wrap count: a member takes no more wraps than it
    pub wrap_count: u32,
}

impl RekeyRef {
    pub fn new(h: &RekeyHeader, prev: Id, period: u32) -> Self {
        RekeyRef {
            kind: h.kind,
            depth: h.depth,
            salt: h.salt,
            prev,
            period,
            kcv: h.kcv,
            link: h.history_link.is_some(),
            wrap_count: h.wrap_count,
        }
    }
}

/// the whole tree on a keeper-capable device. a free leaf holds no key; every other node does once the
/// tree is keyed. keys are held at their own period and ticked when read.
#[derive(Clone)]
pub struct KeeperTree {
    cid: Cid,
    /// from the genesis, never from the blob
    mode: Mode,
    history: History,
    depth: u8,
    period: u32,
    /// by node id, index 0 unused
    keys: Zeroizing<Vec<Key>>,
    at: Vec<u32>,
    /// members under each node
    count: Vec<u32>,
    /// the period of the last rekey this device made or holds; a reload takes the blob's period
    rekeyed: Option<u32>,
    /// bit i: node 2^i still holds a root a grow kept (8.9). a reload takes every such node as one
    old_roots: u32,
}

impl KeeperTree {
    /// the first keying of a new tree (kind 3) with these leaves taken; fresh holds one key per node,
    /// ascending by node id
    pub fn first_keying(
        cid: Cid,
        mode: Mode,
        history: History,
        depth: u8,
        leaves: &[u32],
        fresh: &[Key],
        input: &RekeyInput,
    ) -> Result<(Self, Rekey)> {
        Self::keyed(cid, mode, history, depth, leaves, fresh, input, true)
    }

    /// a rebuild (kind 3, 7.4) of a tree that holds only these leaves, resting on the epoch input.prev's
    /// chain is in (with history on, input.back holds that epoch's back keys). the keeper's fallback after a
    /// void it cannot repair in place (8.2): its tree is the voided branch's, so the members come from the
    /// resolved chain, not from the tree, and every key is fresh: nothing a voided branch or a removed leaf
    /// held wraps anything
    pub fn rebuild_from(
        cid: Cid,
        mode: Mode,
        history: History,
        depth: u8,
        leaves: &[u32],
        fresh: &[Key],
        input: &RekeyInput,
    ) -> Result<(Self, Rekey)> {
        if leaves.is_empty() {
            return Err(Error::Value);
        }
        Self::keyed(cid, mode, history, depth, leaves, fresh, input, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn keyed(
        cid: Cid,
        mode: Mode,
        history: History,
        depth: u8,
        leaves: &[u32],
        fresh: &[Key],
        input: &RekeyInput,
        first: bool,
    ) -> Result<(Self, Rekey)> {
        let cap = capacity(depth)?;
        history.check_period(input.period)?;
        if leaves.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Order);
        }
        if leaves.iter().any(|&j| j >= cap) {
            return Err(Error::Value);
        }
        let n = 2 * cap as usize;
        let mut t = KeeperTree {
            cid,
            mode,
            history,
            depth,
            period: input.period,
            keys: Zeroizing::new(vec![[0u8; 32]; n]),
            at: vec![input.period; n],
            count: vec![0; n],
            rekeyed: None,
            old_roots: 0,
        };
        for &j in leaves {
            t.add_count(cap + j, 1);
        }
        let r = t.rebuild_as(fresh, input, first)?;
        Ok((t, r))
    }

    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn history(&self) -> History {
        self.history
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn period(&self) -> u32 {
        self.period
    }

    pub fn capacity(&self) -> u32 {
        1 << self.depth
    }

    pub fn members(&self) -> u32 {
        self.count[1]
    }

    pub fn is_member(&self, leaf: u32) -> bool {
        leaf < self.capacity() && self.count[(self.capacity() + leaf) as usize] == 1
    }

    /// members under node v, 0 for a node outside the tree
    pub fn members_under(&self, v: u32) -> u32 {
        self.count
            .get(v as usize)
            .copied()
            .filter(|_| v != 0)
            .unwrap_or(0)
    }

    fn add_count(&mut self, leaf_node: u32, delta: i32) {
        let mut v = leaf_node;
        while v >= 1 {
            let c = &mut self.count[v as usize];
            *c = if delta > 0 { *c + 1 } else { *c - 1 };
            v >>= 1;
        }
    }

    fn check_period(&self, p: u32) -> Result<()> {
        self.history.check_period(p)?;
        if p < self.period {
            return Err(Error::Period);
        }
        Ok(())
    }

    /// the period, and the link exactly when history is on and this is not the first keying
    fn check_input(&self, input: &RekeyInput, first: bool) -> Result<()> {
        self.check_period(input.period)?;
        self.history.check_link(input.back.is_some(), first)
    }

    /// the taken leaves as a bit map: leaf j is bit j % 8 of byte j / 8
    fn taken_map(&self) -> Vec<u8> {
        let cap = self.capacity() as usize;
        let mut map = vec![0u8; cap.div_ceil(8)];
        for j in 0..cap {
            if self.count[cap + j] == 1 {
                map[j / 8] |= 1 << (j % 8);
            }
        }
        map
    }

    /// op = H(LBL("rekey op") || depth || taken leaves || removed count and leaves || joined count,
    /// leaves and keys || period || held count, then per held wrap key its child and key), all before the
    /// rekey: what a fresh key is bound to besides kind, prev and node. held are the keys at the rekey's
    /// period that wraps go under and the rekey does not draw, ascending by child
    fn op(&self, removed: &[u32], joined: &[(u32, Key)], p: u32, held: &[(u32, Key)]) -> [u8; 32] {
        self.op_hash(removed, joined, p, held).finalize().into()
    }

    fn op_hash(&self, removed: &[u32], joined: &[(u32, Key)], p: u32, held: &[(u32, Key)]) -> Sha256 {
        let mut d = Sha256::new();
        d.update(lbl("rekey op"));
        d.update([self.depth]);
        d.update(self.taken_map());
        d.update((removed.len() as u32).to_be_bytes());
        for j in removed {
            d.update(j.to_be_bytes());
        }
        d.update((joined.len() as u32).to_be_bytes());
        for (j, k) in joined {
            d.update(j.to_be_bytes());
            d.update(k);
        }
        d.update(p.to_be_bytes());
        d.update((held.len() as u32).to_be_bytes());
        for (c, k) in held {
            d.update(c.to_be_bytes());
            d.update(k);
        }
        d
    }

    /// kind 2: op over the restated and pending removals, no joins, the period and every version a repair
    /// wrap goes under (ascending by child, then key), then the fresh node count u32 and the fresh nodes u32,
    /// ascending. two views of the branches give two ops, so a replayed draw repeats no key
    fn repair_op(&self, removed: &[u32], p: u32, held: &[(u32, Key)], fresh: &[u32]) -> [u8; 32] {
        let mut d = self.op_hash(removed, &[], p, held);
        d.update((fresh.len() as u32).to_be_bytes());
        for v in fresh {
            d.update(v.to_be_bytes());
        }
        d.finalize().into()
    }

    /// the key of node v ticked to period p. a free leaf's key is public (the zero key ticked): it is given so
    /// a check can see no stale leaf key is left, and whatever wraps to a node checks is_member first, as the
    /// cover wraps do
    pub fn key_at(&self, v: u32, p: u32) -> Result<Zeroizing<Key>> {
        let i = v as usize;
        if v == 0 || i >= self.keys.len() {
            return Err(Error::Value);
        }
        let held = self.at[i];
        self.history.check_period(p)?;
        if p < held {
            return Err(Error::Period);
        }
        tick_n(&self.cid, &self.keys[i], p - held)
    }

    /// a member's path keys at period p, leaf first, as a join packet carries them
    pub fn path_keys(&self, leaf: u32, p: u32) -> Result<Zeroizing<Vec<Key>>> {
        if !self.is_member(leaf) {
            return Err(Error::NotHeld);
        }
        self.check_period(p)?;
        let mut out = Zeroizing::new(Vec::with_capacity(self.depth as usize + 1));
        for v in path(self.depth, leaf)? {
            out.push(*self.key_at(v, p)?);
        }
        Ok(out)
    }

    /// ticks every key to period p, so no key of an older period stays on the device
    pub fn advance(&mut self, p: u32) -> Result<()> {
        self.check_period(p)?;
        let mut keys = self.keys.clone();
        for v in 1..keys.len() {
            if self.at[v] != p && (v < self.capacity() as usize || self.count[v] == 1) {
                keys[v] = *self.key_at(v as u32, p)?;
            }
        }
        self.keys = keys;
        for a in self.at.iter_mut().skip(1) {
            *a = p;
        }
        self.period = p;
        Ok(())
    }

    /// the k-th free leaf, k = r mod the free count, ascending by leaf; the caller gives r at random
    pub fn free_leaf(&self, r: u64) -> Result<u32> {
        let cap = self.capacity();
        let free = |v: u32| (1u32 << (self.depth as u32 - level(v))) - self.count[v as usize];
        let total = free(1);
        if total == 0 {
            return Err(Error::Cap);
        }
        let mut k = (r % u64::from(total)) as u32;
        let mut v = 1;
        while v < cap {
            let l = free(2 * v);
            if k < l {
                v *= 2;
            } else {
                k -= l;
                v = 2 * v + 1;
            }
        }
        Ok(v - cap)
    }

    /// history off: period p already had a rekey. the nodes a later rekey of p left alone still hold the
    /// keys an earlier one wrapped under, so a plain join would open the period's earlier epochs (8.2)
    pub fn period_rekeyed(&self, p: u32) -> bool {
        self.history == History::Off && self.rekeyed == Some(p)
    }

    /// history off: a public join at leaf in period p goes into a path rekey when p already had a rekey
    /// history off: a public join at leaf in period p goes into a path rekey when p already had a rekey, or
    /// when an old root a grow kept is on its path: the joiner would hold that root at p and read what members
    /// not yet past the grow still send in the old epoch (8.9)
    pub fn join_needs_rekey(&self, leaf: u32, p: u32) -> bool {
        let d = u32::from(self.depth);
        let below_old = (1..d).any(|i| self.old_roots >> i & 1 == 1 && leaf >> (d - i) == 0);
        self.period_rekeyed(p) || self.history == History::Off && below_old
    }

    /// a fresh key on a node of the left edge ends the old root it held
    fn freshen(&mut self, v: u32) {
        if v.is_power_of_two() {
            self.old_roots &= !v;
        }
    }

    /// public trees: puts a member at a free leaf with its fresh leaf key; returns its path keys at
    /// period p. a zero key is refused: the state blob reads a zero leaf key as a free leaf. a private
    /// tree joins through path_rekey, and so does a public one where join_needs_rekey says so
    pub fn join(&mut self, leaf: u32, leaf_key: &Key, p: u32) -> Result<Zeroizing<Vec<Key>>> {
        let v = leaf_node(self.depth, leaf)?;
        if self.mode != Mode::Public || self.is_member(leaf) || leaf_key == &[0u8; 32] {
            return Err(Error::Value);
        }
        if self.join_needs_rekey(leaf, p) {
            return Err(Error::Value);
        }
        self.check_period(p)?;
        for u in path(self.depth, leaf)?.into_iter().skip(1) {
            self.key_at(u, p)?;
        }
        self.keys[v as usize] = *leaf_key;
        self.at[v as usize] = p;
        self.add_count(v, 1);
        self.period = p;
        self.path_keys(leaf, p)
    }

    /// the current key of a member's leaf, which a rebuild seals to it
    pub fn leaf_key(&self, leaf: u32) -> Result<Zeroizing<Key>> {
        if !self.is_member(leaf) {
            return Err(Error::NotHeld);
        }
        self.key_at(self.capacity() + leaf, self.period)
    }

    /// kind 3: a fresh key for every node, ascending by node id, every inner node wrapped under both
    /// children. members get their new leaf keys from the rebuild seals (10.6)
    pub fn rebuild(&mut self, fresh: &[Key], input: &RekeyInput) -> Result<Rekey> {
        self.rebuild_as(fresh, input, false)
    }

    fn rebuild_as(&mut self, fresh: &[Key], input: &RekeyInput, first: bool) -> Result<Rekey> {
        self.check_input(input, first)?;
        // history on: a rebuild reads no key_at, so its period is checked here too
        self.history.check_period(input.period)?;
        let cap = self.capacity();
        if fresh.len() != 2 * cap as usize - 1 {
            return Err(Error::Value);
        }
        // a blob reads a zero leaf key as a free leaf
        if (cap..2 * cap).any(|v| self.count[v as usize] == 1 && fresh[v as usize - 1] == [0u8; 32]) {
            return Err(Error::Value);
        }
        // every wrap of a rebuild goes under a fresh key: nothing held
        let op = self.op(&[], &[], input.period, &[]);
        let new = Zeroizing::new(
            (1..2 * cap)
                .map(|v| {
                    let draw = &fresh[v as usize - 1];
                    fresh_key(draw, &input.salt, &self.cid, KIND_REBUILD, &input.prev, v, &op)
                })
                .collect::<Vec<Key>>(),
        );
        let salt = rekey_salt(&new[0], &input.salt);
        let mut wraps = Vec::with_capacity(2 * (cap as usize - 1));
        for v in 1..cap {
            for c in [2 * v, 2 * v + 1] {
                wraps.push(Wrap::seal(
                    &new[c as usize - 1],
                    &salt,
                    &self.cid,
                    KIND_REKEY,
                    &input.prev,
                    c,
                    &new[v as usize - 1],
                ));
            }
        }
        for v in 1..2 * cap {
            let i = v as usize;
            let free_leaf = v >= cap && self.count[i] == 0;
            self.keys[i] = if free_leaf { [0u8; 32] } else { new[i - 1] };
            self.at[i] = input.period;
        }
        self.period = input.period;
        self.rekeyed = Some(input.period);
        self.old_roots = 0;
        let mut r = Rekey::finish(&self.cid, KIND_REBUILD, self.depth, input, salt, wraps, new[0]);
        r.fresh = (1..cap).collect();
        Ok(r)
    }

    /// every ancestor of the removed leaves, ascending by node id: the fresh keys a removal takes
    pub fn remove_nodes(&self, leaves: &[u32]) -> Result<Vec<u32>> {
        self.path_nodes(leaves, &[])
    }

    /// every ancestor of the removed and the joined leaves, ascending by node id: the fresh keys a path
    /// rekey takes. removed leaves are members, joined ones free, each list strictly ascending
    pub fn path_nodes(&self, removed: &[u32], joined: &[u32]) -> Result<Vec<u32>> {
        if removed.is_empty() && joined.is_empty() {
            return Err(Error::Order);
        }
        if removed.windows(2).any(|w| w[0] >= w[1]) || joined.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Order);
        }
        let cap = self.capacity();
        let mut mark = vec![false; cap as usize];
        for &j in removed {
            if !self.is_member(j) {
                return Err(Error::NotHeld);
            }
        }
        for &j in joined {
            if j >= cap || self.is_member(j) {
                return Err(Error::Value);
            }
        }
        for &j in removed.iter().chain(joined) {
            let mut v = (cap + j) >> 1;
            while v >= 1 && !mark[v as usize] {
                mark[v as usize] = true;
                v >>= 1;
            }
        }
        Ok((1..cap).filter(|&v| mark[v as usize]).collect())
    }

    /// kind 1: removes the leaves
    pub fn remove(&mut self, leaves: &[u32], fresh: &[Key], input: &RekeyInput) -> Result<Rekey> {
        self.path_rekey(leaves, &[], fresh, input)
    }

    /// kind 1: removes and joins leaves. every ancestor gets a fresh key, in the order of path_nodes,
    /// wrapped under each child that has a member under it who held the tree before and stays. removed
    /// leaves keep no key; joiners take their path from path_keys (the join packet), so a join has the
    /// shape of a removal of that leaf
    pub fn path_rekey(
        &mut self,
        removed: &[u32],
        joined: &[(u32, Key)],
        fresh: &[Key],
        input: &RekeyInput,
    ) -> Result<Rekey> {
        let leaves: Vec<u32> = joined.iter().map(|(j, _)| *j).collect();
        let nodes = self.path_nodes(removed, &leaves)?;
        self.rekey_nodes(&nodes, removed, joined, fresh, input)
    }

    /// kind 1 with nothing removed or joined (the rekey of a link reset, 10.8): node 1 alone takes a fresh
    /// key, wrapped under nodes 2 and 3 where a member sits below. every member keeps its path and applies it
    /// as any path rekey; whoever held only the old root's keys (a reader capsule) is cut off
    pub fn root_rekey(&mut self, fresh: &[Key], input: &RekeyInput) -> Result<Rekey> {
        if self.members() == 0 {
            return Err(Error::Value);
        }
        self.rekey_nodes(&[1], &[], &[], fresh, input)
    }

    fn rekey_nodes(
        &mut self,
        nodes: &[u32],
        removed: &[u32],
        joined: &[(u32, Key)],
        fresh: &[Key],
        input: &RekeyInput,
    ) -> Result<Rekey> {
        let nodes = nodes.to_vec();
        if fresh.len() != nodes.len() || joined.iter().any(|(_, k)| k == &[0u8; 32]) {
            return Err(Error::Value);
        }
        self.check_input(input, false)?;
        let p = input.period;
        let cap = self.capacity();
        // members who held the tree before and stay
        let mut count = self.count.clone();
        for &j in removed {
            let mut v = cap + j;
            while v >= 1 {
                count[v as usize] -= 1;
                v >>= 1;
            }
        }
        // the held keys the wraps go under: children of fresh nodes that are not fresh and have a member
        // under them who stays
        let fresh_set: BTreeSet<u32> = nodes.iter().copied().collect();
        let mut held: Zeroizing<Vec<(u32, Key)>> = Zeroizing::new(Vec::new());
        for &v in &nodes {
            for c in [2 * v, 2 * v + 1] {
                if count[c as usize] != 0 && !fresh_set.contains(&c) {
                    held.push((c, *self.key_at(c, p)?));
                }
            }
        }
        held.sort_unstable_by_key(|x| x.0);
        let op = self.op(removed, joined, p, &held);
        let derived = Zeroizing::new(
            nodes
                .iter()
                .zip(fresh)
                .map(|(&v, f)| fresh_key(f, &input.salt, &self.cid, KIND_PATH, &input.prev, v, &op))
                .collect::<Vec<Key>>(),
        );
        // node 1 comes first: its fresh key is the new root
        let salt = rekey_salt(&derived[0], &input.salt);
        let new: BTreeMap<u32, &Key> = nodes.iter().copied().zip(derived.iter()).collect();
        let mut wraps = Vec::new();
        for (&v, k) in new.iter().rev() {
            for c in [2 * v, 2 * v + 1] {
                if count[c as usize] == 0 {
                    continue;
                }
                let u = match new.get(&c) {
                    Some(f) => Zeroizing::new(**f),
                    None => {
                        let i = held.binary_search_by_key(&c, |x| x.0).map_err(|_| Error::Value)?;
                        Zeroizing::new(held[i].1)
                    }
                };
                wraps.push(Wrap::seal(&u, &salt, &self.cid, KIND_REKEY, &input.prev, c, k));
            }
        }
        for &j in removed {
            self.keys[(cap + j) as usize] = [0u8; 32];
        }
        for (&v, k) in new.iter() {
            self.keys[v as usize] = **k;
            self.at[v as usize] = p;
            self.freshen(v);
        }
        self.count = count;
        // a joiner's leaf key is bound to the rekey too, so a replayed draw never hands one leaf key to two
        // joiners in two branches
        for (j, k) in joined {
            let v = cap + j;
            self.keys[v as usize] = fresh_key(k, &input.salt, &self.cid, KIND_PATH, &input.prev, v, &op);
            self.at[v as usize] = p;
            self.add_count(v, 1);
        }
        self.period = p;
        self.rekeyed = Some(p);
        let mut r = Rekey::finish(&self.cid, KIND_PATH, self.depth, input, salt, wraps, derived[0]);
        r.fresh = nodes;
        Ok(r)
    }

    /// fresh keys a grow takes: node 1, then every node under the new node 3
    pub fn grow_fresh_count(&self) -> usize {
        1 << (self.depth as usize + 1)
    }

    /// kind 4: one level above the old root (8.9); fresh holds node 1, then the new half ascending by
    /// node id. the new half's leaves are free and keep no key
    pub fn grow(&mut self, fresh: &[Key], input: &RekeyInput) -> Result<Rekey> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::Cap);
        }
        if fresh.len() != self.grow_fresh_count() {
            return Err(Error::Value);
        }
        self.check_input(input, false)?;
        let p = input.period;
        let old_root = self.key_at(1, p)?;
        // the old root becomes node 2, the one held key a grow wraps under
        let op = self.op(&[], &[], p, &[(2, *old_root)]);
        let fk = |draw: &Key, v: u32| fresh_key(draw, &input.salt, &self.cid, KIND_GROW, &input.prev, v, &op);
        let d = self.depth + 1;
        let n = 2usize << d;
        let mut keys = Zeroizing::new(vec![[0u8; 32]; n]);
        let mut at = vec![p; n];
        let mut count = vec![0u32; n];
        for v in 1..self.keys.len() as u32 {
            let nv = grow_map(v)? as usize;
            keys[nv] = self.keys[v as usize];
            at[nv] = self.at[v as usize];
            count[nv] = self.count[v as usize];
        }
        count[1] = count[2];
        keys[1] = fk(&fresh[0], 1);
        let mut i = 1;
        for l in 1..=u32::from(d) {
            let first = 3u32 << (l - 1);
            for v in first..first + (1 << (l - 1)) {
                // the new half's leaves are free
                keys[v as usize] = if l == u32::from(d) {
                    [0u8; 32]
                } else {
                    fk(&fresh[i], v)
                };
                i += 1;
            }
        }
        let (root, k3) = (Zeroizing::new(keys[1]), Zeroizing::new(keys[3]));
        let salt = rekey_salt(&root, &input.salt);
        let wraps = vec![
            Wrap::seal(&old_root, &salt, &self.cid, KIND_REKEY, &input.prev, 2, &root),
            Wrap::seal(&k3, &salt, &self.cid, KIND_REKEY, &input.prev, 3, &root),
        ];
        self.keys = keys;
        self.at = at;
        self.count = count;
        self.depth = d;
        self.period = p;
        self.rekeyed = Some(p);
        // node 2^i moves to 2^(i+1), and the old root is node 2
        self.old_roots = self.old_roots << 1 | 2;
        let mut r = Rekey::finish(&self.cid, KIND_GROW, d, input, salt, wraps, *root);
        // node 1 and the inner nodes of the new half under node 3
        r.fresh = (1..1u32 << d)
            .filter(|&v| v == 1 || v >> (level(v) - 1) == 3)
            .collect();
        Ok(r)
    }

    /// the leaves a repair removes (FK-6, 8.2, Amendment 39): the restated removals and the pending ones,
    /// ascending, once each. pending: every leaf whose removal, leave or ban is at or below the base, from
    /// the keeper's record; its path rekey went out only in a voided branch or not yet. without them a member
    /// a voided rekey shut out would open the repair with the leaf key it held. a pending leaf that is no
    /// member at the base is out already and left aside; a restated one that is no member is refused
    /// (NotHeld). a voided removal the restate refused is in neither list: that member stays
    pub fn repair_removals(&self, restated: &[u32], pending: &[u32]) -> Result<Vec<u32>> {
        if restated.iter().any(|&j| !self.is_member(j)) {
            return Err(Error::NotHeld);
        }
        let mut out: Vec<u32> = restated
            .iter()
            .chain(pending.iter().filter(|&&j| self.is_member(j)))
            .copied()
            .collect();
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// the nodes a repair (FK-6) gives fresh keys, ascending: every inner node whose key changed after the
    /// base in any voided state, every ancestor of a leaf that held keys in one but is no member after the
    /// repair, and their ancestors. self is the tree at the base, states the tree after every voided rekey or
    /// join of either branch, removed the restated and pending removals (repair_removals; a voided rollover's
    /// old leaf among them), joined every newcomer of a voided branch, each shut out. A state's newcomer
    /// left out of joined is refused (Value): a keeper that lacks a branch's joins rebuilds instead (7.4)
    pub fn repair_nodes(
        &self,
        states: &[&KeeperTree],
        removed: &[u32],
        joined: &[u32],
        p: u32,
    ) -> Result<Vec<u32>> {
        Ok(self.repair_plan(states, removed, joined, p)?.fresh)
    }

    fn repair_plan(
        &self,
        states: &[&KeeperTree],
        removed: &[u32],
        joined: &[u32],
        p: u32,
    ) -> Result<RepairPlan> {
        if states.is_empty() {
            return Err(Error::Value);
        }
        if states.len() > REPAIR_LIMIT {
            return Err(Error::Cap);
        }
        if removed.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Order);
        }
        if removed.iter().any(|&j| !self.is_member(j)) {
            return Err(Error::NotHeld);
        }
        // every newcomer of a voided branch is named, free at the base, and shut out, public or private
        if joined.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Order);
        }
        if joined.iter().any(|&j| j >= self.capacity() || self.is_member(j)) {
            return Err(Error::Value);
        }
        self.check_period(p)?;
        for s in states {
            if s.cid != self.cid || s.mode != self.mode || s.history != self.history {
                return Err(Error::Value);
            }
            // a voided grow needs the renumbering of 8.9 first: not built
            if s.depth != self.depth {
                return Err(Error::Unsupported);
            }
            s.check_period(p)?;
        }
        let cap = self.capacity();
        // a state's newcomer the keeper does not name: it cannot tell what it missed, so it rebuilds (7.4)
        for s in states {
            if (0..cap).any(|j| s.is_member(j) && !self.is_member(j) && joined.binary_search(&j).is_err()) {
                return Err(Error::Value);
            }
        }
        let mut count = self.count.clone();
        for &j in removed {
            let mut v = cap + j;
            while v >= 1 {
                count[v as usize] -= 1;
                v >>= 1;
            }
        }
        let all = || core::iter::once(self).chain(states.iter().copied());
        let mut hot = vec![false; 2 * cap as usize];
        // a named newcomer is hot whether or not a state shows it
        for &j in joined {
            let mut u = cap + j;
            while u >= 1 && !hot[u as usize] {
                hot[u as usize] = true;
                u >>= 1;
            }
        }
        for t in all() {
            for v in cap..2 * cap {
                if t.count[v as usize] == 1 && count[v as usize] == 0 {
                    let mut u = v;
                    while u >= 1 && !hot[u as usize] {
                        hot[u as usize] = true;
                        u >>= 1;
                    }
                }
            }
        }
        // a member's leaf key changed in a branch (a voided rebuild) would leave it with a leaf key the
        // keeper does not hold: not built
        for v in cap..2 * cap {
            if count[v as usize] == 1 {
                let base = self.key_at(v, p)?;
                for s in states {
                    if s.count[v as usize] == 1 && *s.key_at(v, p)? != *base {
                        return Err(Error::Unsupported);
                    }
                }
            }
        }
        let mut mark: Vec<bool> = hot[..cap as usize].to_vec();
        for v in 1..cap {
            if !mark[v as usize] {
                let base = self.key_at(v, p)?;
                for s in states {
                    if *s.key_at(v, p)? != *base {
                        mark[v as usize] = true;
                        break;
                    }
                }
            }
        }
        for v in (2..cap).rev() {
            if mark[v as usize] {
                mark[(v >> 1) as usize] = true;
            }
        }
        // a repair that leaves no member wraps nothing: the keeper rebuilds
        if count[1] == 0 {
            return Err(Error::Value);
        }
        let fresh: Vec<u32> = (1..cap).filter(|&v| mark[v as usize]).collect();
        if fresh.is_empty() {
            return Err(Error::Order);
        }
        // node 1 first: its fresh key is the root
        if fresh[0] != 1 {
            return Err(Error::Value);
        }
        Ok(RepairPlan { count, hot, fresh })
    }

    /// kind 2 (FK-6): fresh keys for repair_nodes, in that order. a fresh node is wrapped under every
    /// version its non-hot children had from the base on, and under the fresh key of a child on the path
    /// of a leaf that is no member after the repair, so no key such a leaf held is ever a wrapping key.
    /// history on, voided holds every voided epoch, each sealed into one voided epoch link item
    pub fn repair(
        &mut self,
        states: &[&KeeperTree],
        removed: &[u32],
        joined: &[u32],
        fresh: &[Key],
        input: &RekeyInput,
        voided: &[Voided],
    ) -> Result<Rekey> {
        self.check_input(input, false)?;
        let p = input.period;
        let plan = self.repair_plan(states, removed, joined, p)?;
        if fresh.len() != plan.fresh.len() {
            return Err(Error::Value);
        }
        let mut ids: Vec<Id> = voided.iter().map(|x| x.epoch).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Order);
        }
        match self.history {
            History::Off if !voided.is_empty() => return Err(Error::Value),
            History::On if voided.is_empty() => return Err(Error::Value),
            _ => {}
        }
        if voided.len() > REPAIR_LIMIT {
            return Err(Error::Cap);
        }
        // the versions the wraps go under: every distinct key a non-hot child with members after the repair had
        // in the base or a state, at p
        let trees = || core::iter::once(&*self).chain(states.iter().copied());
        let wrapped = |c: u32| plan.count[c as usize] != 0 && !plan.hot[c as usize];
        let children = || {
            plan.fresh
                .iter()
                .flat_map(|&v| [2 * v, 2 * v + 1])
                .filter(|&c| wrapped(c))
        };
        let most: usize = children()
            .map(|c| trees().filter(|t| t.count[c as usize] > 0).count())
            .sum();
        let mut held: Zeroizing<Vec<(u32, Key)>> = Zeroizing::new(Vec::with_capacity(most));
        for c in children() {
            let from = held.len();
            for t in trees() {
                if t.count[c as usize] > 0 {
                    let u = t.key_at(c, p)?;
                    if !held[from..].iter().any(|x| x.1 == *u) {
                        held.push((c, *u));
                    }
                }
            }
        }
        held.sort_unstable();
        let op = self.repair_op(removed, p, &held, &plan.fresh);
        let derived = Zeroizing::new(
            plan.fresh
                .iter()
                .zip(fresh)
                .map(|(&v, f)| fresh_key(f, &input.salt, &self.cid, KIND_REPAIR, &input.prev, v, &op))
                .collect::<Vec<Key>>(),
        );
        // node 1 is always fresh and first: its key is the new root
        let salt = rekey_salt(&derived[0], &input.salt);
        let new: BTreeMap<u32, &Key> = plan.fresh.iter().copied().zip(derived.iter()).collect();
        let mut wraps = Vec::new();
        for (&v, k) in new.iter() {
            for c in [2 * v, 2 * v + 1] {
                if plan.count[c as usize] == 0 {
                    continue;
                }
                if plan.hot[c as usize] {
                    let f = new.get(&c).ok_or(Error::Value)?;
                    wraps.push(RepairWrap::seal(f, &salt, &self.cid, &input.prev, c, k));
                    continue;
                }
                let from = held.partition_point(|x| x.0 < c);
                for (_, u) in held[from..].iter().take_while(|x| x.0 == c) {
                    wraps.push(RepairWrap::seal(u, &salt, &self.cid, &input.prev, c, k));
                }
            }
        }
        // by child, hint, then ciphertext (8.3): the bytes of the item
        wraps.sort_unstable_by_key(|a| a.encode());
        // keyed from the repair's history secret, which the chain hands every later joiner
        let hs = history_secret(&derived[0], &salt, &self.cid, &input.prev);
        let mut items: Vec<[u8; VOIDED_LEN]> = voided
            .iter()
            .map(|x| seal_voided_link(&hs, &salt, &self.cid, &x.epoch, x.ck, x.hs))
            .collect();
        items.sort_unstable_by(|a, b| a[..32].cmp(&b[..32]));
        // the header commits to every part (8.1, 8.4); taken before the tree changes, so a refusal leaves it
        let bodies = crate::part::repair_bodies(&wraps, &items)?;
        let parts_root = crate::part::root_of(&bodies);
        let repair_parts = u16::try_from(bodies.len()).map_err(|_| Error::Cap)?;
        let cap = self.capacity();
        for &j in removed {
            self.keys[(cap + j) as usize] = [0u8; 32];
        }
        for (&v, k) in new.iter() {
            self.keys[v as usize] = **k;
            self.at[v as usize] = p;
            self.freshen(v);
        }
        self.count = plan.count;
        self.period = p;
        self.rekeyed = Some(p);
        let mut r = Rekey::finish(
            &self.cid,
            KIND_REPAIR,
            self.depth,
            input,
            salt,
            Vec::new(),
            derived[0],
        );
        r.repair_wraps = wraps;
        r.voided = items;
        r.fresh = new.keys().copied().collect();
        r.parts_root = parts_root;
        r.repair_parts = repair_parts;
        Ok(r)
    }

    /// state blob: version, cid, blob type, depth, period, the taken leaves as a bit map (leaf j is bit
    /// j % 8 of byte j / 8), then per node its period and key; a free leaf is a zero key at period 0
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let cap = self.capacity() as usize;
        let mut v = Zeroizing::new(Vec::with_capacity(39 + cap.div_ceil(8) + 36 * self.keys.len()));
        v.put_u8(BLOB_VERSION);
        v.put(&self.cid);
        v.put_u8(BLOB_KEEPER);
        v.put_u8(self.depth);
        v.put_u32(self.period);
        v.put(&self.taken_map());
        for i in 1..self.keys.len() {
            let free = i >= cap && self.count[i] == 0;
            v.put_u32(if free { 0 } else { self.at[i] });
            v.put(&self.keys[i]);
        }
        v
    }

    pub fn from_bytes(cid: &Cid, mode: Mode, history: History, b: &[u8]) -> Result<Self> {
        if b.len() > crate::caps::STATE_BLOB {
            return Err(Error::Cap);
        }
        let mut r = Reader::new(b);
        if r.u8()? != BLOB_VERSION {
            return Err(Error::Blob);
        }
        let c: Cid = r.array()?;
        if &c != cid || r.u8()? != BLOB_KEEPER {
            return Err(Error::Blob);
        }
        let depth = r.u8()?;
        let cap = capacity(depth)? as usize;
        let period = r.u32()?;
        history.check_period(period)?;
        let map = r.bytes(cap.div_ceil(8))?;
        if r.remaining() != 36 * (2 * cap - 1) {
            return Err(Error::Truncated);
        }
        if (cap..8 * map.len()).any(|j| map[j / 8] >> (j % 8) & 1 == 1) {
            return Err(Error::Reserved);
        }
        let n = 2 * cap;
        let mut keys = Zeroizing::new(vec![[0u8; 32]; n]);
        let mut at = vec![0u32; n];
        let mut count = vec![0u32; n];
        for i in 1..n {
            at[i] = r.u32()?;
            keys[i] = r.array()?;
            if at[i] > period {
                return Err(Error::Period);
            }
            if i < cap {
                continue;
            }
            let j = i - cap;
            let zero = keys[i] == [0u8; 32];
            // a taken leaf holds a key, a free one holds none
            if map[j / 8] >> (j % 8) & 1 == 1 {
                if zero {
                    return Err(Error::Value);
                }
                count[i] = 1;
            } else if !zero || at[i] != 0 {
                return Err(Error::Value);
            }
        }
        r.finish()?;
        for i in (1..cap).rev() {
            count[i] = count[2 * i] + count[2 * i + 1];
        }
        Ok(KeeperTree {
            cid: *cid,
            mode,
            history,
            depth,
            period,
            keys,
            at,
            count,
            // the blob does not say whether its period had a rekey: take it that it had
            rekeyed: Some(period),
            // nor which nodes of the left edge still hold a root a grow kept: take it that every inner one does
            old_roots: (1u32 << depth) - 2,
        })
    }
}

/// a member's path: its leaf and every key from the leaf to the root, at one period
#[derive(Clone)]
pub struct MemberPath {
    cid: Cid,
    /// from the genesis, never from the blob
    history: History,
    depth: u8,
    leaf: u32,
    period: u32,
    keys: Zeroizing<Vec<Key>>,
}

fn wrap_map(wraps: &[Wrap]) -> Result<BTreeMap<u32, &Wrap>> {
    let mut m = BTreeMap::new();
    for w in wraps {
        if m.insert(w.child, w).is_some() {
            return Err(Error::Order);
        }
    }
    Ok(m)
}

impl MemberPath {
    /// from a join packet's leaf, depth and path keys (leaf first) at period p
    pub fn from_join(
        cid: Cid,
        history: History,
        depth: u8,
        leaf: u32,
        period: u32,
        keys: &[Key],
    ) -> Result<Self> {
        leaf_node(depth, leaf)?;
        history.check_period(period)?;
        if keys.len() != depth as usize + 1 {
            return Err(Error::Value);
        }
        Ok(MemberPath {
            cid,
            history,
            depth,
            leaf,
            period,
            keys: Zeroizing::new(keys.to_vec()),
        })
    }

    /// after the tree's first keying (kind 3, no history link): as from_rebuild
    pub fn from_first_keying(
        cid: Cid,
        history: History,
        r: &RekeyRef,
        leaf: u32,
        leaf_key: &Key,
        wraps: &[Wrap],
    ) -> Result<Self> {
        Self::rebuilt(cid, history, true, r, leaf, leaf_key, wraps)
    }

    /// after a rebuild (kind 3): the leaf key from the member's seal, then the inner wraps up to the root
    pub fn from_rebuild(
        cid: Cid,
        history: History,
        r: &RekeyRef,
        leaf: u32,
        leaf_key: &Key,
        wraps: &[Wrap],
    ) -> Result<Self> {
        Self::rebuilt(cid, history, false, r, leaf, leaf_key, wraps)
    }

    fn rebuilt(
        cid: Cid,
        history: History,
        first: bool,
        r: &RekeyRef,
        leaf: u32,
        leaf_key: &Key,
        wraps: &[Wrap],
    ) -> Result<Self> {
        if r.kind != KIND_REBUILD {
            return Err(Error::Value);
        }
        history.check_period(r.period)?;
        history.check_link(r.link, first)?;
        let nodes = path(r.depth, leaf)?;
        let by = wrap_map(wraps)?;
        let mut keys = Zeroizing::new(Vec::with_capacity(nodes.len()));
        keys.push(*leaf_key);
        for c in &nodes[..nodes.len() - 1] {
            let w = by.get(c).ok_or(Error::NotHeld)?;
            let k = w.open(&keys[keys.len() - 1], &r.salt, &cid, KIND_REKEY, &r.prev)?;
            keys.push(*k);
        }
        let m = MemberPath {
            cid,
            history,
            depth: r.depth,
            leaf,
            period: r.period,
            keys,
        };
        m.check(r)?;
        Ok(m)
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn leaf(&self) -> u32 {
        self.leaf
    }

    pub fn period(&self) -> u32 {
        self.period
    }

    /// leaf first
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    pub fn root(&self) -> &Key {
        &self.keys[self.depth as usize]
    }

    pub fn nodes(&self) -> Vec<u32> {
        let mut v = (1u32 << self.depth) + self.leaf;
        let mut out = Vec::with_capacity(self.depth as usize + 1);
        while v >= 1 {
            out.push(v);
            v >>= 1;
        }
        out
    }

    /// the wrap bucket this member fetches beside the top part
    pub fn bucket(&self) -> u8 {
        if u32::from(self.depth) <= TOP_LEVELS {
            return TOP;
        }
        bucket((1u32 << self.depth) + self.leaf)
    }

    pub fn epoch_keys(&self, epoch: Id) -> EpochKeys {
        EpochKeys::derive(
            self.root(),
            &self.cid,
            &Er {
                epoch,
                period: self.period,
            },
        )
    }

    /// every key ticked to period p (history off, at each clock boundary). at most MAX_PATH_TICKS periods in
    /// one call, else Period before any tick (2.4): a member further behind steps there
    pub fn advance(&self, p: u32) -> Result<Self> {
        self.history.check_period(p)?;
        if p < self.period || p - self.period > MAX_PATH_TICKS {
            return Err(Error::Period);
        }
        // one spare slot: a grow pushes the new root here, and a reallocation would free the old path
        // unwiped
        let mut keys = Zeroizing::new(Vec::with_capacity(self.keys.len() + 1));
        for k in self.keys.iter() {
            keys.push(*tick_n(&self.cid, k, p - self.period)?);
        }
        Ok(MemberPath {
            keys,
            period: p,
            ..self.clone()
        })
    }

    fn check(&self, r: &RekeyRef) -> Result<()> {
        if !kcv_matches(self.root(), &self.cid, r.period, &r.kcv) {
            return Err(Error::Kcv);
        }
        Ok(())
    }

    /// a path rekey (kind 1) or a grow (kind 4) from the wraps this member fetched (the top part and its
    /// bucket, already checked against the parts root); the new root must match the KCV
    pub fn apply(&self, r: &RekeyRef, wraps: &[Wrap]) -> Result<Self> {
        if r.depth > MAX_DEPTH {
            return Err(Error::Value);
        }
        self.history.check_link(r.link, false)?;
        let by = wrap_map(wraps)?;
        let mut m = self.advance(r.period)?;
        match r.kind {
            KIND_GROW => {
                if u32::from(r.depth) != u32::from(m.depth) + 1 {
                    return Err(Error::Value);
                }
                let w = by.get(&2).ok_or(Error::NotHeld)?;
                let root = w.open(m.root(), &r.salt, &m.cid, KIND_REKEY, &r.prev)?;
                debug_assert!(m.keys.capacity() > m.keys.len());
                m.keys.push(*root);
                m.depth = r.depth;
            }
            KIND_PATH => {
                if r.depth != m.depth {
                    return Err(Error::Value);
                }
                let nodes = m.nodes();
                for (i, &c) in nodes.iter().enumerate().take(m.depth as usize) {
                    if let Some(w) = by.get(&c) {
                        let k = w.open(&m.keys[i], &r.salt, &m.cid, KIND_REKEY, &r.prev)?;
                        m.keys[i + 1] = *k;
                    } else if by.contains_key(&(c ^ 1)) {
                        // the parent is fresh but nothing is wrapped for this side: removed
                        return Err(Error::NotHeld);
                    }
                }
            }
            _ => return Err(Error::Unsupported),
        }
        m.check(r)?;
        Ok(m)
    }

    /// a repair rekey (kind 2, FK-6): each fresh ancestor opens with the repair wrap whose hint matches the
    /// version of the child this member holds, or the child's fresh key. the new root must match the KCV.
    /// wraps are every type 1 item of the top part and of the member's bucket, each part checked against the
    /// leaf list, none left out: a fresh node is also wrapped under its children's old versions, so a missing
    /// level is not seen here and leaves a stale key on a path that opens the root
    pub fn apply_repair(&self, r: &RekeyRef, wraps: &[RepairWrap]) -> Result<Self> {
        if r.kind != KIND_REPAIR {
            return Err(Error::Value);
        }
        // a repair over a voided grow renumbers first: not built
        if r.depth != self.depth {
            return Err(Error::Unsupported);
        }
        self.history.check_link(r.link, false)?;
        if wraps.len() > r.wrap_count as usize {
            return Err(Error::Cap);
        }
        if wraps
            .windows(2)
            .any(|w| (w[0].child, w[0].hint) > (w[1].child, w[1].hint))
        {
            return Err(Error::Order);
        }
        let mut by: BTreeMap<u32, Vec<&RepairWrap>> = BTreeMap::new();
        for w in wraps {
            by.entry(w.child).or_default().push(w);
        }
        let old = self.advance(r.period)?;
        let mut m = old.clone();
        let nodes = m.nodes();
        for (i, &c) in nodes.iter().enumerate().take(m.depth as usize) {
            let Some(ws) = by.get(&c) else {
                if by.contains_key(&(c ^ 1)) {
                    // the parent is fresh but nothing is wrapped for this side: removed
                    return Err(Error::NotHeld);
                }
                continue;
            };
            let mut held = Zeroizing::new(Vec::with_capacity(2));
            held.push(old.keys[i]);
            if m.keys[i] != old.keys[i] {
                held.push(m.keys[i]);
            }
            let mut err = Error::NotHeld;
            let mut got = None;
            'find: for w in ws {
                for u in held.iter() {
                    if w.hint == key_hint(u) {
                        match w.open(u, &r.salt, &m.cid, &r.prev) {
                            Ok(k) => {
                                got = Some(k);
                                break 'find;
                            }
                            Err(e) => err = e,
                        }
                    }
                }
            }
            m.keys[i + 1] = *got.ok_or(err)?;
        }
        m.check(r)?;
        Ok(m)
    }

    /// the key of node v on this path, None off it
    pub fn key_of(&self, v: u32) -> Option<&Key> {
        self.nodes().iter().position(|&n| n == v).map(|i| &self.keys[i])
    }

    /// a digest's kind 2 wraps (9.1, 8.9): the path renumbered to the digest's depth (leaf j stays leaf j, the
    /// levels above the held root are not held yet), every key ticked to the end period p, then each fresh
    /// ancestor opened from the child below it, leaf first. ctx is the end head's entry id, salt the digest's.
    /// a node above the held root that no wrap gives, or a parent wrapped for the sibling only (removed in the
    /// window), is NotHeld; the new root must match the digest's KCV at p
    pub fn apply_digest(
        &self,
        depth: u8,
        p: u32,
        salt: &[u8; 16],
        ctx: &Id,
        want_kcv: &[u8; 16],
        wraps: &[Wrap],
    ) -> Result<Self> {
        check_depth(depth)?;
        if depth < self.depth {
            return Err(Error::Value);
        }
        let by = wrap_map(wraps)?;
        let base = self.advance(p)?;
        // the full depth at once: a reallocation would free the old keys unwiped
        let mut held: Vec<Option<Zeroizing<Key>>> = Vec::with_capacity(depth as usize + 1);
        held.extend(base.keys.iter().map(|k| Some(Zeroizing::new(*k))));
        held.resize_with(depth as usize + 1, || None);
        let mut v = (1u32 << depth) + self.leaf;
        for i in 0..depth as usize {
            if let Some(w) = by.get(&v) {
                let k = held[i].as_ref().ok_or(Error::NotHeld)?;
                held[i + 1] = Some(w.open(k, salt, &self.cid, KIND_DIGEST, ctx)?);
            } else if by.contains_key(&(v ^ 1)) || held[i + 1].is_none() {
                // the parent is fresh but nothing is wrapped for this side: removed
                return Err(Error::NotHeld);
            }
            v >>= 1;
        }
        let mut keys = Zeroizing::new(Vec::with_capacity(depth as usize + 2));
        for k in held {
            keys.push(*k.ok_or(Error::NotHeld)?);
        }
        let m = MemberPath {
            cid: self.cid,
            history: self.history,
            depth,
            leaf: self.leaf,
            period: p,
            keys,
        };
        if !kcv_matches(m.root(), &m.cid, p, want_kcv) {
            return Err(Error::Kcv);
        }
        Ok(m)
    }

    /// state blob: version, cid, blob type, depth, leaf, period, the path keys leaf first
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(43 + 32 * self.keys.len()));
        v.put_u8(BLOB_VERSION);
        v.put(&self.cid);
        v.put_u8(BLOB_MEMBER);
        v.put_u8(self.depth);
        v.put_u32(self.leaf);
        v.put_u32(self.period);
        for k in self.keys.iter() {
            v.put(k);
        }
        v
    }

    pub fn from_bytes(cid: &Cid, history: History, b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != BLOB_VERSION {
            return Err(Error::Blob);
        }
        let c: Cid = r.array()?;
        if &c != cid || r.u8()? != BLOB_MEMBER {
            return Err(Error::Blob);
        }
        let depth = r.u8()?;
        let leaf = r.u32()?;
        let period = r.u32()?;
        leaf_node(depth, leaf)?;
        history.check_period(period)?;
        let mut keys = Zeroizing::new(Vec::with_capacity(depth as usize + 1));
        for _ in 0..=depth {
            keys.push(r.array()?);
        }
        r.finish()?;
        Ok(MemberPath {
            cid: *cid,
            history,
            depth,
            leaf,
            period,
            keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a grow pushes into the spare slot advance leaves, so the old path is never freed unwiped
    #[test]
    fn grow_push_keeps_the_buffer() {
        let cid = [5u8; 32];
        let keys: Vec<Key> = (0..4u8).map(|i| [i + 1; 32]).collect();
        let m = MemberPath::from_join(cid, History::Off, 3, 2, 0, &keys).unwrap();
        for p in [0u32, 3] {
            let mut a = m.advance(p).unwrap();
            assert!(a.keys.capacity() > a.keys.len());
            let at = a.keys.as_ptr();
            a.keys.push([9; 32]);
            assert_eq!(a.keys.as_ptr(), at);
        }
    }
}
