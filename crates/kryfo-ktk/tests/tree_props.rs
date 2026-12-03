//! key tree properties on random trees: every remaining member reaches the keeper's root from its own
//! buckets at every epoch, and a removed member, holding every key it ever had, opens no later wrap. in a
//! private tree a joiner holds no key of the tree before its join and opens no earlier wrap; in a public
//! one it holds the current path and opens the current wraps.

use kryfo_ktk::epoch::{EpochKeys, Key, history_secret, open_history_link, tick_n};
use kryfo_ktk::label::h;
use kryfo_ktk::tree::{Back, History, KeeperTree, MAX_DEPTH, MemberPath, Mode, Rekey, RekeyInput};
use kryfo_ktk::types::Er;
use kryfo_ktk::wrap::{self, Wrap};
use std::collections::BTreeMap;

/// sha-256 in counter mode: the tests' only random source
struct Rng {
    seed: [u8; 32],
    n: u64,
}

impl Rng {
    fn new(s: u64) -> Self {
        Rng {
            seed: h(&[b"tree props", &s.to_be_bytes()]),
            n: 0,
        }
    }
    fn key(&mut self) -> Key {
        self.n += 1;
        h(&[&self.seed, &self.n.to_be_bytes()])
    }
    fn u(&mut self, m: u64) -> u64 {
        let k = self.key();
        u64::from_be_bytes(k[..8].try_into().unwrap()) % m
    }
    fn keys(&mut self, n: usize) -> Vec<Key> {
        (0..n).map(|_| self.key()).collect()
    }
}

const CID: [u8; 32] = [7u8; 32];

/// what a removed member kept: every key it held, with the period it held it at
struct Ghost {
    last: MemberPath,
    held: Vec<(Key, u32)>,
}

struct World {
    rng: Rng,
    keeper: KeeperTree,
    members: BTreeMap<u32, MemberPath>,
    /// every key each member ever held
    seen: BTreeMap<u32, Vec<(Key, u32)>>,
    ghosts: Vec<Ghost>,
    history_off: bool,
    rekeys: usize,
    /// the newest period anyone is at
    now: u32,
    /// every rekey so far
    done: Vec<Rekey>,
    max_depth: u8,
    /// how often a member fetched fewer wraps than the rekey has
    filtered: usize,
    /// private joins checked against a rekey of their own period; public wraps a joiner opened
    private_same_period: usize,
    public_opened: usize,
    public_rekeyed: usize,
    /// the content key and history secret of the epoch in force
    ck: Key,
    hs: Key,
    /// history links members opened
    links: usize,
}

/// a stand-in content key for a rekey's epoch: the epoch id is the entry id, which the tests do not build
fn ck_of(r: &Rekey) -> Key {
    let er = Er {
        epoch: h(&[b"epoch", &r.prev]),
        period: r.period,
    };
    *EpochKeys::derive(&r.root, &CID, &er).content
}

fn hist(history_off: bool) -> History {
    if history_off { History::Off } else { History::On }
}

fn fetched(r: &Rekey, m: &MemberPath) -> Vec<Wrap> {
    let b = m.bucket();
    r.wraps
        .iter()
        .filter(|w| [wrap::TOP, b].contains(&wrap::bucket(w.child)))
        .cloned()
        .collect()
}

impl World {
    fn new(seed: u64, depth: u8, history_off: bool, mode: Mode) -> Self {
        Self::sparse(seed, depth, history_off, mode, 2)
    }

    /// about one leaf in `one_in` taken
    fn sparse(seed: u64, depth: u8, history_off: bool, mode: Mode, one_in: u64) -> Self {
        let mut rng = Rng::new(seed);
        let cap = 1u32 << depth;
        let mut leaves: Vec<u32> = (0..cap).filter(|_| rng.u(one_in) == 0).collect();
        if leaves.is_empty() {
            leaves.push(rng.u(u64::from(cap)) as u32);
        }
        let fresh = rng.keys(2 * cap as usize - 1);
        let input = RekeyInput {
            salt: rng.key()[..16].try_into().unwrap(),
            prev: rng.key(),
            period: 0,
            back: None,
        };
        let (keeper, r) =
            KeeperTree::first_keying(CID, mode, hist(history_off), depth, &leaves, &fresh, &input).unwrap();
        let mut w = World {
            rng,
            keeper,
            members: BTreeMap::new(),
            seen: BTreeMap::new(),
            ghosts: Vec::new(),
            history_off,
            rekeys: 1,
            now: 0,
            done: vec![r.clone()],
            max_depth: depth.max(4) + 1,
            filtered: 0,
            private_same_period: 0,
            public_opened: 0,
            public_rekeyed: 0,
            ck: ck_of(&r),
            hs: *r.history_secret,
            links: 0,
        };
        for &j in &leaves {
            let h = hist(history_off);
            let probe =
                MemberPath::from_join(CID, h, depth, j, 0, &vec![[0; 32]; depth as usize + 1]).unwrap();
            let lk = w.keeper.leaf_key(j).unwrap();
            let m =
                MemberPath::from_first_keying(CID, h, &r.reference(), j, &lk, &fetched(&r, &probe)).unwrap();
            w.note(j, &m);
            w.members.insert(j, m);
        }
        w.check();
        w
    }

    fn note(&mut self, j: u32, m: &MemberPath) {
        let e = self.seen.entry(j).or_default();
        for k in m.keys() {
            if !e.contains(&(*k, m.period())) {
                e.push((*k, m.period()));
            }
        }
    }

    /// history on: the previous epoch's content key goes into the link
    fn input<'a>(&mut self, period: u32, back: &'a (Key, Key)) -> RekeyInput<'a> {
        RekeyInput {
            salt: self.rng.key()[..16].try_into().unwrap(),
            prev: self.rng.key(),
            period,
            back: if self.history_off {
                None
            } else {
                Some(Back {
                    ck: &back.0,
                    hs: &back.1,
                })
            },
        }
    }

    /// history on: every member opens the link to the previous content key; no ghost key opens it
    fn check_link(&mut self, r: &Rekey, prev: &(Key, Key)) {
        let Some(link) = r.history_link else {
            assert!(self.history_off, "a history-on rekey without a link");
            return;
        };
        assert!(!self.history_off, "a history-off rekey with a link");
        for m in self.members.values() {
            let hs = history_secret(m.root(), &r.salt, &CID, &r.prev);
            let (ck, back) = open_history_link(&hs, &CID, &r.prev, &link).unwrap();
            assert_eq!((*ck, *back), *prev);
        }
        self.links += self.members.len();
        for g in &self.ghosts {
            for (k, q) in &g.held {
                let kp = tick_n(&CID, k, r.period - q).unwrap();
                let hs = history_secret(&kp, &r.salt, &CID, &r.prev);
                assert!(open_history_link(&hs, &CID, &r.prev, &link).is_err());
                assert!(open_history_link(&kp, &CID, &r.prev, &link).is_err());
            }
        }
    }

    fn next_period(&mut self) -> u32 {
        if self.history_off {
            self.now += self.rng.u(3) as u32;
        }
        self.now
    }

    /// every member applies from its own buckets; every ghost fails and opens no wrap
    fn after(&mut self, r: &Rekey) {
        let prev_ck = (self.ck, self.hs);
        self.ck = ck_of(r);
        self.hs = *r.history_secret;
        self.rekeys += 1;
        self.done.push(r.clone());
        let leaves: Vec<u32> = self.members.keys().copied().collect();
        for j in leaves {
            let f = fetched(r, &self.members[&j]);
            if f.len() < r.wraps.len() {
                self.filtered += 1;
            }
            let m = self.members[&j].apply(&r.reference(), &f);
            let m = m.unwrap_or_else(|e| panic!("member {j} could not apply: {e:?}"));
            self.note(j, &m);
            self.members.insert(j, m);
        }
        for g in &self.ghosts {
            assert!(
                g.last.apply(&r.reference(), &r.wraps).is_err(),
                "a removed member applied a rekey"
            );
            for (k, q) in &g.held {
                let kp = tick_n(&CID, k, r.period - q).unwrap();
                for w in &r.wraps {
                    assert!(
                        w.open(&kp, &r.salt, &CID, 1, &r.prev).is_err(),
                        "a removed member opened a wrap"
                    );
                }
            }
        }
        self.check_link(r, &prev_ck);
        self.check();
    }

    /// members hold exactly the keeper's path; no ghost key, ticked forward, is a key of the tree
    fn check(&self) {
        let p = self.now;
        for (j, m) in &self.members {
            let m = m.advance(p).unwrap();
            assert_eq!(&self.keeper.path_keys(*j, p).unwrap()[..], m.keys());
        }
        let cap = self.keeper.capacity();
        let mut live = Vec::new();
        // free leaves too: the keeper keeps no stale leaf key
        for v in 1..2 * cap {
            live.push(*self.keeper.key_at(v, p).unwrap());
        }
        for g in &self.ghosts {
            for (k, q) in &g.held {
                let kp = tick_n(&CID, k, p - q).unwrap();
                assert!(!live.contains(&kp), "a removed member holds a live key");
            }
        }
    }

    /// every key of the keeper's tree at period p
    fn tree_keys(&self, p: u32) -> Vec<Key> {
        (1..2 * self.keeper.capacity())
            .map(|v| *self.keeper.key_at(v, p).unwrap())
            .collect()
    }

    /// a join in a path rekey: the joiner holds no key the tree had before, and opens no earlier wrap of
    /// its period. a plain public join: it holds the current path and opens the current wraps on it
    fn check_joiner(&mut self, leaf: u32, keys: &[Key], p: u32, before: &[Key], plain: bool) {
        let nodes = path_of(self.keeper.depth(), leaf);
        match plain {
            false => {
                assert_ne!(keys.last(), before.first(), "a rekeyed joiner holds the old root");
                for k in keys {
                    assert!(
                        !before.contains(k),
                        "a rekeyed joiner holds a key from before its join"
                    );
                }
                for r in self.done.iter().filter(|r| r.period == p) {
                    self.private_same_period += 1;
                    for w in &r.wraps {
                        for k in keys {
                            assert!(
                                w.open(k, &r.salt, &CID, 1, &r.prev).is_err(),
                                "a rekeyed joiner opened an earlier wrap"
                            );
                        }
                    }
                }
            }
            true => {
                assert_eq!(keys.last(), before.first());
                for (i, k) in keys.iter().enumerate().skip(1) {
                    assert_eq!(k, &before[nodes[i] as usize - 1]);
                }
                let r = self.done.last().unwrap();
                if r.period == p && r.depth == self.keeper.depth() {
                    for w in r.wraps.iter().filter(|w| nodes[1..].contains(&w.child)) {
                        let i = nodes.iter().position(|&v| v == w.child).unwrap();
                        assert!(w.open(&keys[i], &r.salt, &CID, 1, &r.prev).is_ok());
                        self.public_opened += 1;
                    }
                }
            }
        }
    }

    fn join_at(&mut self, leaf: u32) {
        match self.keeper.mode() {
            Mode::Public => self.public_join(leaf),
            Mode::Private => self.path(&[], &[leaf]),
        }
    }

    fn public_join(&mut self, leaf: u32) {
        let p = self.next_period();
        // history off, a period that had a rekey: the join goes into a path rekey (8.2)
        if self.keeper.join_needs_rekey(leaf, p) {
            self.public_rekeyed += 1;
            return self.path(&[], &[leaf]);
        }
        let before = self.tree_keys(p);
        let lk = self.rng.key();
        let keys = self.keeper.join(leaf, &lk, p).unwrap();
        for m in self.members.values_mut() {
            *m = m.advance(p).unwrap();
        }
        self.check_joiner(leaf, &keys, p, &before, true);
        let m =
            MemberPath::from_join(CID, self.keeper.history(), self.keeper.depth(), leaf, p, &keys).unwrap();
        self.note(leaf, &m);
        self.members.insert(leaf, m);
        self.check();
    }

    /// one path rekey with these removals and joins
    fn path(&mut self, removed: &[u32], joined: &[u32]) {
        let p = self.next_period();
        let before = self.tree_keys(p);
        let nodes = self.keeper.path_nodes(removed, joined).unwrap();
        let fresh = self.rng.keys(nodes.len());
        let lks: Vec<(u32, Key)> = joined.iter().map(|&j| (j, self.rng.key())).collect();
        let ck = (self.ck, self.hs);
        let input = self.input(p, &ck);
        let r = self.keeper.path_rekey(removed, &lks, &fresh, &input).unwrap();
        for j in removed {
            let last = self.members.remove(j).unwrap();
            let held = self.seen.remove(j).unwrap();
            self.ghosts.push(Ghost { last, held });
        }
        // the joiner's checks run before the rekey joins the list: it is the joiner's own epoch
        let mut joiners = Vec::new();
        for &j in joined {
            let keys = self.keeper.path_keys(j, p).unwrap();
            self.check_joiner(j, &keys, p, &before, false);
            joiners.push((j, keys));
        }
        self.after(&r);
        for (j, keys) in joiners {
            let m =
                MemberPath::from_join(CID, self.keeper.history(), self.keeper.depth(), j, p, &keys).unwrap();
            assert_eq!(m.root(), &*r.root);
            self.note(j, &m);
            self.members.insert(j, m);
        }
        self.check();
    }

    fn join(&mut self) -> bool {
        let r = self.rng.u(u64::MAX);
        match self.keeper.free_leaf(r) {
            Ok(leaf) => {
                assert!(!self.keeper.is_member(leaf));
                self.join_at(leaf);
                true
            }
            Err(_) => false,
        }
    }

    /// private trees: one or two joins, with a removal in the same rekey half the time
    fn join_batch(&mut self) -> bool {
        if self.keeper.mode() == Mode::Public {
            return self.join();
        }
        let mut joined = Vec::new();
        for _ in 0..1 + self.rng.u(2) {
            if let Ok(l) = self.keeper.free_leaf(self.rng.u(u64::MAX)) {
                joined.push(l);
            }
        }
        joined.sort();
        joined.dedup();
        let ms: Vec<u32> = self.members.keys().copied().collect();
        let removed: Vec<u32> = if !ms.is_empty() && self.rng.u(2) == 0 {
            vec![ms[self.rng.u(ms.len() as u64) as usize]]
        } else {
            Vec::new()
        };
        if joined.is_empty() && removed.is_empty() {
            return false;
        }
        self.path(&removed, &joined);
        true
    }

    fn remove(&mut self, leaves: &[u32]) {
        self.path(leaves, &[]);
    }

    fn remove_random(&mut self) -> bool {
        if self.members.is_empty() {
            return false;
        }
        let ms: Vec<u32> = self.members.keys().copied().collect();
        let n = 1 + self.rng.u(ms.len().min(3) as u64) as usize;
        let mut pick: Vec<u32> = (0..n).map(|_| ms[self.rng.u(ms.len() as u64) as usize]).collect();
        pick.sort();
        pick.dedup();
        self.remove(&pick);
        true
    }

    fn grow(&mut self) -> bool {
        if self.keeper.depth() >= self.max_depth {
            return false;
        }
        let p = self.next_period();
        let fresh = self.rng.keys(self.keeper.grow_fresh_count());
        let ck = (self.ck, self.hs);
        let input = self.input(p, &ck);
        let r = self.keeper.grow(&fresh, &input).unwrap();
        assert_eq!(r.wraps.len(), 2);
        self.after(&r);
        true
    }

    fn rebuild(&mut self) {
        let p = self.next_period();
        let cap = self.keeper.capacity() as usize;
        let fresh = self.rng.keys(2 * cap - 1);
        let ck = (self.ck, self.hs);
        let input = self.input(p, &ck);
        let r = self.keeper.rebuild(&fresh, &input).unwrap();
        assert_eq!(r.wraps.len(), 2 * (cap - 1));
        self.ck = ck_of(&r);
        self.hs = *r.history_secret;
        self.rekeys += 1;
        self.done.push(r.clone());
        let leaves: Vec<u32> = self.members.keys().copied().collect();
        for j in leaves {
            let lk = self.keeper.leaf_key(j).unwrap();
            let m = MemberPath::from_rebuild(
                CID,
                self.keeper.history(),
                &r.reference(),
                j,
                &lk,
                &fetched(&r, &self.members[&j]),
            )
            .unwrap();
            self.note(j, &m);
            self.members.insert(j, m);
        }
        for g in &self.ghosts {
            for (k, q) in &g.held {
                let kp = tick_n(&CID, k, r.period - q).unwrap();
                for w in &r.wraps {
                    assert!(w.open(&kp, &r.salt, &CID, 1, &r.prev).is_err());
                }
            }
        }
        self.check_link(&r, &ck);
        self.check();
    }

    fn tick(&mut self) {
        if !self.history_off {
            return;
        }
        let p = self.now + 1 + self.rng.u(2) as u32;
        // the keeper ticks eagerly or lazily, the keys are the same
        if self.rng.u(2) == 0 {
            self.keeper.advance(p).unwrap();
        }
        self.now = p;
        for m in self.members.values_mut() {
            *m = m.advance(p).unwrap();
        }
        self.check();
    }
}

fn path_of(depth: u8, leaf: u32) -> Vec<u32> {
    kryfo_ktk::tree::path(depth, leaf).unwrap()
}

fn mode_of(x: u64) -> Mode {
    if x == 0 { Mode::Private } else { Mode::Public }
}

fn steps(w: &mut World, n: usize) {
    for _ in 0..n {
        match w.rng.u(10) {
            0..=2 => {
                w.join_batch();
            }
            3..=5 => {
                w.remove_random();
            }
            6 => {
                w.grow();
            }
            7 => w.rebuild(),
            _ => w.tick(),
        }
        // a blob round trip changes nothing
        let b = w.keeper.to_bytes();
        let back = KeeperTree::from_bytes(&CID, w.keeper.mode(), w.keeper.history(), &b).unwrap();
        assert_eq!(&back.to_bytes()[..], &b[..]);
        assert_eq!(back.members(), w.keeper.members());
        for j in 0..w.keeper.capacity() {
            assert_eq!(back.is_member(j), w.keeper.is_member(j));
        }
        for m in w.members.values() {
            let mb = m.to_bytes();
            assert_eq!(
                &MemberPath::from_bytes(&CID, w.keeper.history(), &mb)
                    .unwrap()
                    .to_bytes()[..],
                &mb[..]
            );
        }
    }
}

fn run(seed: u64, n: usize) -> World {
    let mut rng = Rng::new(seed ^ 0x5eed);
    let depth = 1 + rng.u(4) as u8;
    let mut w = World::new(seed, depth, rng.u(2) == 0, mode_of(rng.u(2)));
    steps(&mut w, n);
    w
}

#[test]
fn random_small_trees() {
    let n = if cfg!(debug_assertions) { 60 } else { 600 };
    let (mut rekeys, mut same, mut opened, mut links) = (0, 0, 0, 0);
    for seed in 0..n {
        let w = run(seed, 40);
        rekeys += w.rekeys;
        same += w.private_same_period;
        opened += w.public_opened;
        links += w.links;
    }
    assert!(rekeys > n as usize * 10);
    assert!(links > n as usize * 5, "{links}");
    // neither joiner check is vacuous
    assert!(same > n as usize, "{same}");
    assert!(opened > n as usize, "{opened}");
}

/// depth 7 and 8, sparse: members below the top six levels fetch the top part and their bucket only
#[test]
fn random_deep_trees() {
    let n = if cfg!(debug_assertions) { 2 } else { 12 };
    let (mut filtered, mut same) = (0, 0);
    for seed in 0..n {
        let mut rng = Rng::new(seed ^ 0xdee9);
        let depth = 7 + rng.u(2) as u8;
        let mut w = World::sparse(5000 + seed, depth, rng.u(2) == 0, mode_of(seed % 2), 8);
        steps(&mut w, 25);
        assert!(w.keeper.depth() > 6);
        filtered += w.filtered;
        same += w.private_same_period;
    }
    assert!(filtered > 10 * n as usize, "{filtered}");
    assert!(same > 0);
}

/// the same seeds in both modes: a private joiner of the current period reaches nothing before it, a
/// public one holds the current path and opens the current wraps, except with history off in a period
/// that had a rekey, where it joins in a path rekey as a private one does
#[test]
fn private_and_public_joins_same_period() {
    let (mut same, mut opened, mut rekeyed) = (0, 0, 0);
    for seed in 0..40 {
        for mode in [Mode::Private, Mode::Public] {
            for history_off in [false, true] {
                let mut w = World::new(3000 + seed, 1 + (seed % 4) as u8, history_off, mode);
                w.remove_random();
                while w.join() {}
                w.remove_random();
                w.join();
                w.grow();
                w.join();
                w.join_batch();
                same += w.private_same_period;
                opened += w.public_opened;
                rekeyed += w.public_rekeyed;
                assert!(history_off || w.public_rekeyed == 0);
            }
        }
    }
    assert!(same > 100, "{same}");
    assert!(opened > 100, "{opened}");
    assert!(rekeyed > 20, "{rekeyed}");
}

/// remove a member, then its sibling: the parent's key the first left must not come back
#[test]
fn sibling_after_sibling() {
    for seed in 0..40 {
        for depth in 1..=4u8 {
            let mut w = World::new(1000 + seed, depth, seed % 2 == 0, mode_of(seed % 3));
            let cap = 1u32 << depth;
            for j in 0..cap {
                if !w.keeper.is_member(j) {
                    w.join_at(j);
                }
            }
            let a = (w.rng.u(u64::from(cap)) as u32) & !1;
            w.remove(&[a]);
            w.tick();
            w.remove(&[a + 1]);
            // and the first leaf is taken again by a newcomer, then its old neighbour's leaf
            w.join_at(a);
            w.remove(&[a]);
            w.join_at(a + 1);
        }
    }
}

/// remove, join into the same leaf, remove the newcomer's neighbours, grow in between
#[test]
fn reuse_grow_and_batches() {
    for seed in 0..40 {
        let mut w = World::new(2000 + seed, 2, seed % 2 == 1, mode_of(seed % 3));
        while w.join() {}
        w.remove(&[1, 2]);
        w.join_at(1);
        w.tick();
        w.grow();
        w.join_at(5);
        w.remove(&[0, 5]);
        w.join_at(0);
        w.grow();
        while w.join() {}
        let all: Vec<u32> = w.members.keys().copied().filter(|j| j % 3 == 0).collect();
        w.remove(&all);
        w.rebuild();
        w.remove_random();
        w.grow();
        w.remove_random();
    }
}

/// a removal at depth 17 and 18 in a full tree: 33 and 35 wraps (outline 7.3), and a private join into
/// the freed leaf has the same shape. two real members follow both from their own bucket; a grow at 18
/// is refused
#[test]
#[cfg_attr(debug_assertions, ignore = "large trees run in release")]
fn removal_sizes_full_tree() {
    for (depth, want) in [(17u8, 33usize), (18, 35)] {
        let mut rng = Rng::new(u64::from(depth));
        let cap = 1u32 << depth;
        let leaves: Vec<u32> = (0..cap).collect();
        let fresh = rng.keys(2 * cap as usize - 1);
        let input = |n: u8| RekeyInput {
            salt: [n; 16],
            prev: [n + 1; 32],
            period: 0,
            back: None,
        };
        let (mut k, r) = KeeperTree::first_keying(
            CID,
            Mode::Private,
            History::Off,
            depth,
            &leaves,
            &fresh,
            &input(1),
        )
        .unwrap();
        assert_eq!(r.wraps.len(), 2 * (cap as usize - 1));
        let j = rng.u(u64::from(cap)) as u32;
        // the sibling shares j's bucket, the far one shares only the top part
        let near = j ^ 1;
        let far = j ^ (cap >> 1);
        let mut ms: Vec<MemberPath> = [near, far]
            .iter()
            .map(|&l| {
                let probe =
                    MemberPath::from_join(CID, History::Off, depth, l, 0, &vec![[0; 32]; depth as usize + 1])
                        .unwrap();
                let f = fetched(&r, &probe);
                assert!(f.len() < r.wraps.len() / 32);
                MemberPath::from_first_keying(
                    CID,
                    History::Off,
                    &r.reference(),
                    l,
                    &k.leaf_key(l).unwrap(),
                    &f,
                )
                .unwrap()
            })
            .collect();
        assert_ne!(ms[0].bucket(), ms[1].bucket());
        let nodes = k.remove_nodes(&[j]).unwrap();
        assert_eq!(nodes.len(), depth as usize);
        let r = k.remove(&[j], &rng.keys(nodes.len()), &input(3)).unwrap();
        assert_eq!(r.wraps.len(), want);
        let removal: Vec<u32> = r.wraps.iter().map(|w| w.child).collect();
        for (i, m) in ms.iter_mut().enumerate() {
            let f = fetched(&r, m);
            // the near member's bucket holds every wrap below the top; the far one fetches the top only
            if i == 0 {
                assert_eq!(f.len(), r.wraps.len());
            } else {
                assert!(f.len() < r.wraps.len() / 2);
            }
            *m = m.apply(&r.reference(), &f).unwrap();
            assert_eq!(m.root(), &*r.root);
        }
        let old_root = *r.root;
        let lk = rng.key();
        let r = k
            .path_rekey(&[], &[(j, lk)], &rng.keys(nodes.len()), &input(5))
            .unwrap();
        assert_eq!(r.wraps.len(), want);
        let join: Vec<u32> = r.wraps.iter().map(|w| w.child).collect();
        assert_eq!(join, removal, "a join shows the relay a removal's shape");
        for m in ms.iter_mut() {
            *m = m.apply(&r.reference(), &fetched(&r, m)).unwrap();
            assert_eq!(&k.path_keys(m.leaf(), 0).unwrap()[..], m.keys());
        }
        let jk = k.path_keys(j, 0).unwrap();
        // the joiner's leaf key is its draw bound to the rekey; the join packet carries it
        assert_ne!(jk[0], lk);
        assert_ne!(jk[depth as usize], old_root);
        assert_eq!(jk[depth as usize], *r.root);
        if depth == MAX_DEPTH {
            assert_eq!(k.grow(&[], &input(7)).err(), Some(kryfo_ktk::Error::Cap));
        }
    }
}

/// history on means shared history, in both modes: a member who joins last walks the links back through
/// every epoch to the first keying, and the old root opens no link
#[test]
fn history_links_walk_back_to_the_first_keying() {
    use kryfo_ktk::types::Er;
    for mode in [Mode::Private, Mode::Public] {
        let mut rng = Rng::new(77);
        let first = RekeyInput {
            salt: [1; 16],
            prev: [2; 32],
            period: 0,
            back: None,
        };
        let (mut k, r) =
            KeeperTree::first_keying(CID, mode, History::On, 3, &[0, 1, 4], &rng.keys(15), &first).unwrap();
        let ck = |r: &Rekey| {
            *EpochKeys::derive(
                &r.root,
                &CID,
                &Er {
                    epoch: h(&[b"epoch", &r.prev]),
                    period: 0,
                },
            )
            .content
        };
        let mut done = vec![r];
        let mut step = 0u8;
        let mut rekey =
            |k: &mut KeeperTree, done: &mut Vec<Rekey>, removed: &[u32], joined: &[(u32, Key)]| {
                step += 1;
                let last = done.last().unwrap();
                let (c, s) = (ck(last), *last.history_secret);
                let inp = RekeyInput {
                    salt: [step; 16],
                    prev: [step + 100; 32],
                    period: 0,
                    back: Some(Back { ck: &c, hs: &s }),
                };
                let n = k
                    .path_nodes(removed, &joined.iter().map(|x| x.0).collect::<Vec<_>>())
                    .unwrap()
                    .len();
                let fresh: Vec<Key> = (0..n as u8).map(|i| h(&[b"walk", &[step, i]])).collect();
                done.push(k.path_rekey(removed, joined, &fresh, &inp).unwrap());
            };
        rekey(&mut k, &mut done, &[1], &[]);
        rekey(&mut k, &mut done, &[4], &[]);
        rekey(&mut k, &mut done, &[0], &[]);
        // the last joiner: a join rekey in a private tree, the current path in a public one
        let keys = if mode == Mode::Private {
            rekey(&mut k, &mut done, &[], &[(6, h(&[b"joiner"]))]);
            k.path_keys(6, 0).unwrap()
        } else {
            k.join(6, &h(&[b"joiner"]), 0).unwrap()
        };
        let last = done.last().unwrap();
        assert_eq!(keys[3], *last.root);
        let mut hs = history_secret(&keys[3], &last.salt, &CID, &last.prev);
        let mut hops = 0;
        for (old, older) in done.iter().rev().zip(done.iter().rev().skip(1)) {
            let link = old.history_link.unwrap();
            assert!(open_history_link(&older.root, &CID, &old.prev, &link).is_err());
            let from_old = history_secret(&older.root, &old.salt, &CID, &old.prev);
            assert!(open_history_link(&from_old, &CID, &old.prev, &link).is_err());
            let (c, back) = open_history_link(&hs, &CID, &old.prev, &link).unwrap();
            assert_eq!(*c, ck(older));
            assert_eq!(*back, *older.history_secret);
            hs = back;
            hops += 1;
        }
        assert!(hops >= 3, "{hops}");
        assert!(done[0].history_link.is_none());
    }
}
