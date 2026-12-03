//! stage 2: the key tree on the core. a keeper, members who join and leave, bans, path rekeys, grows,
//! rebuilds, private trees that re-key on join, forks written by a second keeper from an older state and
//! the rebuild that repairs them, and relays that drop, delay, duplicate, reorder and corrupt wrap parts.
//! one seed drives the clock, the network, the faults and every random byte.
//!
//! the chain is not run here (stage 1 owns it): a rekey's entry id is a hash of its prev, term and header,
//! and members follow the highest term at every step, stopping where two rekeys of one term share a prev.
//! posts are the sim's own model (no post module in the core): a post key is a hash of its content key
//! and post id.

use crate::check::{Failure, short};
use crate::plan::{END, FAULTS_END, HOUR, MIN};
use crate::rng::{self, Rng};
use crate::tree_oracle::{self, Held, tag};
use core::fmt::Write as _;
use kryfo_ktk::epoch::{
    EpochKeys, Key, VOIDED_LEN, history_secret, open_voided_link, seal_voided_link, tick_n,
};
use kryfo_ktk::error::Error;
use kryfo_ktk::label::h;
use kryfo_ktk::rekey::{KIND_GROW, KIND_PATH, KIND_REBUILD, RekeyHeader};
use kryfo_ktk::tree::{
    self as kt, Back, History, KeeperTree, MAX_DEPTH, MemberPath, Mode, Rekey, RekeyInput, RekeyRef,
};
use kryfo_ktk::types::{Cid, Er, Id};
use kryfo_ktk::wrap::{self, KIND_REKEY, Part, Wrap};
use kryfo_ktk::xwing;
use std::collections::{BTreeMap, BTreeSet};

/// history off: the clock period
pub const PERIOD: u64 = 2 * HOUR;
const BATCH: u64 = 20 * MIN;
/// post keys in a join packet with history off (10.5)
pub const POST_KEYS: usize = 50;
/// no new wishes after this, so the run can settle
const QUIET: u64 = END - 6 * HOUR;
/// how long the second keeper keeps writing after the repair
const COPY_AFTER: u64 = HOUR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relay {
    Honest,
    /// per mille dropped and duplicated per piece, extra delay up to `delay` seconds (so it reorders)
    Lossy {
        drop: u64,
        dup: u64,
        delay: u64,
    },
    /// serves only what it has held for `lag` seconds
    Behind {
        lag: u64,
    },
    /// flips a byte of a wrap part, per mille per part
    Corrupt {
        per_mille: u64,
    },
    /// stores only the first rekey seen on a prev, never the home relay
    KeepFirst,
    /// serves nothing to one device
    Withhold {
        victim: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// a second keeper writes from the keeper's state `back` rekeys before its head (a restored backup or
    /// a stolen copy) for `secs`, then the keeper repairs on the common base
    Fork {
        back: usize,
        secs: u64,
    },
    KeeperOffline {
        secs: u64,
    },
    DeviceOffline {
        dev: usize,
        secs: u64,
    },
}

/// planted bugs, each must be caught
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bug {
    /// after a removal the keeper also hands the removed device a remaining member's path
    LeakPath,
    /// a history-off join packet carries one post key too many
    WideWindow,
    /// a fork is never repaired
    NoRepair,
    /// a path rekey loses the wrap under its deepest child, which has a staying member under it
    DropWrap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreePlan {
    pub mode: Mode,
    pub history: History,
    pub depth: u8,
    /// members at the first keying
    pub members: usize,
    /// devices outside the tree at the start
    pub outsiders: usize,
    /// keeper-capable admins among the first members: they hold the keeper's tree, so removing one rebuilds
    pub admins: usize,
    pub relays: Vec<Relay>,
    /// per mille per member tick: asks to leave
    pub churn: u64,
    /// per mille of those that are bans
    pub bans: u64,
    /// per mille per outsider tick: wants to join
    pub joins: u64,
    /// per mille per keeper batch: rebuilds
    pub rebuild: u64,
    pub faults: Vec<(u64, Fault)>,
    /// the second keeper's random source replays the keeper's
    pub replay: bool,
    pub bug: Option<Bug>,
}

fn stream(k: u32) -> u32 {
    rng::TREE + k
}

impl TreePlan {
    pub fn devices(&self) -> usize {
        self.members + self.outsiders
    }

    pub fn draw(seed: u64) -> TreePlan {
        let mut r = Rng::new(seed, stream(0));
        let mode = if r.chance(500) {
            Mode::Private
        } else {
            Mode::Public
        };
        let history = if r.chance(500) { History::On } else { History::Off };
        let deep = r.chance(120);
        let (depth, members, outsiders) = if deep {
            (
                r.range(7, 8) as u8,
                r.range(5, 9) as usize,
                r.range(3, 7) as usize,
            )
        } else {
            let d = r.range(1, 3) as u8;
            let m = r.range(1, (1u64 << d).min(6)) as usize;
            (d, m, r.range(2, 8) as usize)
        };
        let admins = if deep {
            0
        } else {
            r.range(0, members.min(2) as u64) as usize
        };
        let n = members + outsiders;
        let mut relays = Vec::new();
        for i in 0..r.range(1, 3) {
            let m = match r.below(if i == 0 { 5 } else { 6 }) {
                0 => Relay::Honest,
                1 => Relay::Lossy {
                    drop: r.range(0, 400),
                    dup: r.range(0, 300),
                    delay: r.range(0, 2 * HOUR),
                },
                2 => Relay::Behind {
                    lag: r.range(HOUR, 6 * HOUR),
                },
                3 => Relay::Corrupt {
                    per_mille: r.range(10, 300),
                },
                4 => Relay::Withhold {
                    victim: r.below(n as u64) as usize,
                },
                _ => Relay::KeepFirst,
            };
            relays.push(m);
        }
        let mut faults = Vec::new();
        let w: Vec<u64> = (0..3)
            .map(|_| if r.chance(300) { 0 } else { r.range(1, 10) })
            .collect();
        let total = w.iter().sum::<u64>().max(1);
        for _ in 0..r.range(0, 4) {
            let at = r.range(2 * HOUR, FAULTS_END);
            let x = r.below(total);
            let f = if x < w[0] {
                Fault::Fork {
                    back: r.range(0, 2) as usize,
                    secs: r.range(HOUR, 6 * HOUR),
                }
            } else if x < w[0] + w[1] {
                Fault::KeeperOffline {
                    secs: r.range(HOUR, 16 * HOUR),
                }
            } else {
                Fault::DeviceOffline {
                    dev: r.below(n as u64) as usize,
                    secs: r.range(HOUR, 16 * HOUR),
                }
            };
            faults.push((at, f));
        }
        faults.sort_by_key(|x| x.0);
        TreePlan {
            mode,
            history,
            depth,
            members,
            outsiders,
            admins,
            relays,
            churn: r.range(5, 60),
            bans: r.range(0, 500),
            joins: r.range(10, 120),
            rebuild: r.range(0, 40),
            faults,
            replay: false,
            bug: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Req {
    Join(usize),
    Leave(usize),
    Ban(usize),
}

#[derive(Clone, Copy, Debug)]
enum Piece {
    Header,
    /// part index, and a byte the relay flipped
    Part(usize, Option<usize>),
}

/// what a join packet gives (10.5): the path and, with history off, the last posts' keys
#[derive(Clone)]
pub struct Packet {
    pub who: u8,
    pub time: u64,
    pub epoch: Id,
    pub line: Vec<Id>,
    pub depth: u8,
    pub leaf: u32,
    pub period: u32,
    pub keys: Vec<Key>,
    /// indices into the post log
    pub post_keys: Vec<usize>,
    /// the last posts the keeper could read, computed apart from the packet
    pub want: Vec<usize>,
    /// sent again to a device the keeper already holds, after a lost or ignored packet
    pub resent: bool,
}

enum Ev {
    Tick(usize),
    Batch(u8),
    Request(Req),
    RelayIn { relay: usize, id: Id },
    Deliver { dev: usize, id: Id, piece: Piece },
    Packet(usize, Box<Packet>),
    Fault(usize),
    Online(usize),
    KeeperOnline,
    Repair,
    CopyStop,
    End,
}

/// one rekey as published, with the truth the oracle needs
pub struct Ep {
    pub id: Id,
    pub prev: Id,
    pub term: u32,
    pub who: u8,
    pub kind: u8,
    pub depth: u8,
    pub period: u32,
    pub first: bool,
    pub header: Vec<u8>,
    pub parts: Vec<Part>,
    pub wraps: Vec<Wrap>,
    /// rebuild seal items by leaf (10.6)
    pub seals: BTreeMap<u32, Vec<u8>>,
    /// a repair's voided epoch link items
    pub voided: Vec<[u8; VOIDED_LEN]>,
    pub root: Key,
    pub salt: [u8; 16],
    /// content key at the rekey's period, and the history secret
    pub ck: Key,
    pub hs: Key,
    pub link: Option<[u8; 80]>,
    /// device to leaf after the rekey
    pub members: BTreeMap<usize, u32>,
    pub removed: Vec<usize>,
    pub time: u64,
}

#[derive(Clone)]
struct Keeper {
    who: u8,
    tree: KeeperTree,
    head: Id,
    line: Vec<Id>,
    term: u32,
    /// salts, fresh keys, leaf keys, seal randomness
    keys: Rng,
    /// choices: leaves, rebuilds
    pick: Rng,
    pending: Vec<Req>,
    leaves: BTreeMap<usize, u32>,
    back: (Key, Key),
    online: bool,
    built: BTreeSet<Id>,
    banned: BTreeSet<usize>,
}

enum St {
    Out,
    In { path: MemberPath, applied: Vec<Id> },
}

struct Got {
    rref: RekeyRef,
    parts: Vec<Part>,
}

#[derive(Default)]
struct Fetch {
    header: bool,
    parts: BTreeMap<usize, Vec<u8>>,
}

struct Dev {
    online: bool,
    admin: bool,
    wants: bool,
    banned: bool,
    seed: [u8; 32],
    public: Box<[u8; xwing::PUBLIC_LEN]>,
    st: St,
    known: BTreeMap<Id, (Id, u32)>,
    got: BTreeMap<Id, Got>,
    fetch: BTreeMap<Id, Fetch>,
    stint: Option<usize>,
    mailbox: Vec<Packet>,
    asked: Option<u64>,
    was_in: bool,
    admin_sync: u64,
}

/// one membership of one device: every key it held in it, and the epochs that ended it
pub struct Stint {
    pub dev: usize,
    pub leaf: u32,
    pub know: Held,
    pub ends: Vec<Id>,
    pub packet: Option<Packet>,
}

struct RelaySt {
    mode: Relay,
    stored: Vec<(Id, u64)>,
    has: BTreeSet<Id>,
    prevs: BTreeSet<Id>,
}

pub struct Post {
    pub time: u64,
    pub epoch: Id,
    pub period: u32,
    pub key: Key,
}

/// the outcome of one run
pub struct TreeReport {
    pub seed: u64,
    pub plan: TreePlan,
    pub log: Vec<String>,
    pub failures: Vec<Failure>,
    pub stats: BTreeMap<&'static str, u64>,
    pub epochs: Vec<Id>,
}

impl TreeReport {
    pub fn failure(&self) -> Option<&Failure> {
        self.failures.first()
    }

    /// the invariants that broke, each once
    pub fn broken(&self) -> BTreeSet<&'static str> {
        self.failures.iter().map(|f| f.inv).collect()
    }

    pub fn explain(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "seed {} plan {:?}", self.seed, self.plan);
        for f in self.failures.iter().take(6) {
            let _ = writeln!(s, "invariant {} at {}: {}", f.inv, f.time, f.detail);
        }
        let n = self.log.len().saturating_sub(30);
        for l in &self.log[n..] {
            let _ = writeln!(s, "{l}");
        }
        s
    }
}

pub fn run_tree(seed: u64) -> TreeReport {
    run_tree_plan(seed, TreePlan::draw(seed))
}

pub fn run_tree_plan(seed: u64, plan: TreePlan) -> TreeReport {
    let mut w = TreeWorld::new(seed, plan);
    w.go();
    TreeReport {
        seed,
        plan: w.plan.clone(),
        log: w.log,
        failures: w.failures,
        stats: w.stats,
        epochs: w.order,
    }
}

/// drops faults one at a time while the same invariant still breaks
pub fn shrink_tree(seed: u64, plan: TreePlan) -> Option<TreeReport> {
    let first = run_tree_plan(seed, plan);
    let inv = first.failure()?.inv;
    let mut best = first;
    let mut i = 0;
    while i < best.plan.faults.len() {
        let mut p = best.plan.clone();
        p.faults.remove(i);
        let r = run_tree_plan(seed, p);
        if r.failure().map(|f| f.inv) == Some(inv) {
            best = r;
        } else {
            i += 1;
        }
    }
    Some(best)
}

fn post_key(ck: &Key, n: usize) -> Key {
    h(&[b"sim post", ck, &(n as u64).to_be_bytes()])
}

fn bucket_of(depth: u8, leaf: u32) -> u8 {
    if u32::from(depth) <= wrap::TOP_LEVELS {
        return wrap::TOP;
    }
    wrap::bucket((1u32 << depth) + leaf)
}

fn path_know(p: &MemberPath) -> Held {
    p.nodes()
        .iter()
        .zip(p.keys())
        .map(|(&v, k)| (tag(p.depth(), v), *k, p.period()))
        .collect()
}

fn tree_know(t: &KeeperTree) -> Held {
    let cap = t.capacity();
    let mut out = Vec::new();
    for v in 1..2 * cap {
        if v >= cap && !t.is_member(v - cap) {
            continue;
        }
        if let Ok(k) = t.key_at(v, t.period()) {
            out.push((tag(t.depth(), v), *k, t.period()));
        }
    }
    out
}

pub struct TreeWorld {
    seed: u64,
    pub plan: TreePlan,
    pub cid: Cid,
    pub history: History,
    now: u64,
    queue: BTreeMap<(u64, u64), Ev>,
    qn: u64,
    rng: Rng,
    devs: Vec<Dev>,
    keepers: [Option<Keeper>; 2],
    copy_until: u64,
    snaps: BTreeMap<Id, Keeper>,
    pub eps: BTreeMap<Id, Ep>,
    pub order: Vec<Id>,
    pub genesis: Id,
    relays: Vec<RelaySt>,
    pub posts: Vec<Post>,
    pub stints: Vec<Stint>,
    fork: Option<Id>,
    pub repairs: Vec<Id>,
    /// per fork: every key the second keeper held, and the repair that fenced it
    pub copies: Vec<(Held, Option<Id>)>,
    wrap_keys: BTreeMap<Key, [u8; 48]>,
    unique: BTreeMap<(u8, [u8; 32]), Id>,
    pub failures: Vec<Failure>,
    pub log: Vec<String>,
    pub stats: BTreeMap<&'static str, u64>,
    forks_done: u32,
}

impl TreeWorld {
    fn new(seed: u64, plan: TreePlan) -> Self {
        let mut rng = Rng::new(seed, stream(1));
        let cid: Cid = rng.bytes();
        let genesis: Id = rng.bytes();
        let history = plan.history;
        let mut devs = Vec::new();
        for i in 0..plan.devices() {
            let seed: [u8; 32] = rng.bytes();
            let public = Box::new(xwing::public_key(&seed).expect("x-wing key from a seed"));
            devs.push(Dev {
                online: true,
                admin: i < plan.admins,
                wants: i < plan.members,
                banned: false,
                seed,
                public,
                st: St::Out,
                known: BTreeMap::new(),
                got: BTreeMap::new(),
                fetch: BTreeMap::new(),
                stint: None,
                mailbox: Vec::new(),
                asked: None,
                was_in: false,
                admin_sync: 0,
            });
        }
        let relays = plan
            .relays
            .iter()
            .map(|&mode| RelaySt {
                mode,
                stored: Vec::new(),
                has: BTreeSet::new(),
                prevs: BTreeSet::new(),
            })
            .collect();
        let mut keys = Rng::new(seed, stream(2));
        let mut pick = Rng::new(seed, stream(3));
        let cap = 1u32 << plan.depth;
        let mut free: Vec<u32> = (0..cap).collect();
        pick.shuffle(&mut free);
        let mut leaves: BTreeMap<usize, u32> = BTreeMap::new();
        for (d, &j) in free.iter().take(plan.members).enumerate() {
            leaves.insert(d, j);
        }
        let mut sorted: Vec<u32> = leaves.values().copied().collect();
        sorted.sort_unstable();
        let salt: [u8; 16] = keys.bytes();
        let fresh: Vec<Key> = (0..2 * cap - 1).map(|_| keys.bytes()).collect();
        let input = RekeyInput {
            salt,
            prev: genesis,
            period: 0,
            back: None,
        };
        let (tree, r) =
            KeeperTree::first_keying(cid, plan.mode, history, plan.depth, &sorted, &fresh, &input)
                .expect("first keying");
        let k = Keeper {
            who: 0,
            tree,
            head: genesis,
            line: Vec::new(),
            term: 1,
            keys,
            pick,
            pending: Vec::new(),
            leaves,
            back: ([0; 32], [0; 32]),
            online: true,
            built: BTreeSet::new(),
            banned: BTreeSet::new(),
        };
        let mut w = TreeWorld {
            seed,
            plan,
            cid,
            history,
            now: 0,
            queue: BTreeMap::new(),
            qn: 0,
            rng,
            devs,
            keepers: [None, None],
            copy_until: 0,
            snaps: BTreeMap::new(),
            eps: BTreeMap::new(),
            order: Vec::new(),
            genesis,
            relays,
            posts: Vec::new(),
            stints: Vec::new(),
            fork: None,
            repairs: Vec::new(),
            copies: Vec::new(),
            wrap_keys: BTreeMap::new(),
            unique: BTreeMap::new(),
            failures: Vec::new(),
            log: Vec::new(),
            stats: BTreeMap::new(),
            forks_done: 0,
        };
        let mut k = k;
        let e0 = w.publish(&mut k, r, true, Vec::new(), Vec::new());
        w.keepers[0] = Some(k);
        // the first members key from the first keying's seals
        for d in 0..w.plan.members {
            let leaf = w.eps[&e0].members[&d];
            w.stints.push(Stint {
                dev: d,
                leaf,
                know: Vec::new(),
                ends: Vec::new(),
                packet: None,
            });
            w.devs[d].stint = Some(w.stints.len() - 1);
            w.devs[d].was_in = true;
            let ep = &w.eps[&e0];
            let meta = (ep.prev, ep.term);
            let rref = RekeyRef::new(&RekeyHeader::parse(&ep.header).expect("header"), ep.prev, 0);
            let leaf = ep.members[&d];
            let (lk, _) = xwing::open_rebuild(&w.devs[d].seed, &cid, &ep.prev, leaf, &ep.seals[&leaf])
                .expect("first keying seal");
            let wraps = w.wraps_for(&e0, ep.depth, leaf);
            let path = MemberPath::from_first_keying(cid, history, &rref, leaf, &lk, &wraps)
                .expect("first keying path");
            w.devs[d].known.insert(e0, meta);
            w.note(d, &path);
            w.devs[d].st = St::In {
                path,
                applied: vec![e0],
            };
        }
        w
    }

    fn at(&mut self, t: u64, e: Ev) {
        self.qn += 1;
        self.queue.insert((t, self.qn), e);
    }

    pub(crate) fn note_log(&mut self, s: String) {
        self.log.push(format!("{:>6} {s}", self.now / MIN));
    }

    pub(crate) fn stat(&mut self, k: &'static str) {
        *self.stats.entry(k).or_insert(0) += 1;
    }

    pub(crate) fn fail(&mut self, inv: &'static str, detail: String) {
        self.note_log(format!("FAIL {inv}: {detail}"));
        self.failures.push(Failure {
            inv,
            time: self.now,
            detail,
        });
    }

    fn period(&self) -> u32 {
        match self.history {
            History::On => 0,
            History::Off => (self.now / PERIOD) as u32,
        }
    }

    fn keeper(&self, who: u8) -> Option<&Keeper> {
        self.keepers[who as usize].as_ref()
    }

    fn go(&mut self) {
        for d in 0..self.devs.len() {
            let t = self.rng.range(MIN, 30 * MIN);
            self.at(t, Ev::Tick(d));
        }
        self.at(BATCH, Ev::Batch(0));
        for i in 0..self.plan.faults.len() {
            let t = self.plan.faults[i].0;
            self.at(t, Ev::Fault(i));
        }
        self.at(END, Ev::End);
        while let Some(((t, _), e)) = self.queue.pop_first() {
            self.now = t;
            if matches!(e, Ev::End) {
                self.end();
                break;
            }
            self.handle(e);
        }
    }

    fn handle(&mut self, e: Ev) {
        match e {
            Ev::Tick(d) => self.tick(d),
            Ev::Batch(who) => self.batch(who),
            Ev::Request(r) => {
                for k in self.keepers.iter_mut().flatten() {
                    if !k.pending.contains(&r) {
                        k.pending.push(r);
                    }
                }
            }
            Ev::RelayIn { relay, id } => self.relay_in(relay, id),
            Ev::Deliver { dev, id, piece } => self.deliver(dev, id, piece),
            Ev::Packet(d, p) => {
                if self.devs[d].online {
                    self.packet_in(d, *p);
                } else {
                    self.devs[d].mailbox.push(*p);
                }
            }
            Ev::Fault(i) => self.fault(i),
            Ev::Online(d) => {
                self.devs[d].online = true;
                for p in core::mem::take(&mut self.devs[d].mailbox) {
                    self.packet_in(d, p);
                }
            }
            Ev::KeeperOnline => {
                if let Some(k) = self.keepers[0].as_mut() {
                    k.online = true;
                }
            }
            Ev::Repair => self.repair(),
            Ev::CopyStop => {
                self.keepers[1] = None;
                self.note_log("second keeper stops".into());
            }
            Ev::End => {}
        }
    }

    // ---- the keeper

    fn input<'a>(&self, salt: [u8; 16], prev: Id, back: &'a (Key, Key)) -> RekeyInput<'a> {
        RekeyInput {
            salt,
            prev,
            period: self.period(),
            back: (self.history == History::On).then_some(Back {
                ck: &back.0,
                hs: &back.1,
            }),
        }
    }

    fn fresh(k: &mut Keeper, n: usize) -> Vec<Key> {
        (0..n)
            .map(|_| {
                loop {
                    let x: Key = k.keys.bytes();
                    if x != [0; 32] {
                        break x;
                    }
                }
            })
            .collect()
    }

    fn batch(&mut self, who: u8) {
        let Some(mut k) = self.keepers[who as usize].take() else {
            return;
        };
        if who == 1 && self.now >= self.copy_until {
            return;
        }
        let next = self.now + BATCH + self.rng.range(0, 10 * MIN) - 5 * MIN;
        self.at(next, Ev::Batch(who));
        if k.online {
            self.batch_with(&mut k);
        }
        self.keepers[who as usize] = Some(k);
    }

    fn batch_with(&mut self, k: &mut Keeper) {
        let p = self.period();
        if self.history == History::Off && p > k.tree.period() {
            k.tree.advance(p).expect("keeper advance");
        }
        let mut removals: Vec<usize> = Vec::new();
        let mut joins: Vec<usize> = Vec::new();
        let mut keep = Vec::new();
        let mut resend = Vec::new();
        for r in core::mem::take(&mut k.pending) {
            match r {
                Req::Leave(d) | Req::Ban(d) => {
                    if matches!(r, Req::Ban(_)) {
                        k.banned.insert(d);
                    }
                    if k.leaves.contains_key(&d) && !removals.contains(&d) {
                        removals.push(d);
                    }
                }
                Req::Join(d) => {
                    if k.banned.contains(&d) || removals.contains(&d) {
                        continue;
                    }
                    if k.leaves.contains_key(&d) {
                        // a member asking again lost or ignored its packet
                        if !resend.contains(&d) {
                            resend.push(d);
                        }
                        continue;
                    }
                    if joins.len() >= 4 {
                        keep.push(r);
                    } else if !joins.contains(&d) {
                        joins.push(d);
                    }
                }
            }
        }
        k.pending = keep;
        for d in resend {
            if !removals.contains(&d) {
                let leaf = k.leaves[&d];
                self.stat("join packet sent again");
                self.send_packet(k, d, leaf, true);
            }
        }
        let admin_out = removals.iter().any(|&d| self.devs[d].admin);
        let rebuild = (k.pick.chance(self.plan.rebuild) && self.now < QUIET) || admin_out;
        if !rebuild && removals.is_empty() && joins.is_empty() {
            return;
        }
        if rebuild {
            if admin_out {
                self.stat("admin removed, rebuild");
                for &d in &removals {
                    if self.devs[d].admin {
                        let j = k.leaves[&d];
                        self.admin_know(d, j, k);
                    }
                }
            }
            let gone = Self::with_leaves(k, &removals);
            self.silent_remove(k, &removals);
            let fresh = {
                let n = 2 * k.tree.capacity() as usize - 1;
                Self::fresh(k, n)
            };
            let back = k.back;
            let prev = k.head;
            let input = self.input(k.keys.bytes(), prev, &back);
            let r = k.tree.rebuild(&fresh, &input).expect("rebuild");
            removals.clear();
            self.publish(k, r, false, gone, Vec::new());
            self.stat("rebuild");
            if joins.is_empty() {
                return;
            }
        }
        match self.plan.mode {
            Mode::Private => self.join_batch(k, removals, joins),
            Mode::Public => self.public_batch(k, removals, joins),
        }
    }

    /// takes leaves out of the tree without publishing, before a rebuild or a repair: the rebuild that
    /// follows replaces every key
    fn silent_remove(&mut self, k: &mut Keeper, devs: &[usize]) {
        let mut leaves: Vec<u32> = devs.iter().filter_map(|d| k.leaves.get(d).copied()).collect();
        if leaves.is_empty() {
            return;
        }
        leaves.sort_unstable();
        let nodes = k.tree.remove_nodes(&leaves).expect("remove nodes");
        let fresh = Self::fresh(k, nodes.len());
        let back = k.back;
        let prev = k.head;
        let input = self.input(k.keys.bytes(), prev, &back);
        k.tree.remove(&leaves, &fresh, &input).expect("silent remove");
        for d in devs {
            k.leaves.remove(d);
        }
    }

    fn with_leaves(k: &Keeper, devs: &[usize]) -> Vec<(usize, u32)> {
        devs.iter()
            .filter_map(|d| k.leaves.get(d).map(|&j| (*d, j)))
            .collect()
    }

    fn free_leaves(k: &Keeper) -> Vec<u32> {
        (0..k.tree.capacity()).filter(|&j| !k.tree.is_member(j)).collect()
    }

    fn grow(&mut self, k: &mut Keeper) -> bool {
        if k.tree.depth() >= MAX_DEPTH {
            return false;
        }
        let fresh = {
            let n = k.tree.grow_fresh_count();
            Self::fresh(k, n)
        };
        let back = k.back;
        let prev = k.head;
        let input = self.input(k.keys.bytes(), prev, &back);
        let r = k.tree.grow(&fresh, &input).expect("grow");
        // a grow renumbers: leaves keep their index
        self.publish(k, r, false, Vec::new(), Vec::new());
        self.stat("grow");
        true
    }

    fn join_batch(&mut self, k: &mut Keeper, removals: Vec<usize>, mut joins: Vec<usize>) {
        while Self::free_leaves(k).len() < joins.len() && self.grow(k) {}
        let mut free = Self::free_leaves(k);
        joins.truncate(free.len());
        if removals.is_empty() && joins.is_empty() {
            return;
        }
        let mut rem: Vec<u32> = removals.iter().map(|d| k.leaves[d]).collect();
        rem.sort_unstable();
        k.pick.shuffle(&mut free);
        let mut joined: Vec<(u32, usize)> = joins.iter().zip(&free).map(|(&d, &j)| (j, d)).collect();
        joined.sort_unstable();
        let jl: Vec<u32> = joined.iter().map(|x| x.0).collect();
        let nodes = k.tree.path_nodes(&rem, &jl).expect("path nodes");
        let fresh = Self::fresh(k, nodes.len());
        let jk: Vec<(u32, Key)> = jl.iter().map(|&j| (j, Self::fresh(k, 1)[0])).collect();
        let back = k.back;
        let prev = k.head;
        let input = self.input(k.keys.bytes(), prev, &back);
        let r = k.tree.path_rekey(&rem, &jk, &fresh, &input).expect("path rekey");
        let gone = Self::with_leaves(k, &removals);
        for d in &removals {
            k.leaves.remove(d);
        }
        for &(j, d) in &joined {
            k.leaves.insert(d, j);
        }
        self.publish(k, r, false, gone, Vec::new());
        if !joined.is_empty() {
            self.stat(match self.plan.mode {
                Mode::Private => "private join rekey",
                Mode::Public => "public join rekey",
            });
        }
        for (j, d) in joined {
            self.send_packet(k, d, j, false);
        }
    }

    fn public_batch(&mut self, k: &mut Keeper, removals: Vec<usize>, joins: Vec<usize>) {
        // history off: a removal makes this period one with a rekey, so its joins go into the same path
        // rekey, as do joins in a period that had one already (8.2)
        let p = self.period();
        let off = self.history == History::Off;
        if !joins.is_empty() && (k.tree.period_rekeyed(p) || off && !removals.is_empty()) {
            return self.join_batch(k, removals, joins);
        }
        if !removals.is_empty() {
            let mut rem: Vec<u32> = removals.iter().map(|d| k.leaves[d]).collect();
            rem.sort_unstable();
            let nodes = k.tree.remove_nodes(&rem).expect("remove nodes");
            let fresh = Self::fresh(k, nodes.len());
            let back = k.back;
            let prev = k.head;
            let input = self.input(k.keys.bytes(), prev, &back);
            let r = k.tree.remove(&rem, &fresh, &input).expect("remove");
            let gone = Self::with_leaves(k, &removals);
            for d in &removals {
                k.leaves.remove(d);
            }
            self.publish(k, r, false, gone, Vec::new());
        }
        for (i, &d) in joins.iter().enumerate() {
            if Self::free_leaves(k).is_empty() && !self.grow(k) {
                return;
            }
            let leaf = k.tree.free_leaf(k.pick.u64()).expect("free leaf");
            // a grow is a rekey of this period too, and a leaf below an old root takes a rekey (8.9)
            if k.tree.join_needs_rekey(leaf, self.period()) {
                return self.join_batch(k, Vec::new(), joins[i..].to_vec());
            }
            let key = Self::fresh(k, 1)[0];
            k.tree.join(leaf, &key, self.period()).expect("public join");
            k.leaves.insert(d, leaf);
            self.stat("public join");
            self.send_packet(k, d, leaf, false);
        }
    }

    /// the last posts a keeper reads, newest last
    fn last_posts(&self, k: &Keeper, n: usize) -> Vec<usize> {
        let mine: Vec<usize> = (0..self.posts.len())
            .filter(|&i| self.posts[i].time < self.now && k.built.contains(&self.posts[i].epoch))
            .collect();
        mine[mine.len().saturating_sub(n)..].to_vec()
    }

    fn send_packet(&mut self, k: &Keeper, d: usize, leaf: u32, resent: bool) {
        let p = k.tree.period();
        let keys = k.tree.path_keys(leaf, p).expect("path keys").to_vec();
        let (post_keys, want) = match self.history {
            History::On => (Vec::new(), Vec::new()),
            History::Off => {
                let n = if self.plan.bug == Some(Bug::WideWindow) {
                    POST_KEYS + 1
                } else {
                    POST_KEYS
                };
                (self.last_posts(k, n), self.last_posts(k, POST_KEYS))
            }
        };
        let pk = Packet {
            who: k.who,
            time: self.now,
            epoch: k.head,
            line: k.line.clone(),
            depth: k.tree.depth(),
            leaf,
            period: p,
            keys,
            post_keys,
            want,
            resent,
        };
        let t = self.now + self.rng.range(MIN, 10 * MIN);
        self.at(t, Ev::Packet(d, Box::new(pk)));
    }

    /// an admin syncs the keeper's tree into the membership the keeper gave it. a membership this keeper
    /// ended takes nothing: let in again at the same leaf, the device syncs into the new one once its
    /// packet arrives
    fn admin_know(&mut self, d: usize, leaf: u32, k: &Keeper) {
        if k.who != 0 {
            return;
        }
        if let Some(s) = self.devs[d].stint
            && self.stints[s].leaf == leaf
            && !self.stints[s].ends.iter().any(|e| self.eps[e].who == 0)
            && self.stints[s].packet.as_ref().is_none_or(|p| p.who == 0)
        {
            let mut kn = tree_know(&k.tree);
            self.stints[s].know.append(&mut kn);
        }
        self.devs[d].admin_sync = self.now;
    }

    /// the wrap key of every wrap, from the keeper's tree after the rekey: AEAD keys never repeat with
    /// another plaintext (invariant 8)
    fn check_wraps(&mut self, k: &Keeper, r: &Rekey) {
        let cap = k.tree.capacity();
        for w in &r.wraps {
            if w.child >= cap && !k.tree.is_member(w.child - cap) {
                // a rebuild wraps under free leaves' keys, then drops them
                continue;
            }
            let u = k.tree.key_at(w.child, r.period).expect("child key");
            if w.open(&u, &r.salt, &self.cid, KIND_REKEY, &r.prev).is_err() {
                self.fail(
                    "sim",
                    format!("wrap under {} does not open with the tree's key", w.child),
                );
                continue;
            }
            let wk = *wrap::wrap_key(&u, &r.salt, &self.cid, KIND_REKEY, &r.prev, w.child);
            match self.wrap_keys.get(&wk) {
                Some(ct) if ct != &w.ct => {
                    self.fail(
                        "8 aead key reused",
                        format!("wrap key under {} seals two plaintexts", w.child),
                    );
                }
                Some(_) => self.stat("same wrap twice"),
                None => {
                    self.wrap_keys.insert(wk, w.ct);
                }
            }
        }
    }

    fn unique(&mut self, what: u8, v: [u8; 32], id: Id) {
        if let Some(o) = self.unique.insert((what, v), id) {
            let name = ["root", "salt", "history secret"][what as usize];
            self.fail(
                "22 epoch keys unique",
                format!("{name} of {} repeats {}", short(&id), short(&o)),
            );
        }
    }

    fn publish(
        &mut self,
        k: &mut Keeper,
        r: Rekey,
        first: bool,
        gone: Vec<(usize, u32)>,
        voided: Vec<[u8; VOIDED_LEN]>,
    ) -> Id {
        let removed: Vec<usize> = gone.iter().map(|x| x.0).collect();
        let mut r = r;
        if self.plan.bug == Some(Bug::DropWrap) && r.kind == KIND_PATH && !r.wraps.is_empty() {
            r.wraps.pop();
            r.parts = wrap::split(&r.wraps);
            r.parts_root = wrap::parts_root(&r.parts);
        }
        let header = r.header(k.line.len() as u32, [0; 32]).encode();
        let id = h(&[b"sim rekey", &r.prev, &k.term.to_be_bytes(), &header]);
        if self.eps.contains_key(&id) {
            // the same rekey twice is one entry
            self.stat("same rekey twice");
        } else {
            let mut seals = BTreeMap::new();
            if r.kind == KIND_REBUILD {
                for (&d, &j) in &k.leaves {
                    let lk = k.tree.leaf_key(j).expect("leaf key");
                    let rand: [u8; 64] = k.keys.bytes();
                    let item = xwing::seal_rebuild(
                        &self.devs[d].public,
                        &self.cid,
                        &r.prev,
                        j,
                        &lk,
                        &[0; 294],
                        &rand,
                    )
                    .expect("rebuild seal");
                    seals.insert(j, item);
                }
            }
            let er = Er {
                epoch: id,
                period: r.period,
            };
            let ck = *EpochKeys::derive(&r.root, &self.cid, &er).content;
            self.check_wraps(k, &r);
            let salt16 = {
                let mut s = [0u8; 32];
                s[..16].copy_from_slice(&r.salt);
                s
            };
            self.unique(0, *r.root, id);
            self.unique(1, salt16, id);
            self.unique(2, *r.history_secret, id);
            let ep = Ep {
                id,
                prev: r.prev,
                term: k.term,
                who: k.who,
                kind: r.kind,
                depth: r.depth,
                period: r.period,
                first,
                header,
                parts: r.parts.clone(),
                wraps: r.wraps.clone(),
                seals,
                voided,
                root: *r.root,
                salt: r.salt,
                ck,
                hs: *r.history_secret,
                link: r.history_link,
                members: k.leaves.clone(),
                removed: removed.clone(),
                time: self.now,
            };
            self.eps.insert(id, ep);
            self.order.push(id);
            let kind = ["?", "path", "repair", "rebuild", "grow"][r.kind as usize];
            self.note_log(format!(
                "k{} {kind} {} on {} t{} d{} p{} wraps {} members {} out {:?}",
                k.who,
                short(&id),
                short(&r.prev),
                k.term,
                r.depth,
                r.period,
                r.wraps.len(),
                k.leaves.len(),
                removed
            ));
            for i in 0..self.relays.len() {
                let t = self.now
                    + if i == 0 {
                        self.rng.range(5, 60)
                    } else {
                        self.rng.range(30, 20 * MIN)
                    };
                self.at(t, Ev::RelayIn { relay: i, id });
            }
            for &(d, leaf) in &gone {
                // only a removal of the leaf this membership holds ends it: the other keeper may hold the
                // same device at another leaf
                for s in self.stints.iter_mut().filter(|s| s.dev == d && s.leaf == leaf) {
                    s.ends.push(id);
                }
                if self.plan.bug == Some(Bug::LeakPath)
                    && let Some((_, &j)) = k.leaves.iter().next()
                {
                    let leak = k.tree.path_keys(j, r.period).expect("path keys");
                    let dep = k.tree.depth();
                    let nodes = kt::path(dep, j).expect("path");
                    if let Some(s) = self.devs[d].stint {
                        for (v, key) in nodes.iter().zip(leak.iter()) {
                            self.stints[s].know.push((tag(dep, *v), *key, r.period));
                        }
                    }
                }
            }
            if k.who == 1
                && let Some(c) = self.copies.last_mut()
            {
                c.0.append(&mut tree_know(&k.tree));
            }
        }
        let ck = self.eps[&id].ck;
        k.back = (ck, *r.history_secret);
        k.head = id;
        k.line.push(id);
        k.built.insert(id);
        if k.who == 0 {
            self.snaps.insert(id, k.clone());
            for (&d, &j) in &k.leaves {
                if self.devs[d].admin && self.now >= self.devs[d].admin_sync + 4 * HOUR {
                    self.admin_know(d, j, k);
                }
            }
        }
        id
    }

    // ---- faults

    fn fault(&mut self, i: usize) {
        let (_, f) = self.plan.faults[i];
        match f {
            Fault::Fork { back, secs } => {
                if self.fork.is_some() || self.keepers[1].is_some() {
                    return;
                }
                let Some(p) = self.keeper(0) else { return };
                let n = p.line.len();
                let base = p.line[n - 1 - back.min(n - 1)];
                let mut c = self.snaps[&base].clone();
                c.who = 1;
                let mut pending = c.pending.clone();
                for r in &p.pending {
                    if !pending.contains(r) {
                        pending.push(*r);
                    }
                }
                c.pending = pending;
                c.online = true;
                self.forks_done += 1;
                if !self.plan.replay {
                    c.keys = Rng::new(self.seed, stream(10 + 2 * self.forks_done));
                    c.pick = Rng::new(self.seed, stream(11 + 2 * self.forks_done));
                }
                self.copies.push((tree_know(&c.tree), None));
                self.keepers[1] = Some(c);
                self.fork = Some(base);
                self.copy_until = self.now + secs + COPY_AFTER;
                self.note_log(format!("fork: a second keeper writes from {}", short(&base)));
                self.stat("fork");
                let t = self.now + self.rng.range(MIN, BATCH);
                self.at(t, Ev::Batch(1));
                if self.plan.bug != Some(Bug::NoRepair) {
                    self.at(self.now + secs, Ev::Repair);
                }
                self.at(self.copy_until, Ev::CopyStop);
            }
            Fault::KeeperOffline { secs } => {
                if let Some(k) = self.keepers[0].as_mut() {
                    k.online = false;
                }
                self.note_log("keeper offline".into());
                self.at(self.now + secs, Ev::KeeperOnline);
            }
            Fault::DeviceOffline { dev, secs } => {
                self.devs[dev].online = false;
                self.at(self.now + secs, Ev::Online(dev));
            }
        }
    }

    /// the keeper's repair on the common base: requests in the voided rekeys restated (removals first),
    /// a rebuild with fresh leaf keys sealed to every member, and the voided epochs' links. the core has no
    /// kind 2 builder or apply, so the repair here is a kind 3 rebuild at the next term
    fn repair(&mut self) {
        let Some(base) = self.fork.take() else { return };
        let Some(p) = self.keepers[0].take() else { return };
        let mut k = self.snaps[&base].clone();
        k.keys = p.keys;
        k.pick = p.pick;
        k.pending = p.pending;
        k.online = true;
        k.term = p.term.max(k.term) + 1;
        k.built = p.built;
        k.banned = p.banned;
        let anc = tree_oracle::ancestors(&self.eps, &self.order);
        let voided: Vec<Id> = self
            .order
            .iter()
            .filter(|x| **x != base && anc[*x].contains(&base))
            .copied()
            .collect();
        let mut restated: Vec<usize> = Vec::new();
        for v in &voided {
            for &d in &self.eps[v].removed {
                if k.leaves.contains_key(&d) && !restated.contains(&d) {
                    restated.push(d);
                }
            }
        }
        let gone = Self::with_leaves(&k, &restated);
        self.silent_remove(&mut k, &restated);
        let p_now = self.period();
        if self.history == History::Off && p_now > k.tree.period() {
            k.tree.advance(p_now).expect("advance");
        }
        let fresh = {
            let n = 2 * k.tree.capacity() as usize - 1;
            Self::fresh(&mut k, n)
        };
        let back = self.snaps[&base].back;
        let input = self.input(k.keys.bytes(), base, &back);
        let r = k.tree.rebuild(&fresh, &input).expect("repair rebuild");
        let items: Vec<[u8; VOIDED_LEN]> = match self.history {
            History::Off => Vec::new(),
            History::On => voided
                .iter()
                .map(|v| {
                    let e = &self.eps[v];
                    seal_voided_link(&r.history_secret, &r.salt, &self.cid, v, &e.ck, &e.hs)
                })
                .collect(),
        };
        let id = self.publish(&mut k, r, false, gone, items);
        self.note_log(format!(
            "repair {} on {} voids {} restates {:?}",
            short(&id),
            short(&base),
            voided.len(),
            restated
        ));
        self.stat("repair");
        self.repairs.push(id);
        if let Some(c) = self.copies.last_mut() {
            c.1 = Some(id);
        }
        let members = self.eps[&id].members.clone();
        for s in &mut self.stints {
            if !members.contains_key(&s.dev) && !s.ends.contains(&id) {
                s.ends.push(id);
            }
        }
        self.keepers[0] = Some(k);
    }

    // ---- relays

    fn relay_in(&mut self, r: usize, id: Id) {
        let prev = self.eps[&id].prev;
        let rel = &mut self.relays[r];
        if rel.has.contains(&id) {
            return;
        }
        if rel.mode == Relay::KeepFirst && self.now < FAULTS_END && rel.prevs.contains(&prev) {
            self.stats
                .entry("relay kept the first only")
                .and_modify(|x| *x += 1)
                .or_insert(1);
            return;
        }
        rel.prevs.insert(prev);
        rel.has.insert(id);
        rel.stored.push((id, self.now));
    }

    fn serve(&mut self, r: usize, d: usize) {
        let mode = if self.now >= FAULTS_END {
            Relay::Honest
        } else {
            self.relays[r].mode
        };
        if mode == (Relay::Withhold { victim: d }) {
            return;
        }
        let want: Vec<Id> = self.relays[r]
            .stored
            .iter()
            .filter(|(id, t)| {
                !self.devs[d].known.contains_key(id)
                    && match mode {
                        Relay::Behind { lag } => t + lag <= self.now,
                        _ => true,
                    }
            })
            .map(|x| x.0)
            .take(8)
            .collect();
        for id in want {
            let n = self.eps[&id].parts.len();
            let mut pieces = vec![Piece::Header];
            pieces.extend((0..n).map(|i| Piece::Part(i, None)));
            for mut piece in pieces {
                let mut copies = 1;
                let mut extra = 0;
                match mode {
                    Relay::Lossy { drop, dup, delay } => {
                        if self.rng.chance(drop) {
                            self.stat("piece dropped");
                            continue;
                        }
                        if self.rng.chance(dup) {
                            copies = 2;
                            self.stat("piece duplicated");
                        }
                        extra = self.rng.range(0, delay);
                    }
                    Relay::Corrupt { per_mille } => {
                        if let Piece::Part(i, _) = piece
                            && self.rng.chance(per_mille)
                        {
                            let len = self.eps[&id].parts[i].items.len();
                            piece = Piece::Part(i, Some(self.rng.below(len as u64) as usize));
                        }
                    }
                    _ => {}
                }
                for _ in 0..copies {
                    let t = self.now + self.rng.range(2, 90) + extra;
                    self.at(t, Ev::Deliver { dev: d, id, piece });
                }
            }
        }
    }

    // ---- members

    fn wraps_for(&self, id: &Id, depth: u8, leaf: u32) -> Vec<Wrap> {
        Self::pick_wraps(&self.eps[id].parts, depth, leaf)
    }

    /// the top part and the member's own bucket
    fn pick_wraps(parts: &[Part], depth: u8, leaf: u32) -> Vec<Wrap> {
        let b = bucket_of(depth, leaf);
        let mut out = Vec::new();
        for p in parts.iter().filter(|p| p.bucket == wrap::TOP || p.bucket == b) {
            out.extend(wrap::parse_items(&p.items, depth).expect("verified items"));
        }
        out
    }

    fn deliver(&mut self, d: usize, id: Id, piece: Piece) {
        if !self.devs[d].online || self.devs[d].known.contains_key(&id) {
            return;
        }
        let ep = &self.eps[&id];
        let n = ep.parts.len();
        let f = self.devs[d].fetch.entry(id).or_default();
        match piece {
            Piece::Header => f.header = true,
            Piece::Part(i, flip) => {
                let mut b = ep.parts[i].items.clone();
                if let Some(x) = flip {
                    b[x] ^= 0x40;
                }
                f.parts.insert(i, b);
            }
        }
        if !f.header || f.parts.len() < n {
            return;
        }
        let f = self.devs[d].fetch.remove(&id).expect("fetch");
        let hd = match RekeyHeader::parse(&ep.header) {
            Ok(x) => x,
            Err(e) => {
                self.fail("sim", format!("header of {} does not parse: {e:?}", short(&id)));
                return;
            }
        };
        let parts: Vec<Part> = ep
            .parts
            .iter()
            .zip(f.parts.into_values())
            .map(|(p, items)| Part {
                bucket: p.bucket,
                index: p.index,
                count: p.count,
                items,
            })
            .collect();
        if usize::from(hd.part_count) != parts.len() || wrap::parts_root(&parts) != hd.parts_root {
            // a part that does not match the parts root is fetched again
            self.stat("bad part refused");
            return;
        }
        let rref = RekeyRef::new(&hd, ep.prev, ep.period);
        let meta = (ep.prev, ep.term);
        if !self.devs[d].known.contains_key(&ep.prev) && ep.prev != self.genesis {
            self.stat("rekey before its prev");
        }
        self.devs[d].got.insert(id, Got { rref, parts });
        self.devs[d].known.insert(id, meta);
        self.apply(d);
    }

    /// the line a member follows: from the genesis, the child of the highest term. it stops where two
    /// children share that term (fork evidence)
    fn line(&self, d: usize) -> (Vec<Id>, bool) {
        let mut kids: BTreeMap<Id, Vec<(u32, Id)>> = BTreeMap::new();
        for (id, (prev, term)) in &self.devs[d].known {
            kids.entry(*prev).or_default().push((*term, *id));
        }
        let mut out = Vec::new();
        let mut cur = self.genesis;
        while let Some(ch) = kids.get(&cur) {
            let top = ch.iter().map(|x| x.0).max().expect("children");
            let best: Vec<&(u32, Id)> = ch.iter().filter(|x| x.0 == top).collect();
            if best.len() > 1 {
                return (out, true);
            }
            cur = best[0].1;
            out.push(cur);
        }
        (out, false)
    }

    fn note(&mut self, d: usize, p: &MemberPath) {
        if let Some(s) = self.devs[d].stint {
            let mut kn = path_know(p);
            self.stints[s].know.append(&mut kn);
        }
    }

    /// invariant 4: a member's root is the keeper's for that epoch
    fn check_root(&mut self, d: usize, id: &Id, p: &MemberPath) {
        let ep = &self.eps[id];
        let want = tick_n(&self.cid, &ep.root, p.period() - ep.period).expect("tick");
        if p.root() != &*want {
            let s = format!("device {d} at {} holds another root", short(id));
            self.fail("4 keys agree", s);
        }
    }

    fn out(&mut self, d: usize, why: &str) {
        self.devs[d].st = St::Out;
        self.devs[d].stint = None;
        self.note_log(format!("device {d} out: {why}"));
        if self.devs[d].wants && !self.devs[d].banned {
            // a join from a voided rekey: the request goes again
            self.stat("join sent again");
            self.ask_join(d);
        }
    }

    fn apply(&mut self, d: usize) {
        loop {
            let (line, _) = self.line(d);
            let St::In { path, applied } = &self.devs[d].st else {
                return;
            };
            // the common prefix: past it the member is off the line, on a voided branch
            let c = line.iter().zip(applied).take_while(|(a, b)| a == b).count();
            let off = c < applied.len();
            if c == line.len() {
                return;
            }
            let next = line[c];
            let Some(g) = self.devs[d].got.get(&next) else {
                // known only from a join packet: nothing to apply
                return;
            };
            let ep = &self.eps[&next];
            let (kind, voided, who) = (ep.kind, !ep.voided.is_empty(), ep.who);
            let leaf = path.leaf();
            let wraps = Self::pick_wraps(&g.parts, ep.depth, leaf);
            let fewer = wraps.len() < ep.wraps.len();
            let res = if kind == KIND_REBUILD {
                Some(match ep.seals.get(&leaf) {
                    None => Err(Error::NotHeld),
                    // a leaf another branch gave to someone else: the seal is not this device's
                    Some(item) => xwing::open_rebuild(&self.devs[d].seed, &self.cid, &ep.prev, leaf, item)
                        .map_err(|_| Error::NotHeld)
                        .and_then(|(lk, _)| {
                            MemberPath::from_rebuild(self.cid, self.history, &g.rref, leaf, &lk, &wraps)
                        }),
                })
            } else if off {
                None
            } else {
                Some(path.apply(&g.rref, &wraps))
            };
            if fewer {
                self.stat("member fetched its bucket only");
            }
            match res {
                None => {
                    // off the line and the next step is no rebuild: it cannot follow
                    self.stat("member stuck off the line");
                    return;
                }
                Some(Ok(m)) => {
                    self.check_root(d, &next, &m);
                    self.note(d, &m);
                    if voided {
                        self.check_voided(d, &next, &m);
                    }
                    if kind == KIND_GROW {
                        self.stat("member followed a grow");
                    }
                    if off {
                        self.stat("member moved to the repaired line");
                    }
                    self.devs[d].st = St::In {
                        path: m,
                        applied: line[..=c].to_vec(),
                    };
                }
                Some(Err(e @ (Error::NotHeld | Error::Kcv))) => {
                    if self.eps[&next].members.get(&d) == Some(&leaf) && who == self.issuer(d) {
                        // the keeper still holds it at this leaf: its wrap or seal is missing or wrong
                        let s = format!("device {d} at leaf {leaf} cannot apply {}: {e:?}", short(&next));
                        self.fail("4 keys agree", s);
                        return;
                    }
                    self.out(d, "not in the rekey");
                    return;
                }
                Some(Err(Error::Period | Error::Aead)) if self.issuer(d) != who => {
                    // a rekey from the other keeper, whose tree gave this leaf or period to someone else:
                    // the member waits for the fork to show and the repair
                    self.stat("member waits on the other keeper's rekey");
                    return;
                }
                Some(Err(e)) => {
                    let s = format!("device {d} cannot apply {}: {e:?}", short(&next));
                    self.fail("4 keys agree", s);
                    return;
                }
            }
        }
    }

    /// the keeper that gave the device its membership: the first members' is the keeper
    fn issuer(&self, d: usize) -> u8 {
        self.devs[d]
            .stint
            .and_then(|s| self.stints[s].packet.as_ref())
            .map_or(0, |p| p.who)
    }

    /// a member that applied a repair opens its voided epoch links (invariant 19, history on)
    fn check_voided(&mut self, d: usize, id: &Id, m: &MemberPath) {
        let ep = &self.eps[id];
        let mut bad = Vec::new();
        let hs = history_secret(m.root(), &ep.salt, &self.cid, &ep.prev);
        for item in &ep.voided {
            match open_voided_link(&hs, &ep.salt, &self.cid, item) {
                Ok((v, ck, hs)) => {
                    let e = &self.eps[&v];
                    if *ck != e.ck || *hs != e.hs {
                        bad.push(short(&v));
                    }
                }
                Err(_) => bad.push("item".into()),
            }
        }
        if bad.is_empty() {
            self.stat("voided links opened");
        } else {
            self.fail(
                "19 repair",
                format!("device {d} at {}: voided links {bad:?}", short(id)),
            );
        }
    }

    fn ask_join(&mut self, d: usize) {
        self.devs[d].asked = Some(self.now);
        let t = self.now + self.rng.range(MIN, 10 * MIN);
        self.at(t, Ev::Request(Req::Join(d)));
    }

    fn packet_in(&mut self, d: usize, pk: Packet) {
        let dev = &self.devs[d];
        if matches!(dev.st, St::In { .. }) || !dev.wants || dev.banned {
            self.stat("join packet not needed");
            return;
        }
        let path = match MemberPath::from_join(self.cid, self.history, pk.depth, pk.leaf, pk.period, &pk.keys)
        {
            Ok(p) => p,
            Err(e) => {
                self.fail("4 keys agree", format!("join packet for {d} refused: {e:?}"));
                return;
            }
        };
        self.check_root(d, &pk.epoch, &path);
        for id in &pk.line {
            let e = &self.eps[id];
            self.devs[d].known.insert(*id, (e.prev, e.term));
        }
        self.stints.push(Stint {
            dev: d,
            leaf: pk.leaf,
            know: path_know(&path),
            ends: Vec::new(),
            packet: Some(pk.clone()),
        });
        let s = self.stints.len() - 1;
        if self.devs[d].was_in {
            self.stat("rejoin");
        }
        self.devs[d].stint = Some(s);
        self.devs[d].was_in = true;
        self.devs[d].asked = None;
        self.note_log(format!(
            "device {d} joins at leaf {} on {}",
            pk.leaf,
            short(&pk.epoch)
        ));
        if self.history == History::On {
            self.walk(d, &pk.epoch, path.root());
        }
        self.devs[d].st = St::In {
            path,
            applied: pk.line,
        };
        self.apply(d);
    }

    /// history on: from the joiner's root, every link back to the first keying, each content key the
    /// keeper's
    fn walk(&mut self, d: usize, from: &Id, root: &Key) {
        match tree_oracle::walk(self, from, root) {
            Ok(n) => {
                *self.stats.entry("history links walked").or_insert(0) += n as u64;
                self.stat("joiner walked to the first keying");
            }
            Err(s) => self.fail("history on walk", format!("device {d} from {}: {s}", short(from))),
        }
    }

    fn tick(&mut self, d: usize) {
        let next = self.now + self.rng.range(15 * MIN, 45 * MIN);
        self.at(next, Ev::Tick(d));
        if !self.devs[d].online {
            return;
        }
        let r = self.rng.below(self.relays.len() as u64) as usize;
        self.serve(r, d);
        self.apply(d);
        if self.now >= QUIET {
            return;
        }
        let (line, forked) = self.line(d);
        let (wants, banned) = (self.devs[d].wants, self.devs[d].banned);
        let up = match &self.devs[d].st {
            St::In { applied, .. } => Some(!forked && applied.last() == line.last()),
            St::Out => None,
        };
        match up {
            Some(_) if !wants => {
                // a leave not yet answered goes again
                if self.rng.chance(100) {
                    let req = if banned { Req::Ban(d) } else { Req::Leave(d) };
                    let t = self.now + self.rng.range(MIN, 10 * MIN);
                    self.at(t, Ev::Request(req));
                }
            }
            Some(up) => {
                if up && self.rng.chance(300) {
                    self.post(d);
                }
                if self.rng.chance(self.plan.churn) {
                    let ban = self.rng.chance(self.plan.bans);
                    self.devs[d].wants = false;
                    let req = if ban {
                        self.devs[d].banned = true;
                        self.stat("ban");
                        Req::Ban(d)
                    } else {
                        self.stat("leave");
                        Req::Leave(d)
                    };
                    let t = self.now + self.rng.range(MIN, 10 * MIN);
                    self.at(t, Ev::Request(req));
                }
            }
            None => {
                if banned {
                    return;
                }
                if !wants && self.rng.chance(self.plan.joins) {
                    self.devs[d].wants = true;
                }
                let asked = self.devs[d].asked;
                if self.devs[d].wants && asked.is_none_or(|t| self.now >= t + 2 * HOUR) {
                    self.ask_join(d);
                }
            }
        }
    }

    /// a post under the member's epoch at the current period (the sim's own post model)
    fn post(&mut self, d: usize) {
        let p = self.period();
        let St::In { path, applied } = &self.devs[d].st else {
            return;
        };
        let e = *applied.last().expect("applied");
        let m = path.advance(p).expect("advance");
        let ck = *m.epoch_keys(e).content;
        let ep = &self.eps[&e];
        let want = tick_n(&self.cid, &ep.root, p - ep.period).expect("tick");
        let er = Er { epoch: e, period: p };
        let ok = *EpochKeys::derive(&want, &self.cid, &er).content == ck;
        let n = self.posts.len();
        self.posts.push(Post {
            time: self.now,
            epoch: e,
            period: p,
            key: post_key(&ck, n),
        });
        if !ok {
            self.fail(
                "4 keys agree",
                format!("device {d} posts under another content key"),
            );
        }
    }

    // ---- the end of a run

    fn end(&mut self) {
        let Some(k) = self.keepers[0].clone() else { return };
        let head = k.head;
        let p = self.period();
        // liveness: every device that wants in is in, at the keeper's head (invariants 12, 13)
        for d in 0..self.devs.len() {
            let dev = &self.devs[d];
            let should = dev.wants && !dev.banned;
            match (&dev.st, k.leaves.contains_key(&d)) {
                (St::In { path, applied }, true) => {
                    if applied.last() != Some(&head) {
                        let s = format!(
                            "device {d} at {:?}, keeper at {}",
                            applied.last().map(short),
                            short(&head)
                        );
                        self.fail("13 members converge", s);
                        continue;
                    }
                    let ep = &self.eps[&head];
                    let m = path.advance(p).expect("advance");
                    let root = tick_n(&self.cid, &ep.root, p - ep.period).expect("tick");
                    let er = Er {
                        epoch: head,
                        period: p,
                    };
                    if *m.epoch_keys(head).content != *EpochKeys::derive(&root, &self.cid, &er).content {
                        self.fail(
                            "4 keys agree",
                            format!("device {d} cannot open the current epoch"),
                        );
                    }
                }
                (_, true) => {
                    if should {
                        self.fail(
                            "13 members converge",
                            format!("device {d} is a member but holds no path"),
                        );
                    }
                }
                (_, false) => {
                    if should {
                        self.fail("12 joins answered", format!("device {d} wants in and is not"));
                    }
                }
            }
        }
        tree_oracle::check_end(self);
        self.note_log(format!(
            "end: {} rekeys, {} posts, {} members",
            self.order.len(),
            self.posts.len(),
            k.leaves.len()
        ));
    }
}
