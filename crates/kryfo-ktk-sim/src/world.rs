//! one run: every party of a community in one process, one thread, simulated time, one seed.

use crate::chain::{Admin, Chain, Id, Proposal, Reason, View};
use crate::check::{By, D, Failure, Flag, Kind, Meta, Step, TWO_STARTS_OK, short};
use crate::plan::{END, FAULTS_END, Fault, HOUR, MIN, Plan, RelayMode};
use crate::rng::{self, Rng};
use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};

/// simulated clock at the start of a run, Unix seconds
pub const T0: u64 = 1_800_000_000;
pub const TICK: u64 = 10 * MIN;
/// silence timeout, succession step and vote wait (SPEC 6.1 defaults)
pub const T: u64 = 6 * HOUR;
pub const STEP: u64 = 20 * MIN;
pub const VOTE_WAIT: u64 = 2 * MIN;
const ADV: usize = usize::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Owner,
    Admin,
    Member,
}

#[derive(Clone, Debug)]
enum Msg {
    Alive { start: Id },
    Propose { p: Proposal, seg: Vec<Id> },
    Vote { p: Proposal, bytes: Vec<u8>, head: Id },
    Refuse { p: Proposal, seg: Vec<Id> },
    Lost { term: u32 },
}

#[derive(Clone, Debug)]
enum Ev {
    Tick(usize),
    Online(usize),
    Offline(usize),
    Arrive { dev: usize, id: Id },
    RelayIn { relay: usize, id: Id },
    Sync { dev: usize, relay: usize },
    Admin { from: usize, to: usize, msg: Msg },
    Decide { dev: usize, term: u32 },
    Fault(usize),
    OwnerAct { replace: bool, twice: bool },
    StaleAttack { stale: Vec<Admin>, old: Id },
    LostReport { term: u32, voters: Vec<Admin> },
    ThiefTick,
    Recovery,
    End,
}

struct Cand {
    p: Proposal,
    votes: BTreeMap<Admin, (Vec<u8>, Id)>,
    sent: u64,
}

struct Dev {
    role: Role,
    online: bool,
    lost: bool,
    skew: i64,
    held: Vec<Id>,
    ids: BTreeSet<Id>,
    view: View,
    app: BTreeSet<Id>,
    views: u64,
    ticks: u64,
    backups: Vec<(u64, usize)>,
    /// TK-4: the one vote signed per term (a candidate's own counts once it built its start)
    voted: BTreeMap<u32, Proposal>,
    last_heard: u64,
    lost_terms: BTreeSet<u32>,
    cand: Option<Cand>,
    pending: BTreeMap<u32, Vec<Proposal>>,
    alive_since: Option<(Id, u64)>,
    unsynced: bool,
}

struct Relay {
    mode: RelayMode,
    stored: Vec<(Id, u64)>,
    ids: BTreeSet<Id>,
    positions: BTreeMap<(u32, u64), Id>,
}

struct Thief {
    start: Id,
    head: Id,
    seq: u64,
    skew: i64,
}

/// the outcome of one run
pub struct Report {
    pub seed: u64,
    pub plan: Plan,
    pub log: Vec<String>,
    pub failure: Option<Failure>,
    pub flags: BTreeSet<Flag>,
    pub objects: usize,
    pub events: u64,
}

impl Report {
    /// fnv-1a over the event log, to compare replays cheaply
    pub fn digest(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for l in &self.log {
            for b in l.bytes().chain(core::iter::once(b'\n')) {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        h
    }

    /// seed, invariant and the last lines of the log
    pub fn explain(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "seed {} plan {:?}", self.seed, self.plan);
        if let Some(f) = &self.failure {
            let _ = writeln!(s, "invariant {} at {}: {}", f.inv, f.time, f.detail);
        }
        for l in self
            .log
            .iter()
            .rev()
            .take(40)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let _ = writeln!(s, "{l}");
        }
        s
    }
}

pub struct World<C: Chain> {
    chain: C,
    seed: u64,
    plan: Plan,
    rng: Rng,
    crng: Rng,
    now: u64,
    queue: BTreeMap<(u64, u64), Ev>,
    qn: u64,
    devs: Vec<Dev>,
    relays: Vec<Relay>,
    book: crate::check::Book,
    wires: BTreeMap<Id, Vec<u8>>,
    signed: BTreeMap<(Id, u64), Id>,
    log: Vec<String>,
    flags: BTreeSet<Flag>,
    failure: Option<Failure>,
    genesis: Id,
    thief: Option<Thief>,
    arm_double: bool,
    arm_owner: bool,
    partition: Option<(usize, u64)>,
    recovery: bool,
    lost_keeper: Option<(usize, Id)>,
    events: u64,
}

/// runs the plan drawn from `seed`
pub fn run<C: Chain>(seed: u64, chain: C) -> Report {
    run_plan(seed, chain, Plan::draw(seed))
}

/// runs `plan` with the world randomness of `seed`
pub fn run_plan<C: Chain>(seed: u64, chain: C, plan: Plan) -> Report {
    let mut w = World::new(seed, chain, plan);
    w.go();
    Report {
        seed,
        plan: w.plan.clone(),
        log: w.log,
        failure: w.failure,
        flags: w.flags,
        objects: w.book.meta.len(),
        events: w.events,
    }
}

/// drops faults one at a time while the same invariant still breaks; returns the smallest plan found
pub fn shrink<C: Chain>(seed: u64, make: impl Fn() -> C) -> Option<Report> {
    let first = run(seed, make());
    let inv = first.failure.as_ref()?.inv;
    let mut best = first;
    let mut i = 0;
    while i < best.plan.faults.len() {
        let mut p = best.plan.clone();
        p.faults.remove(i);
        let r = run_plan(seed, make(), p);
        if r.failure.as_ref().map(|f| f.inv) == Some(inv) {
            best = r;
        } else {
            i += 1;
        }
    }
    Some(best)
}

impl<C: Chain> World<C> {
    fn new(seed: u64, chain: C, plan: Plan) -> Self {
        let n = plan.devices();
        let devs = (0..n)
            .map(|d| Dev {
                role: if d == 0 {
                    Role::Owner
                } else if d <= plan.admins + plan.spare {
                    Role::Admin
                } else {
                    Role::Member
                },
                online: d != 0,
                lost: false,
                skew: plan.skews.get(d).copied().unwrap_or(0),
                held: Vec::new(),
                ids: BTreeSet::new(),
                view: View::default(),
                app: BTreeSet::new(),
                views: 0,
                ticks: 0,
                backups: Vec::new(),
                voted: BTreeMap::new(),
                last_heard: T0,
                lost_terms: BTreeSet::new(),
                cand: None,
                pending: BTreeMap::new(),
                alive_since: None,
                unsynced: false,
            })
            .collect();
        let relays = plan
            .relays
            .iter()
            .map(|m| Relay {
                mode: *m,
                stored: Vec::new(),
                ids: BTreeSet::new(),
                positions: BTreeMap::new(),
            })
            .collect();
        World {
            chain,
            seed,
            plan,
            rng: Rng::new(seed, rng::WORLD),
            crng: Rng::new(seed, rng::CHECK),
            now: T0,
            queue: BTreeMap::new(),
            qn: 0,
            devs,
            relays,
            book: crate::check::Book::default(),
            wires: BTreeMap::new(),
            signed: BTreeMap::new(),
            log: Vec::new(),
            flags: BTreeSet::new(),
            failure: None,
            genesis: [0; 32],
            thief: None,
            arm_double: false,
            arm_owner: false,
            partition: None,
            recovery: false,
            lost_keeper: None,
            events: 0,
        }
    }

    fn at(&mut self, t: u64, e: Ev) {
        self.queue.insert((t, self.qn), e);
        self.qn += 1;
    }

    fn note(&mut self, s: String) {
        let t = self.now - T0;
        self.log.push(format!("{t:>6} {s}"));
    }

    fn fail(&mut self, inv: &'static str, detail: String) {
        if self.failure.is_none() {
            self.note(format!("FAIL {inv}: {detail}"));
            self.failure = Some(Failure {
                inv,
                time: self.now - T0,
                detail,
            });
        }
    }

    fn local(&self, d: usize) -> u64 {
        self.now.saturating_add_signed(self.devs[d].skew)
    }

    fn admins(&self) -> Vec<Admin> {
        (1..=self.plan.admins + self.plan.spare)
            .map(|a| a as Admin)
            .collect()
    }

    fn honest(&self, d: usize) -> bool {
        !self.devs[d].lost
    }

    // setup and the loop

    fn go(&mut self) {
        for a in self.admins() {
            let r = self.rng.bytes();
            self.chain.admin_key(a, r);
        }
        let r = self.rng.bytes();
        // the genesis header carries time 0 (SPEC 4.1), so no clock ever holds it back
        let gw = self.chain.genesis(r, 0);
        let g = self.make(
            0,
            gw,
            0,
            Kind::Genesis,
            0,
            0,
            None,
            None,
            By::Owner,
            0,
            Vec::new(),
            Vec::new(),
        );
        self.genesis = g;
        let voters: Vec<Admin> = (2..=self.plan.admins).map(|a| a as Admin).collect();
        let tk = self.rng.bytes();
        let sw = self.chain.owner_start(1, &g, 1, &voters, tk, T0);
        self.make(
            0,
            sw,
            T0,
            Kind::OwnerStart,
            1,
            0,
            Some(g),
            None,
            By::Owner,
            1,
            voters,
            Vec::new(),
        );
        for d in 1..self.devs.len() {
            self.insert(d, g);
            let s = self.devs[0].held[1];
            self.insert(d, s);
            let jitter = self.rng.below(TICK);
            self.at(T0 + jitter, Ev::Tick(d));
        }
        for i in 0..self.plan.faults.len() {
            let t = self.plan.faults[i].0;
            self.at(T0 + t, Ev::Fault(i));
        }
        self.at(T0 + FAULTS_END, Ev::Recovery);
        self.at(T0 + END, Ev::End);
        while let Some(((t, _), e)) = self.queue.pop_first() {
            self.now = t;
            self.events += 1;
            let end = matches!(e, Ev::End);
            self.handle(e);
            if end || self.failure.is_some() {
                break;
            }
        }
    }

    fn handle(&mut self, e: Ev) {
        match e {
            Ev::Tick(d) => self.tick(d),
            Ev::Online(d) => {
                if !self.devs[d].lost && !self.devs[d].online {
                    self.devs[d].online = true;
                    // a device cannot count silence from a time it was not listening
                    self.devs[d].last_heard = self.now;
                    self.note(format!("online d{d}"));
                    self.sync_all(d);
                }
            }
            Ev::Offline(d) => {
                if !self.recovery || d == 0 {
                    self.devs[d].online = false;
                    self.devs[d].alive_since = None;
                    self.note(format!("offline d{d}"));
                }
            }
            Ev::Arrive { dev, id } => self.arrive(dev, id),
            Ev::RelayIn { relay, id } => self.relay_in(relay, id),
            Ev::Sync { dev, relay } => self.sync(dev, relay),
            Ev::Admin { from, to, msg } => self.admin_msg(from, to, msg),
            Ev::Decide { dev, term } => self.decide(dev, term),
            Ev::Fault(i) => self.fault(i),
            Ev::OwnerAct { replace, twice } => self.owner_act(replace, twice),
            Ev::StaleAttack { stale, old } => self.stale_attack(stale, old),
            Ev::LostReport { term, voters } => {
                self.note(format!("lost report t{term}"));
                for v in voters {
                    self.send(0, v as usize, Msg::Lost { term });
                }
            }
            Ev::ThiefTick => self.thief_tick(),
            Ev::Recovery => self.start_recovery(),
            Ev::End => self.end(),
        }
    }

    // objects

    #[allow(clippy::too_many_arguments)]
    fn make(
        &mut self,
        from: usize,
        wire: Vec<u8>,
        time: u64,
        kind: Kind,
        term: u32,
        seq: u64,
        prev: Option<Id>,
        start: Option<Id>,
        by: By,
        keeper: Admin,
        voters: Vec<Admin>,
        votes: Vec<Admin>,
    ) -> Id {
        let id = self.chain.id(&wire);
        let fresh = !self.book.meta.contains_key(&id);
        if fresh {
            self.book.meta.insert(
                id,
                Meta {
                    kind,
                    term,
                    seq,
                    prev,
                    time,
                    keeper,
                    voters,
                    votes,
                    start,
                    by,
                },
            );
            self.wires.insert(id, wire);
        }
        self.note(format!(
            "make {kind:?} t{term} s{seq} {} by {by:?} from {}",
            short(&id),
            if from == ADV {
                "adv".into()
            } else {
                format!("d{from}")
            }
        ));
        if from != ADV {
            self.insert(from, id);
        }
        for r in 0..self.relays.len() {
            let delay = self.rng.range(1, 30);
            self.at(self.now + delay, Ev::RelayIn { relay: r, id });
        }
        id
    }

    fn insert(&mut self, d: usize, id: Id) {
        if self.devs[d].ids.insert(id) {
            self.devs[d].held.push(id);
            self.recompute(d, true);
        }
    }

    fn applicable(&self, d: usize) -> BTreeSet<Id> {
        let limit = self.local(d).saturating_add(D);
        self.devs[d]
            .held
            .iter()
            .filter(|i| self.book.get(i).time <= limit)
            .copied()
            .collect()
    }

    fn resolve_held(&self, held: &[Id], now: u64) -> View {
        let refs: Vec<&[u8]> = held.iter().map(|i| self.wires[i].as_slice()).collect();
        self.chain.resolve(&refs, now).unwrap_or_default()
    }

    fn recompute(&mut self, d: usize, check: bool) {
        let now = self.local(d);
        let view = self.resolve_held(&self.devs[d].held, now);
        let app = self.applicable(d);
        if check && self.honest(d) && !self.devs[d].view.path.is_empty() {
            let step = Step {
                book: &self.book,
                genesis: self.genesis,
                flags: &self.flags,
                old: &self.devs[d].view,
                old_app: &self.devs[d].app,
                new: &view,
                new_app: &app,
            };
            if let Err((inv, detail)) = step.check() {
                self.fail(inv, format!("d{d}: {detail}"));
            }
        }
        self.devs[d].views += 1;
        if self.devs[d].views.is_multiple_of(8) {
            // invariant 1: the same held set in another order gives the same state
            let mut h = self.devs[d].held.clone();
            self.crng.shuffle(&mut h);
            let again = self.resolve_held(&h, now);
            if again != view {
                self.fail(
                    "1 agreement",
                    format!("d{d}: another order of the same set gave another state"),
                );
            }
        }
        if view.term_start != self.devs[d].view.term_start {
            self.devs[d].last_heard = self.now;
            if let Some(s) = view.term_start {
                self.note(format!(
                    "d{d} now in t{} start {} keeper d{}",
                    self.book.get(&s).term,
                    short(&s),
                    self.book.get(&s).keeper
                ));
            }
        }
        self.devs[d].view = view;
        self.devs[d].app = app;
    }

    // relays

    fn mode(&self, r: usize) -> RelayMode {
        if self.recovery {
            RelayMode::Honest
        } else {
            self.relays[r].mode
        }
    }

    fn relay_in(&mut self, r: usize, id: Id) {
        if self.relays[r].ids.contains(&id) {
            return;
        }
        let m = self.book.get(&id).clone();
        if self.relays[r].mode == RelayMode::KeepFirst && m.kind == Kind::Entry {
            let pos = (m.term, m.seq);
            if let Some(other) = self.relays[r].positions.get(&pos)
                && *other != id
            {
                self.note(format!("relay r{r} drops second entry at t{} s{}", m.term, m.seq));
                return;
            }
            self.relays[r].positions.insert(pos, id);
        }
        self.relays[r].ids.insert(id);
        self.relays[r].stored.push((id, self.now));
        for d in 0..self.devs.len() {
            if self.devs[d].online && !self.devs[d].ids.contains(&id) {
                self.serve(r, d, id);
            }
        }
    }

    fn serve(&mut self, r: usize, d: usize, id: Id) {
        let kind = self.book.get(&id).kind;
        let mut delay = self.rng.range(5, 120);
        match self.mode(r) {
            RelayMode::Honest | RelayMode::KeepFirst => {}
            RelayMode::Lossy {
                drop,
                dup,
                delay: extra,
            } => {
                if self.rng.chance(drop) {
                    return;
                }
                delay += self.rng.below(extra + 1);
                if self.rng.chance(dup) {
                    let again = delay + self.rng.below(extra + 1);
                    self.at(self.now + again, Ev::Arrive { dev: d, id });
                }
            }
            RelayMode::Behind { lag } => delay += lag,
            RelayMode::Withhold { victim } => {
                if victim == d && kind == Kind::Entry {
                    return;
                }
            }
            RelayMode::WithholdFromAdmins => {
                if self.devs[d].role == Role::Admin && kind == Kind::Entry {
                    return;
                }
            }
        }
        self.at(self.now + delay, Ev::Arrive { dev: d, id });
    }

    fn sync(&mut self, d: usize, r: usize) {
        if !self.devs[d].online {
            return;
        }
        let lag = match self.mode(r) {
            RelayMode::Behind { lag } => lag,
            _ => 0,
        };
        let missing: Vec<Id> = self.relays[r]
            .stored
            .iter()
            .filter(|(i, t)| !self.devs[d].ids.contains(i) && t + lag <= self.now)
            .map(|(i, _)| *i)
            .collect();
        for id in missing {
            self.serve(r, d, id);
        }
    }

    fn sync_all(&mut self, d: usize) {
        for r in 0..self.relays.len() {
            let t = self.rng.range(1, 60);
            self.at(self.now + t, Ev::Sync { dev: d, relay: r });
        }
    }

    fn arrive(&mut self, d: usize, id: Id) {
        if !self.devs[d].online || self.devs[d].ids.contains(&id) {
            return;
        }
        self.note(format!("arrive d{d} {}", short(&id)));
        self.insert(d, id);
        let m = self.book.get(&id);
        if m.kind == Kind::Entry && m.start.is_some() && m.start == self.devs[d].view.term_start {
            self.devs[d].last_heard = self.now;
        }
    }

    // admin channel

    fn reachable(&self, d: usize) -> bool {
        self.devs[d].online && !matches!(self.partition, Some((p, until)) if p == d && self.now < until)
    }

    fn send(&mut self, from: usize, to: usize, msg: Msg) {
        if to >= self.devs.len() || (from != 0 && !self.reachable(from)) || !self.reachable(to) {
            return;
        }
        let t = self.rng.range(1, 60);
        if self.rng.chance(20) {
            let t2 = self.rng.range(1, 120);
            self.at(
                self.now + t2,
                Ev::Admin {
                    from,
                    to,
                    msg: msg.clone(),
                },
            );
        }
        self.at(self.now + t, Ev::Admin { from, to, msg });
    }

    fn admin_msg(&mut self, from: usize, to: usize, msg: Msg) {
        if !self.reachable(to) {
            return;
        }
        match msg {
            Msg::Alive { start } => {
                if self.devs[to].view.term_start == Some(start)
                    && self.book.get(&start).keeper as usize == from
                {
                    self.devs[to].last_heard = self.now;
                }
            }
            Msg::Propose { p, seg } => {
                self.note(format!(
                    "d{to} gets proposal t{} from d{} base {}",
                    p.term,
                    p.candidate,
                    short(&p.base)
                ));
                for id in seg {
                    self.insert(to, id);
                }
                let list = self.devs[to].pending.entry(p.term).or_default();
                let first = list.is_empty();
                if !list.contains(&p) {
                    list.push(p.clone());
                }
                if first {
                    self.at(
                        self.now + VOTE_WAIT,
                        Ev::Decide {
                            dev: to,
                            term: p.term,
                        },
                    );
                }
            }
            Msg::Vote { p, bytes, head } => {
                let voter = from as Admin;
                let Some(c) = self.devs[to].cand.as_mut() else {
                    return;
                };
                if c.p != p {
                    return;
                }
                c.votes.insert(voter, (bytes, head));
                self.try_build(to);
            }
            Msg::Refuse { p, seg } => {
                for id in seg {
                    self.insert(to, id);
                }
                if let Some(c) = self.devs[to].cand.as_mut()
                    && c.p == p
                {
                    c.sent = 0;
                }
            }
            Msg::Lost { term } => {
                self.devs[to].lost_terms.insert(term);
            }
        }
    }

    fn voters_of(&self, s: &Id) -> Vec<Admin> {
        self.book.get(s).voters.clone()
    }

    fn segment(&self, d: usize) -> Vec<Id> {
        let v = &self.devs[d].view;
        let Some(s) = v.term_start else { return Vec::new() };
        let i = v.path.iter().position(|x| *x == s).unwrap_or(0);
        v.path[i..].to_vec()
    }

    // keeper and voters

    fn tick(&mut self, d: usize) {
        self.at(self.now + TICK, Ev::Tick(d));
        if !self.devs[d].online {
            return;
        }
        if self.devs[d].view.held_ahead > 0 {
            self.recompute(d, true);
        }
        self.devs[d].ticks += 1;
        if self.devs[d].ticks % 6 == (d as u64) % 6 {
            let len = self.devs[d].held.len();
            self.devs[d].backups.push((self.now, len));
            if !self.devs[d].unsynced {
                self.sync_all(d);
            }
        }
        if self.devs[d].role != Role::Admin {
            return;
        }
        let v = self.devs[d].view.clone();
        match v.term_start {
            Some(s) if self.book.get(&s).keeper as usize == d && !v.disputed => self.keeper_tick(d, s, &v),
            _ => {
                self.devs[d].alive_since = None;
                self.voter_tick(d, &v);
            }
        }
    }

    fn keeper_tick(&mut self, d: usize, s: Id, v: &View) {
        if self.reachable(d) {
            if self.devs[d].alive_since.map(|x| x.0) != Some(s) {
                self.devs[d].alive_since = Some((s, self.now));
            }
        } else {
            self.devs[d].alive_since = None;
        }
        for x in self.voters_of(&s) {
            self.send(d, x as usize, Msg::Alive { start: s });
        }
        let unsynced = self.devs[d].unsynced;
        self.devs[d].unsynced = false;
        if v.fork_at.is_some() || !(unsynced || self.rng.chance(333)) {
            return;
        }
        let Some(head) = v.head().copied() else { return };
        let seq = if head == s {
            1
        } else {
            self.book.get(&head).seq + 1
        };
        let term = self.book.get(&s).term;
        let r = self.rng.bytes();
        let w = self.chain.entry(&s, seq, &head, self.local(d), r);
        let id = self.chain.id(&w);
        if let Some(other) = self.signed.insert((s, seq), id)
            && other != id
        {
            self.flags.insert(Flag::Equivocation);
        }
        self.make(
            d,
            w,
            self.local(d),
            Kind::Entry,
            term,
            seq,
            Some(head),
            Some(s),
            By::Honest,
            0,
            Vec::new(),
            Vec::new(),
        );
    }

    fn voter_tick(&mut self, d: usize, v: &View) {
        let Some(s) = v.term_start else { return };
        let vs = self.voters_of(&s);
        let Some(i) = vs.iter().position(|x| *x as usize == d) else {
            return;
        };
        let term = self.book.get(&s).term + 1;
        if self.devs[d].voted.contains_key(&term) {
            return;
        }
        let silence = self.now.saturating_sub(self.devs[d].last_heard);
        let reason = if v.fork_at.is_some() && silence >= i as u64 * TICK {
            Reason::Fork
        } else if self.devs[d].lost_terms.contains(&(term - 1)) && silence >= i as u64 * TICK {
            Reason::Lost
        } else if silence > T + i as u64 * STEP {
            Reason::Silence
        } else {
            return;
        };
        let Some(base) = v.head().copied() else { return };
        let stale = match &self.devs[d].cand {
            Some(c) => c.p.term != term || self.now.saturating_sub(c.sent) >= 2 * TICK,
            None => true,
        };
        if !stale {
            return;
        }
        let keep = matches!(&self.devs[d].cand, Some(c) if c.p.term == term && c.p.base == base);
        if !keep {
            let p = Proposal {
                candidate: d as Admin,
                term,
                base,
                reason,
                term_key: self.rng.bytes(),
            };
            self.devs[d].cand = Some(Cand {
                p,
                votes: BTreeMap::new(),
                sent: 0,
            });
        }
        let Some(c) = self.devs[d].cand.as_mut() else {
            return;
        };
        c.sent = self.now;
        let p = c.p.clone();
        self.note(format!("d{d} proposes t{term} {reason:?} base {}", short(&base)));
        let seg = self.segment(d);
        for x in vs {
            if x as usize != d {
                self.send(
                    d,
                    x as usize,
                    Msg::Propose {
                        p: p.clone(),
                        seg: seg.clone(),
                    },
                );
            }
        }
        self.try_build(d);
    }

    fn decide(&mut self, d: usize, term: u32) {
        let props = self.devs[d].pending.remove(&term).unwrap_or_default();
        if !self.reachable(d) {
            return;
        }
        let v = self.devs[d].view.clone();
        let Some(s) = v.term_start else { return };
        let vs = self.voters_of(&s);
        let rank = |a: Admin| vs.iter().position(|x| *x == a).unwrap_or(usize::MAX);
        let mut props = props;
        props.sort_by_key(|p| rank(p.candidate));
        let mine = self.devs[d]
            .cand
            .as_ref()
            .filter(|c| c.p.term == term)
            .map(|c| rank(c.p.candidate));
        let seg = self.segment(d);
        let mut done = false;
        for p in props {
            if done || mine.is_some_and(|m| m < rank(p.candidate)) {
                self.send(d, p.candidate as usize, Msg::Refuse { p, seg: seg.clone() });
                continue;
            }
            match self.qualifies(d, s, &v, &p) {
                Ok(()) => {
                    self.cast(d, s, p);
                    self.devs[d].cand = None;
                    done = true;
                }
                Err(why) => {
                    if why == "voted" {
                        self.flags.insert(Flag::Contested);
                    }
                    self.note(format!("d{d} refuses d{} t{}: {why}", p.candidate, p.term));
                    self.send(d, p.candidate as usize, Msg::Refuse { p, seg: seg.clone() });
                }
            }
        }
    }

    /// TK-3, TK-4, TK-5 from the voter's own view
    fn qualifies(&self, d: usize, s: Id, v: &View, p: &Proposal) -> Result<(), &'static str> {
        let me = &self.devs[d];
        if !me.ids.contains(&p.base) {
            return Err("base not held");
        }
        if self.book.term_start_of(&p.base) != Some(s) || p.term != self.book.get(&s).term + 1 {
            return Err("other term");
        }
        let vs = self.voters_of(&s);
        if !vs.contains(&p.candidate) || !vs.contains(&(d as Admin)) {
            return Err("not in the set");
        }
        let ok = match p.reason {
            Reason::Silence => self.now.saturating_sub(me.last_heard) >= T,
            Reason::Fork => v.fork_at.is_some(),
            Reason::Lost => me.lost_terms.contains(&(p.term - 1)),
        };
        if !ok {
            return Err("no trigger");
        }
        let Some(head) = v.head() else {
            return Err("no head");
        };
        if !self.book.extends(&p.base, head) {
            return Err("base behind my head");
        }
        if let Some(f) = v.fork_at
            && self.book.get(&p.base).seq >= f
        {
            return Err("base past the fork");
        }
        match me.voted.get(&p.term) {
            None => Ok(()),
            Some(q) if q == p => Ok(()),
            Some(_) => Err("voted"),
        }
    }

    fn cast(&mut self, d: usize, s: Id, p: Proposal) {
        if p.reason == Reason::Silence {
            // invariant 18: a keeper that was reachable on the admin channel for all of T is never voted out
            let k = self.book.get(&s).keeper as usize;
            if let Some((ks, t0)) = self.devs[k].alive_since
                && ks == s
                && self.reachable(k)
                && self.now.saturating_sub(t0) >= T + 2 * TICK
            {
                self.fail(
                    "18 relays cannot provoke a takeover",
                    format!("d{d} votes silence on d{k}, reachable since {}", t0 - T0),
                );
            }
        }
        self.devs[d].voted.insert(p.term, p.clone());
        let bytes = self.chain.vote(d as Admin, &p);
        let head = self.devs[d].view.head().copied().unwrap_or(self.genesis);
        self.note(format!("d{d} votes d{} t{}", p.candidate, p.term));
        self.send(d, p.candidate as usize, Msg::Vote { p, bytes, head });
    }

    fn try_build(&mut self, d: usize) {
        let Some(c) = self.devs[d].cand.as_ref() else {
            return;
        };
        let p = c.p.clone();
        let others: Vec<(Admin, Vec<u8>, Id)> =
            c.votes.iter().map(|(a, (b, h))| (*a, b.clone(), *h)).collect();
        let Some(s) = self.book.term_start_of(&p.base) else {
            return;
        };
        let vs = self.voters_of(&s);
        if others.len() < vs.len() / 2 {
            return;
        }
        if self.devs[d].view.term_start != Some(s) {
            self.devs[d].cand = None;
            return;
        }
        if self.devs[d].voted.contains_key(&p.term) {
            self.devs[d].cand = None;
            return;
        }
        for (a, _, h) in &others {
            // invariant 20: nothing a voter in the quorum held when it voted is rolled back
            if !self.book.extends(&p.base, h) {
                self.fail(
                    "20 rollback bound",
                    format!(
                        "base {} drops the head {} of voter d{a}",
                        short(&p.base),
                        short(h)
                    ),
                );
                return;
            }
        }
        self.devs[d].voted.insert(p.term, p.clone());
        let mut votes = vec![(d as Admin, self.chain.vote(d as Admin, &p))];
        votes.extend(others.into_iter().map(|(a, b, _)| (a, b)));
        let who: Vec<Admin> = votes.iter().map(|x| x.0).collect();
        let w = self.chain.quorum_start(&p, &votes, self.local(d));
        let mut set = vs.clone();
        set.retain(|x| *x != p.candidate);
        self.devs[d].cand = None;
        self.flags.insert(Flag::Takeover);
        let id = self.make(
            d,
            w,
            self.local(d),
            Kind::QuorumStart,
            p.term,
            0,
            Some(p.base),
            None,
            By::Honest,
            p.candidate,
            set,
            who,
        );
        self.after_takeover(s, &p, id);
    }

    /// armed faults that fire on the next honest takeover
    fn after_takeover(&mut self, parent: Id, p: &Proposal, _start: Id) {
        if self.arm_double {
            self.arm_double = false;
            let vs = self.voters_of(&parent);
            let others: Vec<Admin> = vs.iter().copied().filter(|x| *x != p.candidate).collect();
            if !others.is_empty() {
                let c2 = self.rng.pick(&others);
                let need = vs.len() / 2 + 1;
                let mut signers = vec![c2];
                signers.extend(vs.iter().copied().filter(|x| *x != c2).take(need - 1));
                let seg: Vec<Id> = self
                    .book
                    .path_to(&p.base)
                    .into_iter()
                    .filter(|x| self.book.term_start_of(x) == Some(parent))
                    .collect();
                let base2 = self.rng.pick(&seg);
                let p2 = Proposal {
                    candidate: c2,
                    term: p.term,
                    base: base2,
                    reason: p.reason,
                    term_key: self.rng.bytes(),
                };
                let votes: Vec<(Admin, Vec<u8>)> =
                    signers.iter().map(|a| (*a, self.chain.vote(*a, &p2))).collect();
                let w = self.chain.quorum_start(&p2, &votes, self.now);
                let mut set = vs.clone();
                set.retain(|x| *x != c2);
                self.flags.insert(Flag::DoubleVote);
                self.make(
                    ADV,
                    w,
                    self.now,
                    Kind::QuorumStart,
                    p.term,
                    0,
                    Some(base2),
                    None,
                    By::Adversary,
                    c2,
                    set,
                    signers,
                );
            }
        }
        if self.arm_owner {
            self.arm_owner = false;
            let Some(head) = self.devs[0].view.head().copied() else {
                return;
            };
            if self.book.get(&head).term < p.term {
                let all = self.admins();
                let keeper = all
                    .iter()
                    .copied()
                    .find(|a| *a != p.candidate && !self.devs[*a as usize].lost)
                    .unwrap_or(p.candidate);
                let voters: Vec<Admin> = all.into_iter().filter(|a| *a != keeper).take(4).collect();
                let tk = self.rng.bytes();
                let w = self
                    .chain
                    .owner_start(p.term, &head, keeper, &voters, tk, self.now);
                self.flags.insert(Flag::OwnerSameTerm);
                self.make(
                    ADV,
                    w,
                    self.now,
                    Kind::OwnerStart,
                    p.term,
                    0,
                    Some(head),
                    None,
                    By::Owner,
                    keeper,
                    voters,
                    Vec::new(),
                );
            }
        }
    }

    // faults

    fn current_keeper(&self) -> Option<(usize, Id)> {
        (1..self.devs.len()).find_map(|d| {
            let dv = &self.devs[d];
            let s = dv.view.term_start?;
            (dv.online && !dv.lost && !dv.view.disputed && self.book.get(&s).keeper as usize == d)
                .then_some((d, s))
        })
    }

    fn fault(&mut self, i: usize) {
        let f = self.plan.faults[i].1;
        self.note(format!("fault {f:?}"));
        let ends = T0 + FAULTS_END;
        match f {
            Fault::KeeperOffline { secs } => {
                if let Some((k, _)) = self.current_keeper() {
                    self.handle(Ev::Offline(k));
                    self.at((self.now + secs).min(ends), Ev::Online(k));
                }
            }
            Fault::DeviceOffline { dev, secs } => {
                if dev < self.devs.len() && dev != 0 {
                    self.handle(Ev::Offline(dev));
                    self.at((self.now + secs).min(ends), Ev::Online(dev));
                }
            }
            Fault::KeeperLost => {
                if let Some((k, s)) = self.current_keeper() {
                    self.devs[k].lost = true;
                    self.devs[k].online = false;
                    self.flags.insert(Flag::KeeperLost);
                    self.lost_keeper = Some((k, s));
                }
            }
            Fault::Partition { secs } => {
                if let Some((k, _)) = self.current_keeper() {
                    self.partition = Some((k, (self.now + secs).min(ends)));
                    self.devs[k].alive_since = None;
                }
            }
            Fault::Restore { age } => {
                if let Some((k, _)) = self.current_keeper() {
                    let cut = self.now.saturating_sub(age);
                    let len = self.devs[k]
                        .backups
                        .iter()
                        .rev()
                        .find(|b| b.0 <= cut)
                        .map(|b| b.1)
                        .unwrap_or(2)
                        .max(2);
                    let dv = &mut self.devs[k];
                    dv.held.truncate(len);
                    dv.ids = dv.held.iter().copied().collect();
                    dv.unsynced = true;
                    self.note(format!("d{k} restored to {len} objects"));
                    self.recompute(k, false);
                    let v = self.devs[k].view.clone();
                    if let Some(s) = v.term_start
                        && self.book.get(&s).keeper as usize == k
                    {
                        self.keeper_tick(k, s, &v);
                    }
                    self.devs[k].unsynced = false;
                }
            }
            Fault::Steal => {
                if let Some((k, s)) = self.current_keeper() {
                    let head = self.devs[k].view.head().copied().unwrap_or(s);
                    let seq = if head == s { 0 } else { self.book.get(&head).seq };
                    self.thief = Some(Thief {
                        start: s,
                        head,
                        seq,
                        skew: self.devs[k].skew,
                    });
                    self.devs[k].lost = true;
                    self.devs[k].online = false;
                    self.lost_keeper = Some((k, s));
                    self.flags.insert(Flag::Stolen);
                    let t = self.rng.range(10 * MIN, 2 * HOUR);
                    let term = self.book.get(&s).term;
                    let voters = self.voters_of(&s);
                    self.at(self.now + t, Ev::LostReport { term, voters });
                    self.at(self.now + TICK, Ev::ThiefTick);
                }
            }
            Fault::DoubleVote => self.arm_double = true,
            Fault::OwnerSameTerm => self.arm_owner = true,
            Fault::OwnerStart { replace } => self.owner_online(replace, false),
            Fault::OwnerTwice => self.owner_online(false, true),
            Fault::NoQuorumStart => {
                let Some((k, s)) = self.current_keeper() else {
                    return;
                };
                let vs = self.voters_of(&s);
                if vs.len() < 2 {
                    return;
                }
                let base = self.devs[k].view.head().copied().unwrap_or(s);
                let p = Proposal {
                    candidate: vs[0],
                    term: self.book.get(&s).term + 1,
                    base,
                    reason: Reason::Silence,
                    term_key: self.rng.bytes(),
                };
                let votes = vec![(vs[0], self.chain.vote(vs[0], &p))];
                let w = self.chain.quorum_start(&p, &votes, self.now);
                let set: Vec<Admin> = vs[1..].to_vec();
                self.flags.insert(Flag::NoQuorumStart);
                self.make(
                    ADV,
                    w,
                    self.now,
                    Kind::QuorumStart,
                    p.term,
                    0,
                    Some(base),
                    None,
                    By::Adversary,
                    vs[0],
                    set,
                    vec![vs[0]],
                );
            }
        }
    }

    fn owner_online(&mut self, replace: bool, twice: bool) {
        self.devs[0].online = true;
        self.sync_all(0);
        self.at(self.now + 15 * MIN, Ev::OwnerAct { replace, twice });
        self.at(self.now + 2 * HOUR, Ev::Offline(0));
    }

    fn owner_act(&mut self, replace: bool, twice: bool) {
        let v = self.devs[0].view.clone();
        let Some(base) = v.head().copied() else { return };
        let top = self.devs[0]
            .held
            .iter()
            .filter(|i| self.book.is_start(i))
            .map(|i| self.book.get(i).term)
            .max()
            .unwrap_or(1);
        let term = top.max(self.book.get(&base).term) + 1;
        let all: Vec<Admin> = self
            .admins()
            .into_iter()
            .filter(|a| !self.devs[*a as usize].lost)
            .collect();
        if all.is_empty() {
            return;
        }
        let cur = v
            .term_start
            .map(|s| self.book.get(&s).keeper)
            .filter(|k| all.contains(k));
        let keeper = cur.unwrap_or(all[0]);
        let mut voters: Vec<Admin> = all.iter().copied().filter(|a| *a != keeper).collect();
        let mut stale_attack = None;
        if replace && let Some(s) = v.term_start {
            let old = self.voters_of(&s);
            let stale: Vec<Admin> = old.iter().copied().take(old.len() / 2 + 1).collect();
            if !stale.is_empty() {
                voters.retain(|a| !stale.contains(a));
                self.flags.insert(Flag::OwnerReplacedVoters);
                stale_attack = Some((stale, s));
            }
        }
        voters.truncate(4);
        let tk = self.rng.bytes();
        let w = self
            .chain
            .owner_start(term, &base, keeper, &voters, tk, self.local(0));
        self.make(
            0,
            w,
            self.local(0),
            Kind::OwnerStart,
            term,
            0,
            Some(base),
            None,
            By::Owner,
            keeper,
            voters.clone(),
            Vec::new(),
        );
        if twice && let Some(k2) = all.iter().copied().find(|a| *a != keeper) {
            let v2: Vec<Admin> = all.iter().copied().filter(|a| *a != k2).take(4).collect();
            let tk = self.rng.bytes();
            let w = self.chain.owner_start(term, &base, k2, &v2, tk, self.local(0));
            self.flags.insert(Flag::OwnerTwice);
            self.make(
                ADV,
                w,
                self.local(0),
                Kind::OwnerStart,
                term,
                0,
                Some(base),
                None,
                By::Owner,
                k2,
                v2,
                Vec::new(),
            );
        }
        if let Some((stale, old)) = stale_attack {
            self.at(self.now + HOUR, Ev::StaleAttack { stale, old });
        }
    }

    /// voters the owner replaced sign a high term on an old base (only `any-term` would accept it)
    fn stale_attack(&mut self, stale: Vec<Admin>, old: Id) {
        let seg: Vec<Id> = self
            .book
            .meta
            .iter()
            .filter(|(i, m)| m.kind == Kind::Entry && self.book.term_start_of(i) == Some(old))
            .map(|(i, _)| *i)
            .collect();
        let base = if seg.is_empty() { old } else { self.rng.pick(&seg) };
        let p = Proposal {
            candidate: stale[0],
            term: self.book.get(&old).term + 5,
            base,
            reason: Reason::Silence,
            term_key: self.rng.bytes(),
        };
        let votes: Vec<(Admin, Vec<u8>)> = stale.iter().map(|a| (*a, self.chain.vote(*a, &p))).collect();
        let w = self.chain.quorum_start(&p, &votes, self.now);
        let mut set = self.voters_of(&old);
        set.retain(|x| *x != stale[0]);
        self.flags.insert(Flag::StaleVoters);
        self.make(
            ADV,
            w,
            self.now,
            Kind::QuorumStart,
            p.term,
            0,
            Some(base),
            None,
            By::Adversary,
            stale[0],
            set,
            stale,
        );
    }

    fn thief_tick(&mut self) {
        if self.recovery {
            return;
        }
        let Some(t) = self.thief.as_ref() else { return };
        let (s, head, seq) = (t.start, t.head, t.seq + 1);
        let time = self.now.saturating_add_signed(t.skew);
        let r = self.rng.bytes();
        let w = self.chain.entry(&s, seq, &head, time, r);
        let term = self.book.get(&s).term;
        self.flags.insert(Flag::OldKeeperWrites);
        let id = self.make(
            ADV,
            w,
            time,
            Kind::Entry,
            term,
            seq,
            Some(head),
            Some(s),
            By::Thief,
            0,
            Vec::new(),
            Vec::new(),
        );
        if let Some(t) = self.thief.as_mut() {
            t.head = id;
            t.seq = seq;
        }
        let next = self.rng.range(TICK, 4 * TICK);
        self.at(self.now + next, Ev::ThiefTick);
    }

    // recovery and the end checks

    fn start_recovery(&mut self) {
        self.note("recovery: faults off".into());
        self.recovery = true;
        self.partition = None;
        for d in 1..self.devs.len() {
            if !self.devs[d].lost && !self.devs[d].online {
                self.handle(Ev::Online(d));
            }
        }
    }

    fn end(&mut self) {
        // objects still on their way to a relay land first
        let pending: Vec<(usize, Id)> = self
            .queue
            .values()
            .filter_map(|e| match e {
                Ev::RelayIn { relay, id } => Some((*relay, *id)),
                _ => None,
            })
            .collect();
        for (r, id) in pending {
            self.relay_in(r, id);
        }
        let honest: Vec<usize> = (0..self.devs.len()).filter(|d| self.honest(*d)).collect();
        for &d in &honest {
            self.devs[d].online = true;
            for r in 0..self.relays.len() {
                let missing: Vec<Id> = self.relays[r]
                    .stored
                    .iter()
                    .map(|x| x.0)
                    .filter(|i| !self.devs[d].ids.contains(i))
                    .collect();
                for id in missing {
                    self.insert(d, id);
                }
            }
        }
        if self.failure.is_some() {
            return;
        }
        // 10 and 23: whatever the relays did, every honest device ends with the same set and state
        let max_skew = self.devs.iter().map(|x| x.skew.max(0) as u64).max().unwrap_or(0);
        let common = self.now + max_skew + 1;
        let first = honest[0];
        let want = self.resolve_held(&self.devs[first].held, common);
        for &d in &honest {
            if self.devs[d].ids != self.devs[first].ids {
                self.fail(
                    "10 relays decide nothing",
                    format!(
                        "d{d} holds {} objects, d{first} {}",
                        self.devs[d].ids.len(),
                        self.devs[first].ids.len()
                    ),
                );
                return;
            }
            let mut h = self.devs[d].held.clone();
            self.crng.shuffle(&mut h);
            if self.resolve_held(&h, common) != want {
                self.fail(
                    "1 agreement",
                    format!("d{d} differs from d{first} on the same set"),
                );
                return;
            }
        }
        self.liveness(&want);
        let t = want.term_start.map(|s| self.book.get(&s).term).unwrap_or(0);
        self.note(format!(
            "end: {} objects, head at {}, term {t}, disputed {}, flags {:?}",
            self.book.meta.len(),
            want.path.len(),
            want.disputed,
            self.flags
        ));
    }

    /// 14: a lost keeper is replaced once a quorum of its voters is online
    fn liveness(&mut self, v: &View) {
        let Some((k, s)) = self.lost_keeper else { return };
        if TWO_STARTS_OK.iter().any(|f| self.flags.contains(f)) || self.flags.contains(&Flag::Contested) {
            return;
        }
        if v.disputed {
            return;
        }
        let Some(fs) = v.term_start else { return };
        let fk = self.book.get(&fs).keeper as usize;
        if !self.devs[fk].lost {
            return;
        }
        let vs = self.voters_of(&fs);
        let up = vs.iter().filter(|a| !self.devs[**a as usize].lost).count();
        if vs.is_empty() || up <= vs.len() / 2 {
            return;
        }
        self.fail(
            "14 takeover liveness",
            format!(
                "keeper d{fk} lost (first loss d{k} in {}), {up} of {} voters online, no takeover",
                short(&s),
                vs.len()
            ),
        );
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }
}
