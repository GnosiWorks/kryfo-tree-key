//! a stand-in chain until the core plugs in: the FK-0 and FK-1 rules of SPEC 6.1 and 5.3 on a toy byte
//! form. no real signatures (key ids and keyed tags), no rotations,
//! no epochs. `Variant` switches in the two rejected draft rules so the checks can be shown to catch them.

use crate::chain::{Admin, Chain, Id, Proposal, Reason, View};
use std::collections::{BTreeMap, BTreeSet};

/// entries more than this far after the caller's clock are held, not applied (SPEC 5.6)
pub const CLOCK_AHEAD: u64 = 3 * 3600;
/// an owner start may raise the term by at most this much (FK-0)
pub const OWNER_TERM_STEP: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// the rule as written
    Spec,
    /// rejected: with the newest term disputed, fall back to the term below and walk its full head
    WalkLower,
    /// rejected: a quorum start may claim any term number
    AnyTerm,
}

const GENESIS: u8 = 1;
const OWNER_START: u8 = 2;
const QUORUM_START: u8 = 3;
const ENTRY: u8 = 4;
const HEAD: usize = 61;

/// 256 bits from four fnv-1a words; fine for a stand-in, not a real hash
fn tag(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for word in 0..4u8 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (u64::from(word) << 56);
        for p in parts {
            for b in p.iter() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h ^= p.len() as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        out[8 * word as usize..8 * word as usize + 8].copy_from_slice(&h.to_le_bytes());
    }
    out
}

fn kid(rand: &[u8]) -> u64 {
    u64::from_le_bytes(tag(&[b"kid", rand])[..8].try_into().unwrap_or([0; 8])) | 1
}

fn reason_byte(r: Reason) -> u8 {
    match r {
        Reason::Silence => 1,
        Reason::Fork => 2,
        Reason::Lost => 3,
    }
}

struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn id(&mut self) -> Option<Id> {
        self.take(32)?.try_into().ok()
    }
}

#[derive(Clone, Debug)]
struct Obj {
    id: Id,
    kind: u8,
    term: u32,
    seq: u64,
    prev: Id,
    time: u64,
    signer: u64,
    keeper: u64,
    term_key: u64,
    reason: u8,
    voters: Vec<u64>,
    /// each held copy's votes: (index into the parent owner start's list, tag)
    votes: Vec<Vec<(u8, [u8; 32])>>,
}

fn parse(w: &[u8]) -> Option<Obj> {
    let mut r = Rd { b: w, at: 0 };
    let kind = r.u8()?;
    let mut o = Obj {
        id: [0; 32],
        kind,
        term: r.u32()?,
        seq: r.u64()?,
        prev: r.id()?,
        time: r.u64()?,
        signer: r.u64()?,
        keeper: 0,
        term_key: 0,
        reason: 0,
        voters: Vec::new(),
        votes: Vec::new(),
    };
    match kind {
        GENESIS => {}
        OWNER_START => {
            o.keeper = r.u64()?;
            o.term_key = r.u64()?;
            let n = r.u8()?;
            for _ in 0..n {
                o.voters.push(r.u64()?);
            }
        }
        QUORUM_START => {
            o.keeper = o.signer;
            o.term_key = r.u64()?;
            o.reason = r.u8()?;
        }
        ENTRY => {
            r.take(16)?;
        }
        _ => return None,
    }
    let body_end = r.at;
    if kind == QUORUM_START {
        let n = r.u8()?;
        let mut vs = Vec::new();
        for _ in 0..n {
            vs.push((r.u8()?, r.id()?));
        }
        o.votes.push(vs);
    }
    if r.at != w.len() {
        return None;
    }
    o.id = tag(&[b"id", &w[..body_end]]);
    Some(o)
}

fn head(kind: u8, term: u32, seq: u64, prev: &Id, time: u64, signer: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEAD + 64);
    v.push(kind);
    v.extend_from_slice(&term.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(prev);
    v.extend_from_slice(&time.to_le_bytes());
    v.extend_from_slice(&signer.to_le_bytes());
    v
}

fn vote_fields(term: u32, candidate: u64, term_key: u64, base: &Id, reason: u8) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&term.to_le_bytes());
    v.extend_from_slice(&candidate.to_le_bytes());
    v.extend_from_slice(&term_key.to_le_bytes());
    v.extend_from_slice(base);
    v.push(reason);
    v
}

pub struct StandIn {
    variant: Variant,
    owner: u64,
    admins: BTreeMap<Admin, u64>,
    built: BTreeMap<Id, Obj>,
}

impl StandIn {
    pub fn new(variant: Variant) -> Self {
        StandIn {
            variant,
            owner: 0,
            admins: BTreeMap::new(),
            built: BTreeMap::new(),
        }
    }

    fn admin(&self, a: Admin) -> u64 {
        self.admins.get(&a).copied().unwrap_or(0)
    }

    fn keep(&mut self, w: Vec<u8>) -> Vec<u8> {
        if let Some(o) = parse(&w) {
            self.built.insert(o.id, o);
        }
        w
    }

    /// the owner start whose list vote indices point into, for a start built here
    fn owner_root<'a>(&'a self, mut start: &'a Obj) -> Option<&'a Obj> {
        loop {
            match start.kind {
                OWNER_START => return Some(start),
                QUORUM_START => {
                    let base = self.built.get(&start.prev)?;
                    start = term_start_in(&self.built, base)?;
                }
                _ => return None,
            }
        }
    }
}

fn term_start_in<'a>(m: &'a BTreeMap<Id, Obj>, mut o: &'a Obj) -> Option<&'a Obj> {
    loop {
        if o.kind != ENTRY {
            return Some(o);
        }
        o = m.get(&o.prev)?;
    }
}

impl Chain for StandIn {
    fn admin_key(&mut self, who: Admin, rand: [u8; 32]) {
        self.admins.insert(who, kid(&rand));
    }

    fn genesis(&mut self, rand: [u8; 32], time: u64) -> Vec<u8> {
        self.owner = kid(&rand);
        let w = head(GENESIS, 0, 0, &[0; 32], time, self.owner);
        self.keep(w)
    }

    fn owner_start(
        &mut self,
        term: u32,
        base: &Id,
        keeper: Admin,
        voters: &[Admin],
        term_key: [u8; 32],
        time: u64,
    ) -> Vec<u8> {
        let mut w = head(OWNER_START, term, 0, base, time, self.owner);
        w.extend_from_slice(&self.admin(keeper).to_le_bytes());
        w.extend_from_slice(&kid(&term_key).to_le_bytes());
        w.push(voters.len() as u8);
        for v in voters {
            w.extend_from_slice(&self.admin(*v).to_le_bytes());
        }
        self.keep(w)
    }

    fn vote(&mut self, voter: Admin, p: &Proposal) -> Vec<u8> {
        let f = vote_fields(
            p.term,
            self.admin(p.candidate),
            kid(&p.term_key),
            &p.base,
            reason_byte(p.reason),
        );
        let k = self.admin(voter);
        let mut v = k.to_le_bytes().to_vec();
        v.extend_from_slice(&tag(&[b"vote", &k.to_le_bytes(), &f]));
        v
    }

    fn quorum_start(&mut self, p: &Proposal, votes: &[(Admin, Vec<u8>)], time: u64) -> Vec<u8> {
        let mut w = head(QUORUM_START, p.term, 0, &p.base, time, self.admin(p.candidate));
        w.extend_from_slice(&kid(&p.term_key).to_le_bytes());
        w.push(reason_byte(p.reason));
        let list = self
            .built
            .get(&p.base)
            .and_then(|b| term_start_in(&self.built, b))
            .and_then(|s| self.owner_root(s))
            .map(|r| r.voters.clone())
            .unwrap_or_default();
        let mut items: Vec<(u8, [u8; 32])> = Vec::new();
        for (_, v) in votes {
            let Some(k) = v.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes) else {
                continue;
            };
            let Some(i) = list.iter().position(|x| *x == k) else {
                continue;
            };
            if let Some(t) = v.get(8..40).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                items.push((i as u8, t));
            }
        }
        items.sort();
        items.dedup_by_key(|x| x.0);
        w.push(items.len() as u8);
        for (i, t) in items {
            w.push(i);
            w.extend_from_slice(&t);
        }
        self.keep(w)
    }

    fn entry(&mut self, start: &Id, seq: u64, prev: &Id, time: u64, rand: [u8; 16]) -> Vec<u8> {
        let (term, key) = self
            .built
            .get(start)
            .map(|s| (s.term, s.term_key))
            .unwrap_or((0, 0));
        let mut w = head(ENTRY, term, seq, prev, time, key);
        w.extend_from_slice(&rand);
        self.keep(w)
    }

    fn id(&self, wire: &[u8]) -> Id {
        parse(wire).map(|o| o.id).unwrap_or([0; 32])
    }

    fn resolve(&self, held: &[&[u8]], now: u64) -> Option<View> {
        Rule::new(self.variant, self.owner, held, now).resolve()
    }
}

struct Rule {
    variant: Variant,
    owner: u64,
    objs: BTreeMap<Id, Obj>,
    ahead: usize,
    chain_ok: BTreeMap<Id, bool>,
    valid: BTreeMap<Id, bool>,
}

impl Rule {
    fn new(variant: Variant, owner: u64, held: &[&[u8]], now: u64) -> Self {
        let limit = now.saturating_add(CLOCK_AHEAD);
        let mut objs: BTreeMap<Id, Obj> = BTreeMap::new();
        let mut ahead = BTreeSet::new();
        for w in held {
            let Some(o) = parse(w) else { continue };
            if o.time > limit {
                ahead.insert(o.id);
                continue;
            }
            match objs.get_mut(&o.id) {
                Some(have) => {
                    for v in o.votes {
                        if !have.votes.contains(&v) {
                            have.votes.push(v);
                        }
                    }
                }
                None => {
                    objs.insert(o.id, o);
                }
            }
        }
        Rule {
            variant,
            owner,
            objs,
            ahead: ahead.len(),
            chain_ok: BTreeMap::new(),
            valid: BTreeMap::new(),
        }
    }

    fn genesis(&self) -> Option<Id> {
        self.objs
            .values()
            .find(|o| o.kind == GENESIS && o.signer == self.owner)
            .map(|o| o.id)
    }

    fn chain_ok(&mut self, id: &Id) -> bool {
        let mut walked = Vec::new();
        let mut cur = *id;
        let ok = loop {
            if let Some(k) = self.chain_ok.get(&cur) {
                break *k;
            }
            walked.push(cur);
            match self.objs.get(&cur) {
                None => break false,
                Some(o) if o.kind == GENESIS => break o.signer == self.owner,
                Some(o) => cur = o.prev,
            }
        };
        for w in walked {
            self.chain_ok.insert(w, ok);
        }
        ok
    }

    fn term_start_of(&self, id: &Id) -> Option<Id> {
        let o = self.objs.get(id)?;
        term_start_in(&self.objs, o).map(|s| s.id)
    }

    fn voters(&self, start: &Id) -> Vec<u64> {
        let Some(s) = self.objs.get(start) else {
            return Vec::new();
        };
        match s.kind {
            OWNER_START => s.voters.clone(),
            QUORUM_START => {
                let Some(parent) = self.term_start_of(&s.prev) else {
                    return Vec::new();
                };
                let mut v = self.voters(&parent);
                v.retain(|x| *x != s.signer);
                v
            }
            _ => Vec::new(),
        }
    }

    fn root_list(&self, start: &Id) -> Vec<u64> {
        let mut cur = *start;
        loop {
            let Some(s) = self.objs.get(&cur) else {
                return Vec::new();
            };
            match s.kind {
                OWNER_START => return s.voters.clone(),
                QUORUM_START => match self.term_start_of(&s.prev) {
                    Some(p) => cur = p,
                    None => return Vec::new(),
                },
                _ => return Vec::new(),
            }
        }
    }

    fn valid_start(&mut self, id: &Id) -> bool {
        if let Some(v) = self.valid.get(id) {
            return *v;
        }
        let v = self.check_start(id);
        self.valid.insert(*id, v);
        v
    }

    fn check_start(&mut self, id: &Id) -> bool {
        let Some(s) = self.objs.get(id).cloned() else {
            return false;
        };
        if s.kind != OWNER_START && s.kind != QUORUM_START {
            return false;
        }
        if !self.chain_ok(id) {
            return false;
        }
        let Some(base) = self.objs.get(&s.prev).cloned() else {
            return false;
        };
        if s.kind == OWNER_START {
            return s.signer == self.owner && s.term > base.term && s.term - base.term <= OWNER_TERM_STEP;
        }
        let Some(parent) = self.term_start_of(&base.id) else {
            return false;
        };
        if parent == base.id && base.kind == GENESIS {
            return false;
        }
        if !self.valid_start(&parent) {
            return false;
        }
        if self.variant != Variant::AnyTerm && s.term != base.term + 1 {
            return false;
        }
        let set = self.voters(&parent);
        if !set.contains(&s.signer) {
            return false;
        }
        let list = self.root_list(&parent);
        let fields = vote_fields(s.term, s.signer, s.term_key, &s.prev, s.reason);
        s.votes.iter().any(|copy| {
            let mut good = BTreeSet::new();
            for (i, t) in copy {
                let Some(k) = list.get(*i as usize) else { continue };
                if set.contains(k) && *t == tag(&[b"vote", &k.to_le_bytes(), &fields]) {
                    good.insert(*k);
                }
            }
            good.len() > set.len() / 2
        })
    }

    fn path_to(&self, id: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        let mut cur = *id;
        while let Some(o) = self.objs.get(&cur) {
            out.push(cur);
            if o.kind == GENESIS {
                break;
            }
            cur = o.prev;
        }
        out.reverse();
        out
    }

    /// the starts at `top` that count: at one term an owner start outranks every quorum start
    /// (amendment 17)
    fn ranked(&self, starts: &[Id], top: u32) -> Vec<Id> {
        let at: Vec<Id> = starts
            .iter()
            .filter(|s| self.objs.get(*s).map(|o| o.term) == Some(top))
            .copied()
            .collect();
        let owners: Vec<Id> = at
            .iter()
            .filter(|s| self.objs[*s].kind == OWNER_START)
            .copied()
            .collect();
        if owners.is_empty() { at } else { owners }
    }

    fn resolve(mut self) -> Option<View> {
        let g = self.genesis()?;
        let ids: Vec<Id> = self.objs.keys().copied().collect();
        let mut starts: Vec<Id> = Vec::new();
        for id in &ids {
            if self.valid_start(id) {
                starts.push(*id);
            }
        }
        let mut view = View {
            path: vec![g],
            held_ahead: self.ahead,
            ..View::default()
        };
        let term = |r: &Rule, id: &Id| r.objs.get(id).map(|o| o.term).unwrap_or(0);
        let Some(mut top) = starts.iter().map(|s| term(&self, s)).max() else {
            return Some(view);
        };
        let mut tops = self.ranked(&starts, top);
        if tops.len() > 1 && self.variant == Variant::WalkLower {
            starts.retain(|s| term(&self, s) < top);
            let Some(t) = starts.iter().map(|s| term(&self, s)).max() else {
                return Some(view);
            };
            top = t;
            tops = self.ranked(&starts, top);
        }
        if tops.len() > 1 {
            let paths: Vec<Vec<Id>> = tops.iter().map(|s| self.path_to(&self.objs[s].prev)).collect();
            let mut common = Vec::new();
            for i in 0.. {
                let Some(x) = paths[0].get(i) else { break };
                if paths.iter().all(|p| p.get(i) == Some(x)) {
                    common.push(*x);
                } else {
                    break;
                }
            }
            view.path = common;
            view.disputed = true;
            return Some(view);
        }
        let st = self.objs[&tops[0]].clone();
        let ops: Vec<&Obj> = self
            .objs
            .values()
            .filter(|o| o.kind == ENTRY && o.term == top && o.signer == st.term_key)
            .collect();
        let mut seen: BTreeMap<u64, Id> = BTreeMap::new();
        let mut fork_at: Option<u64> = None;
        let mut next: BTreeMap<(Id, u64), Vec<Id>> = BTreeMap::new();
        for o in &ops {
            if let Some(other) = seen.get(&o.seq)
                && *other != o.id
            {
                fork_at = Some(fork_at.map_or(o.seq, |f| f.min(o.seq)));
            }
            seen.entry(o.seq).or_insert(o.id);
            next.entry((o.prev, o.seq)).or_default().push(o.id);
        }
        let mut path = self.path_to(&st.id);
        let (mut cur, mut seq) = (st.id, 0u64);
        loop {
            let n = next.get(&(cur, seq + 1)).map(|v| v.as_slice()).unwrap_or(&[]);
            if n.len() != 1 || fork_at.is_some_and(|f| seq + 1 >= f) {
                break;
            }
            cur = n[0];
            seq += 1;
            path.push(cur);
        }
        view.path = path;
        view.term_start = Some(st.id);
        view.settled = Some(st.prev);
        view.fork_at = fork_at;
        Some(view)
    }
}
