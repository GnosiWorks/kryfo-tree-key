//! the chain under test: the simulator's [`Chain`] over the Kryfo Tree Key (KTK) core. Every object is
//! built and signed by the core's builders and every state comes from `fork::resolve` on a
//! `fork::Store`, so a run checks the code that ships. Keys come from the random bytes the world gives.

use crate::chain::{Admin, Chain, Id, Proposal, Reason, View};
use core::cell::RefCell;
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer, Trigger, types};
use kryfo_ktk::fork::{self, Store};
use kryfo_ktk::label::h;
use kryfo_ktk::owner::{self, CommunityType, Genesis};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::term::{self, LostReport, OwnerFields, StartHeader, TermStart, Vote};
use kryfo_ktk::types::{Cid, Pos};
use std::collections::BTreeMap;
use std::rc::Rc;

/// what a start built here leaves behind for the objects after it
struct Term {
    term: u32,
    key: Keypair,
    /// the owner start's voter list that votes index into
    list: Vec<PublicKey>,
    /// indices into `list` in the set after this start
    in_set: Vec<usize>,
}

pub struct Real {
    cid: Cid,
    genesis: Id,
    owner: Option<Keypair>,
    admins: BTreeMap<Admin, Keypair>,
    terms: BTreeMap<Id, Term>,
    /// every non-genesis object built here, to the start of its term (a start maps to itself)
    term_of: BTreeMap<Id, Id>,
    /// where a state that changed across compact, the blob or checked inserts goes; none panics
    slips: Option<Rc<RefCell<Vec<String>>>>,
}

impl Default for Real {
    fn default() -> Self {
        Self::new()
    }
}

fn reason(r: Reason) -> term::Reason {
    match r {
        Reason::Silence => term::Reason::Silence,
        Reason::Fork => term::Reason::ForkEvidence,
        Reason::Lost => term::Reason::KeeperLost,
    }
}

fn view(st: &fork::State) -> View {
    View {
        path: st.path.clone(),
        term_start: st.term_start,
        settled: st.settled.map(|h| h.id),
        disputed: st.disputed,
        fork_at: st.fork_at,
        held_ahead: st.held_ahead,
    }
}

fn relay_write_key(term_key: &[u8; 32]) -> [u8; 32] {
    h(&[b"sim relay write", term_key])
}

impl Real {
    pub fn new() -> Self {
        Real {
            cid: [0; 32],
            genesis: [0; 32],
            owner: None,
            admins: BTreeMap::new(),
            terms: BTreeMap::new(),
            term_of: BTreeMap::new(),
            slips: None,
        }
    }

    fn slip(&self, x: String) {
        match &self.slips {
            Some(v) => v.borrow_mut().push(x),
            None => panic!("{x}"),
        }
    }

    fn admin(&self, a: Admin) -> &Keypair {
        self.admins
            .get(&a)
            .unwrap_or_else(|| panic!("admin {a} has no key"))
    }

    fn owner(&self) -> &Keypair {
        self.owner.as_ref().expect("genesis first")
    }

    fn header(&self, term: u32, base: &Id, time: u64) -> StartHeader {
        StartHeader {
            cid: self.cid,
            rotations: 0,
            term,
            base: *base,
            time,
            epoch: [0; 32],
            period: 0,
        }
    }

    /// the start of the term `base` is in, none for the genesis or an object not built here
    fn parent(&self, base: &Id) -> Option<&Term> {
        self.term_of.get(base).and_then(|s| self.terms.get(s))
    }

    fn vote_fields(&self, p: &Proposal) -> Vec<u8> {
        term::vote_fields(
            &self.cid,
            0,
            p.term,
            &self.admin(p.candidate).public(),
            &Keypair::from_seed(&p.term_key).public(),
            &p.base,
            reason(p.reason),
        )
    }

    fn keep(&mut self, e: &Entry, start: Id) -> Vec<u8> {
        self.term_of.insert(e.id(), start);
        e.encode()
    }
}

impl Chain for Real {
    fn admin_key(&mut self, who: Admin, rand: [u8; 32]) {
        self.admins.insert(who, Keypair::from_seed(&rand));
    }

    fn genesis(&mut self, rand: [u8; 32], _time: u64) -> Vec<u8> {
        // the genesis header is fixed (time 0); history on, so every period is 0 and skewed clocks
        // never decide a period
        let owner = Keypair::from_seed(&rand);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h(&[b"sim genesis salt", &rand])[..16]);
        let g = Genesis {
            owner_key: owner.public(),
            chain_head: h(&[b"sim owner chain", &rand]),
            salt,
            community_type: CommunityType::PrivateTree,
            history_on: true,
            period: 0,
        };
        let e = owner::build_genesis(&g, &owner);
        self.cid = g.cid();
        self.genesis = e.id();
        self.owner = Some(owner);
        e.encode()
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
        let key = Keypair::from_seed(&term_key);
        let list: Vec<PublicKey> = voters.iter().map(|v| self.admin(*v).public()).collect();
        let ts = TermStart {
            reason: term::Reason::Owner,
            keeper_admin: self.admin(keeper).public(),
            term_key: key.public(),
            relay_write_key: relay_write_key(&term_key),
            owner: Some(OwnerFields {
                pinned_rotation: self.genesis,
                silence_minutes: (crate::world::T / 60) as u16,
                step_minutes: (crate::world::STEP / 60) as u16,
                vote_wait_seconds: crate::world::VOTE_WAIT as u16,
                voters: list.clone(),
            }),
        };
        let e = term::build_owner_start(&self.header(term, base, time), &ts, self.owner());
        let id = e.id();
        let in_set = (0..list.len()).collect();
        self.terms.insert(
            id,
            Term {
                term,
                key,
                list,
                in_set,
            },
        );
        self.keep(&e, id)
    }

    fn vote(&mut self, voter: Admin, p: &Proposal) -> Vec<u8> {
        Vote::sign(self.admin(voter), self.vote_fields(p)).encode()
    }

    fn quorum_start(&mut self, p: &Proposal, votes: &[(Admin, Vec<u8>)], time: u64) -> Vec<u8> {
        let fields = self.vote_fields(p);
        let cand = self.admin(p.candidate).public();
        let (list, in_set, base_term) = match self.parent(&p.base) {
            Some(t) => (t.list.clone(), t.in_set.clone(), t.term),
            None => (Vec::new(), Vec::new(), p.term.wrapping_sub(1)),
        };
        // a candidate carries only votes that count: in the set, for exactly this proposal, verified
        let mut items: Vec<(u8, [u8; 64])> = Vec::new();
        for (_, bytes) in votes {
            let v = Vote::parse(bytes).expect("a vote built here parses");
            let Some(i) = list.iter().position(|k| kryfo_ktk::label::kid(k) == v.voter) else {
                continue;
            };
            if in_set.contains(&i) && v.fields == fields && v.verify(&list[i]).is_ok() {
                items.push((i as u8, v.sig));
            }
        }
        items.sort();
        items.dedup_by_key(|x| x.0);
        let trigger = match p.reason {
            Reason::Lost => {
                let l = LostReport::sign(self.owner(), self.cid, 0, base_term, time);
                Some(Trigger::LostReport {
                    signer: l.signer,
                    time: l.time,
                    sig: l.sig,
                })
            }
            Reason::Silence | Reason::Fork => None,
        };
        let key = Keypair::from_seed(&p.term_key);
        let ts = TermStart {
            reason: reason(p.reason),
            keeper_admin: cand,
            term_key: key.public(),
            relay_write_key: relay_write_key(&p.term_key),
            owner: None,
        };
        let trailer = Trailer {
            cosig: None,
            votes: items,
            trigger,
            pin: None,
        };
        let e = term::build_quorum_start(
            &self.header(p.term, &p.base, time),
            &ts,
            self.admin(p.candidate),
            trailer,
        );
        let id = e.id();
        let in_set = in_set.into_iter().filter(|&i| list[i] != cand).collect();
        self.terms.insert(
            id,
            Term {
                term: p.term,
                key,
                list,
                in_set,
            },
        );
        self.keep(&e, id)
    }

    fn entry(&mut self, start: &Id, seq: u64, prev: &Id, time: u64, rand: [u8; 16]) -> Vec<u8> {
        let t = self
            .terms
            .get(start)
            .unwrap_or_else(|| panic!("entry under a start not built here"));
        let prefix = Prefix {
            etype: types::REQUESTS,
            flags: 0,
            cid: self.cid,
            pos: Pos::new(0, t.term, seq),
            prev: *prev,
            time,
            epoch: [0; 32],
            period: 0,
            signer: t.key.kid(),
        };
        let log_key = h(&[b"sim log key", &self.cid]);
        let e = entry::build_sealed(prefix, &log_key, &rand, &seq.to_be_bytes(), &t.key);
        self.keep(&e, *start)
    }

    fn id(&self, wire: &[u8]) -> Id {
        Entry::parse(wire).expect("a wire built here parses").id()
    }

    fn resolve(&self, held: &[&[u8]], now: u64) -> Option<View> {
        let mut s = Store::new(self.cid);
        for w in held {
            // a refusal (a trailer the type does not allow, a full slot) leaves the wire not held, as
            // on a client
            let _ = s.insert(w);
        }
        let st = fork::resolve(&s, now)?;
        let v = view(&st);
        // a client compacts after each resolve, inserts against the last state and keeps the blob: none
        // of it may change the state. compact can drop a failing object held ahead, so held_ahead may fall
        let same = |x: Option<&fork::State>| {
            x.map(view).is_some_and(|x| {
                x.held_ahead <= v.held_ahead
                    && View {
                        held_ahead: v.held_ahead,
                        ..x
                    } == v
            })
        };
        s.compact(&st);
        let Some(st) = fork::resolve(&s, now).filter(|x| same(Some(x))) else {
            self.slip(format!("{} held at {now}: compact changed the state", held.len()));
            return Some(v);
        };
        for w in held {
            // a copy that fails under a key the state fixes is refused, never a finding
            let _ = s.insert_checked(w, &st);
        }
        if !same(fork::resolve(&s, now).as_ref()) {
            self.slip(format!(
                "{} held at {now}: checked inserts changed the state",
                held.len()
            ));
        }
        let b = s.to_bytes();
        if Store::from_bytes(&b, &self.cid).map(|x| x.to_bytes()).as_ref() != Ok(&b) {
            self.slip(format!(
                "{} held at {now}: the state blob does not read back",
                held.len()
            ));
        }
        Some(v)
    }
}

/// the core and the stand-in side by side: every call goes to both, the core's bytes and ids drive the
/// run, and every state is compared after mapping the stand-in's ids to the core's. A difference is
/// recorded in `diffs`, not raised, so the run goes on and the checks still judge the core.
pub struct Pair {
    core: Real,
    stand: crate::standin::StandIn,
    /// stand-in id to core id and back
    ids: BTreeMap<Id, Id>,
    back: BTreeMap<Id, Id>,
    pub diffs: Rc<RefCell<Vec<String>>>,
}

impl Default for Pair {
    fn default() -> Self {
        Self::new()
    }
}

fn join(a: Vec<u8>, b: Vec<u8>) -> Vec<u8> {
    let mut v = (a.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(&a);
    v.extend_from_slice(&b);
    v
}

fn split(w: &[u8]) -> (&[u8], &[u8]) {
    let n = u32::from_be_bytes([w[0], w[1], w[2], w[3]]) as usize;
    (&w[4..4 + n], &w[4 + n..])
}

impl Pair {
    pub fn new() -> Self {
        let diffs: Rc<RefCell<Vec<String>>> = Default::default();
        Pair {
            core: Real {
                slips: Some(diffs.clone()),
                ..Real::new()
            },
            stand: crate::standin::StandIn::new(crate::standin::Variant::Spec),
            ids: BTreeMap::new(),
            back: BTreeMap::new(),
            diffs,
        }
    }

    fn sid(&self, core_id: &Id) -> Id {
        self.back.get(core_id).copied().unwrap_or([0; 32])
    }

    fn keep(&mut self, a: Vec<u8>, b: Vec<u8>) -> Vec<u8> {
        let (s, c) = (self.stand.id(&b), self.core.id(&a));
        self.ids.insert(s, c);
        self.back.insert(c, s);
        join(a, b)
    }

    fn proposal(&self, p: &Proposal) -> Proposal {
        Proposal {
            base: self.sid(&p.base),
            ..p.clone()
        }
    }

    fn map(&self, v: View) -> View {
        let m = |x: Id| self.ids.get(&x).copied().unwrap_or([0xff; 32]);
        View {
            path: v.path.into_iter().map(m).collect(),
            term_start: v.term_start.map(m),
            settled: v.settled.map(m),
            ..v
        }
    }
}

impl Chain for Pair {
    fn admin_key(&mut self, who: Admin, rand: [u8; 32]) {
        self.core.admin_key(who, rand);
        self.stand.admin_key(who, rand);
    }

    fn genesis(&mut self, rand: [u8; 32], time: u64) -> Vec<u8> {
        let a = self.core.genesis(rand, time);
        let b = self.stand.genesis(rand, time);
        self.keep(a, b)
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
        let sb = self.sid(base);
        let a = self.core.owner_start(term, base, keeper, voters, term_key, time);
        let b = self.stand.owner_start(term, &sb, keeper, voters, term_key, time);
        self.keep(a, b)
    }

    fn vote(&mut self, voter: Admin, p: &Proposal) -> Vec<u8> {
        let sp = self.proposal(p);
        let a = self.core.vote(voter, p);
        let b = self.stand.vote(voter, &sp);
        join(a, b)
    }

    fn quorum_start(&mut self, p: &Proposal, votes: &[(Admin, Vec<u8>)], time: u64) -> Vec<u8> {
        let sp = self.proposal(p);
        let va: Vec<(Admin, Vec<u8>)> = votes.iter().map(|(x, w)| (*x, split(w).0.to_vec())).collect();
        let vb: Vec<(Admin, Vec<u8>)> = votes.iter().map(|(x, w)| (*x, split(w).1.to_vec())).collect();
        let a = self.core.quorum_start(p, &va, time);
        let b = self.stand.quorum_start(&sp, &vb, time);
        self.keep(a, b)
    }

    fn entry(&mut self, start: &Id, seq: u64, prev: &Id, time: u64, rand: [u8; 16]) -> Vec<u8> {
        let (ss, sp) = (self.sid(start), self.sid(prev));
        let a = self.core.entry(start, seq, prev, time, rand);
        let b = self.stand.entry(&ss, seq, &sp, time, rand);
        self.keep(a, b)
    }

    fn id(&self, wire: &[u8]) -> Id {
        self.core.id(split(wire).0)
    }

    fn resolve(&self, held: &[&[u8]], now: u64) -> Option<View> {
        let a: Vec<&[u8]> = held.iter().map(|w| split(w).0).collect();
        let b: Vec<&[u8]> = held.iter().map(|w| split(w).1).collect();
        let va = self.core.resolve(&a, now);
        let vb = self.stand.resolve(&b, now).map(|v| self.map(v));
        if va != vb {
            self.diffs.borrow_mut().push(format!(
                "{} held at {now}: core {va:?}, stand-in {vb:?}",
                held.len()
            ));
        }
        va
    }
}
