//! the held-set rule (FK-1 to FK-4): the state is a pure function of the validly signed chain objects
//! a device holds and the caller's clock. Arrival order, relays and hashes never decide anything.
//!
//! A copy slot is never held against a copy that verifies. Insert refuses what is wrong on its own
//! (structure, trailers the type does not allow, self-signed objects that fail); `insert_checked` also
//! refuses copies that fail under a key the last state already fixes; `compact` keeps one passing copy of
//! every id it can check and drops the rest, and bounds what nobody can check yet. A full slot on an id
//! that cannot be checked yet is a fetch hint (`NotHeld`), never a refusal for good.

use crate::caps;
use crate::codec::{Put, Reader};
use crate::entry::{Entry, Trigger, TypeClass, is_sealed, type_class, types};
use crate::error::{Error, Result};
use crate::evidence::{self, Evidence};
use crate::label::kid;
use crate::owner::{self, Genesis, Rotation, Transfer};
use crate::sig::{PublicKey, Sig};
use crate::term::{self, OwnerContext, Parent, TermStart};
use crate::types::{Cid, Head, Id, Pos};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::RefCell;

/// at most this many distinct wire copies of one entry id are kept (they differ only in signature or
/// trailer)
pub const COPIES: usize = 4;
/// ids nobody can check yet (their prev or signer is not held) that are kept, best ranked first
pub const PENDING: usize = 512;
/// bytes of the copies nobody can check yet, well under the relieve mark: junk alone never makes compact
/// drop a verified entry
pub const PENDING_BYTES: usize = 8 * 1024 * 1024;
/// steps at the count of an owner dispute that stay checked: its two steps, then the lowest ids. Any further
/// step there is held to the pending budget; any two freeze, so dropping one never unfreezes
pub const FROZEN_STEPS: usize = 4;
/// standalone fork evidence items kept
pub const MARKS: usize = 64;
/// ids a state names to fetch (`State::wanted`)
pub const WANTED: usize = 16;
const BLOB_VERSION: u8 = 2;
const BLOB_CHAIN: u8 = 1;
/// version, cid, blob type, copy count, evidence count
const BLOB_HEAD: usize = 1 + 32 + 1 + 4 + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    New,
    /// another wire copy of a held entry id (another signature or trailer)
    Copy,
    Duplicate,
}

/// what a copy is worth against a state
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// verifies under the key its ids fix
    Pass,
    /// fails for good: the key is fixed by ids, so no later object changes the answer
    Fail(Error),
    /// cannot tell yet: the prev, the base or the signer is not held
    Later,
}

/// the chain objects one device holds for one community
#[derive(Clone, Debug, Default)]
pub struct Store {
    cid: Cid,
    entries: BTreeMap<Id, Vec<Entry>>,
    /// standalone fork evidence, kind 1 above seq 0: two headers and signatures at one position (12)
    marks: Vec<Vec<u8>>,
    /// markers that verified under the term key of a held start at the last compact
    marks_known: BTreeSet<Vec<u8>>,
    /// bytes `to_bytes` writes
    bytes: usize,
    /// ids that passed a check under a key fixed by ids; every other id is pending
    known: BTreeSet<Id>,
    /// bytes of the copies of pending ids
    pend: usize,
    /// header signatures that verified, by (id, signature, key): a resolve does not verify them again
    good: BTreeSet<(Id, Sig, PublicKey)>,
    /// term keys of the valid starts in the last state the store saw, and the one in force: a marker is
    /// judged by these, never by a start nobody checked
    seen_keys: BTreeMap<(u16, u32), Vec<PublicKey>>,
    seen_in_force: Option<((u16, u32), PublicKey)>,
}

/// a copy's bytes in the blob, without encoding the body
fn copy_bytes(e: &Entry) -> usize {
    4 + crate::entry::OVERHEAD + e.body.len() + e.trailer.encode().len()
}

impl Store {
    pub fn new(cid: Cid) -> Self {
        Store {
            cid,
            bytes: BLOB_HEAD,
            ..Default::default()
        }
    }

    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn copies(&self, id: &Id) -> &[Entry] {
        self.entries.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn ids(&self) -> impl Iterator<Item = &Id> {
        self.entries.keys()
    }

    /// the standalone fork evidence held
    pub fn evidence(&self) -> &[Vec<u8>] {
        &self.marks
    }

    /// the size of the blob `to_bytes` writes; it never passes the state blob cap (2.4)
    pub fn blob_len(&self) -> usize {
        self.bytes
    }

    /// parses and keeps one wire entry. Structure, community, the trailer the type allows and the
    /// signature of self-signed objects (genesis, rotation, a quorum start's candidate) are checked here;
    /// everything else when the state is computed. A full slot is a fetch hint (`NotHeld`): fetch the id
    /// again after the next resolve and compact.
    pub fn insert(&mut self, wire: &[u8]) -> Result<Inserted> {
        let e = Entry::parse(wire)?;
        self.insert_entry(e)
    }

    pub fn insert_entry(&mut self, e: Entry) -> Result<Inserted> {
        self.precheck(&e)?;
        let pin = pin_of(&e);
        let r = self.put(e, None, true)?;
        // the pin is a start of its own on the chain; it is held with the transfer that carries it
        if let Some(pin) = pin {
            let _ = self.insert_entry(pin);
        }
        Ok(r)
    }

    /// as `insert`, and a copy that fails under a key the state already fixes is refused, so junk never
    /// takes a slot. A copy that passes and will count is never refused for space taken by copies nobody can
    /// check; a start that passes but will be no node at the next resolve takes a pending slot, and a full
    /// budget of better ranked ids makes it a fetch hint (`NotHeld`).
    pub fn insert_checked(&mut self, wire: &[u8], st: &State) -> Result<Inserted> {
        let e = Entry::parse(wire)?;
        self.insert_checked_entry(e, st)
    }

    fn insert_checked_entry(&mut self, e: Entry, st: &State) -> Result<Inserted> {
        self.precheck(&e)?;
        let pin = pin_of(&e);
        let r = self.insert_checked_one(e, st)?;
        if let Some(pin) = pin {
            let _ = self.insert_checked_entry(pin, st);
        }
        Ok(r)
    }

    fn insert_checked_one(&mut self, e: Entry, st: &State) -> Result<Inserted> {
        let id = e.id();
        let (verdict, key) = st.judge(self, &id, &e);
        match verdict {
            Verdict::Fail(x) => Err(x),
            Verdict::Pass => {
                let good = key.map(|k| (id, e.sig, k));
                // the held copies of this id are checkable too: drop the ones that fail
                if let Some(v) = self.entries.get(&id) {
                    let bad: Vec<Entry> = v
                        .iter()
                        .filter(|c| st.check_copy(self, &id, c) != Verdict::Pass)
                        .cloned()
                        .collect();
                    for c in bad {
                        self.remove_copy(&id, &c);
                    }
                }
                // a refused copy leaves nothing behind: its good signature is kept only once it is held
                let r = if st.bounded_on_arrival(self, &id, &e) && !self.known.contains(&id) {
                    if !self.room_pending(st, &e, true) {
                        return Err(Error::NotHeld);
                    }
                    self.put(e, None, true)
                } else {
                    let r = self.put(e, Some(st), true);
                    if r.is_ok() {
                        self.know(&id);
                    }
                    r
                };
                if r.is_ok()
                    && let Some(g) = good
                {
                    self.good.insert(g);
                }
                r
            }
            Verdict::Later => {
                if !self.room_pending(st, &e, false) {
                    return Err(Error::NotHeld);
                }
                self.put(e, None, true)
            }
        }
    }

    /// room in the pending budget for one more copy, made by dropping pending ids that rank below it.
    /// `passed`: the copy passed under a key its ids fix. The state forgets the ranks of what goes, the
    /// copy's own included when it gets no room, so its memo stays as small as the store
    fn room_pending(&mut self, st: &State, e: &Entry, passed: bool) -> bool {
        let id = e.id();
        let n = copy_bytes(e);
        let new_id = !self.entries.contains_key(&id);
        let (mut ids, mut bytes) = (self.pending(), self.pend);
        let fits = |ids: usize, bytes: usize| (!new_id || ids < PENDING) && bytes + n <= PENDING_BYTES;
        if fits(ids, bytes) {
            return true;
        }
        let mine = rank(Some(st), &id, e, passed || self.verified(&id, e));
        let mut worse: Vec<(Rank, &Id)> = self
            .entries
            .iter()
            .filter(|(x, _)| !self.known.contains(*x) && **x != id)
            .map(|(x, c)| (rank(Some(st), x, &c[0], self.verified(x, &c[0])), x))
            .filter(|(r, _)| *r > mine)
            .collect();
        worse.sort_unstable();
        let mut out = Vec::new();
        while !fits(ids, bytes) {
            let Some((_, x)) = worse.pop() else {
                st.forget_rank(&id);
                return false;
            };
            ids -= 1;
            bytes -= self.entries[x].iter().map(copy_bytes).sum::<usize>();
            out.push(*x);
        }
        for x in out {
            st.forget_rank(&x);
            self.remove_id(&x);
        }
        true
    }

    /// keeps standalone fork evidence (12, FK-8): two term starts at one term are kept as entries, two
    /// headers above seq 0 as a fork marker the state reads. Two votes by one voter change no chain state,
    /// so the caller keeps and forwards those itself.
    pub fn insert_evidence(&mut self, b: &[u8]) -> Result<Inserted> {
        let ev = Evidence::parse(b)?;
        if ev.cid != self.cid {
            return Err(Error::Cid);
        }
        if ev.kind == evidence::Kind::OwnerSteps {
            let (a, b2) = ev.owner_steps()?;
            let ra = self.insert_step(a);
            let rb = self.insert_step(b2);
            return match (ra, rb) {
                (Ok(Inserted::New), _) | (_, Ok(Inserted::New)) => Ok(Inserted::New),
                (Ok(x), Ok(_)) => Ok(x),
                (Err(x), _) | (_, Err(x)) => Err(x),
            };
        }
        if ev.kind != evidence::Kind::Entries {
            return Err(Error::Unsupported);
        }
        if let Ok((a, b2)) = ev.start_pair() {
            let ra = self.insert_entry(a);
            let rb = self.insert_entry(b2);
            return match (ra, rb) {
                (Ok(Inserted::New), _) | (_, Ok(Inserted::New)) => Ok(Inserted::New),
                (Ok(x), Ok(_)) => Ok(x),
                (Err(x), _) | (_, Err(x)) => Err(x),
            };
        }
        ev.entry_pair()?;
        self.insert_mark(ev.encode(), false)
    }

    /// one step of kind 3: a transfer without its pin is held here only, as a step of a dispute (4.3, 12)
    fn insert_step(&mut self, e: Entry) -> Result<Inserted> {
        if e.etype() != types::TRANSFER || e.trailer.pin.is_some() {
            return self.insert_entry(e);
        }
        self.precheck_as(&e, true)?;
        self.put(e, None, true)
    }

    /// as `insert_evidence`, and a fork marker is checked on arrival where the state knows the term key
    /// of its term: one that fails is refused, one that passes is never pushed out by unchecked ones
    pub fn insert_evidence_checked(&mut self, b: &[u8], st: &State) -> Result<Inserted> {
        let ev = Evidence::parse(b)?;
        if ev.cid != self.cid || ev.kind != evidence::Kind::Entries || ev.start_pair().is_ok() {
            return self.insert_evidence(b);
        }
        ev.entry_pair()?;
        let w = ev.encode();
        self.see(st);
        match st.mark_verdict(&w) {
            Some(false) => Err(Error::Signature),
            Some(true) => self.insert_mark(w, true),
            None => self.insert_mark(w, false),
        }
    }

    fn insert_mark(&mut self, w: Vec<u8>, checked: bool) -> Result<Inserted> {
        // verified now or under the valid starts of the last state seen
        let checked = checked || mark_strong(&self.seen_keys, &w);
        if self.marks.contains(&w) {
            if checked {
                self.marks_known.insert(w);
            }
            return Ok(Inserted::Duplicate);
        }
        if self.marks.len() >= MARKS {
            // only a strictly better marker makes room, so the first of equals stays
            let mine = self.mark_rank(&w, checked);
            let Some(i) = self.mark_to_drop().filter(|i| self.held_mark_rank(*i) > mine) else {
                return Err(Error::NotHeld);
            };
            let m = self.marks.remove(i);
            self.marks_known.remove(&m);
            self.bytes -= 4 + m.len();
        }
        if self.bytes + 4 + w.len() > caps::STATE_BLOB {
            return Err(Error::NotHeld);
        }
        self.bytes += 4 + w.len();
        if checked {
            self.marks_known.insert(w.clone());
        }
        self.marks.push(w);
        Ok(Inserted::New)
    }

    /// keep order of a marker, smaller first: one under the key in force, one that verified under the key of
    /// another valid start, one nobody could check
    fn mark_rank(&self, m: &[u8], checked: bool) -> u8 {
        if !checked {
            return 2;
        }
        let in_force = Evidence::parse(m)
            .ok()
            .and_then(|ev| ev.entry_pair().ok().map(|((h, _), _)| h.prefix))
            .zip(self.seen_in_force.as_ref())
            .is_some_and(|(p, (rt, k))| (p.pos.rotations, p.pos.term) == *rt && p.signer == kid(k));
        if in_force { 0 } else { 1 }
    }

    fn held_mark_rank(&self, i: usize) -> u8 {
        let m = &self.marks[i];
        self.mark_rank(m, self.marks_known.contains(m))
    }

    /// the worst ranked marker, the newest of equals
    fn mark_to_drop(&self) -> Option<usize> {
        (0..self.marks.len()).max_by_key(|i| (self.held_mark_rank(*i), *i))
    }

    /// takes the valid term keys of a state, so later unchecked markers are judged by them
    fn see(&mut self, st: &State) {
        self.seen_keys = st.ctx.term_keys.clone();
        self.seen_in_force = st
            .term_start
            .and_then(|s| st.ctx.nodes.get(&s))
            .map(|n| ((n.pos.rotations, n.pos.term), n.term_key));
    }

    /// what insert checks without any state
    fn precheck(&self, e: &Entry) -> Result<()> {
        self.precheck_as(e, false)
    }

    /// `bare`: a transfer without its pin is taken, as kind 3 carries it and a blob holds it
    fn precheck_as(&self, e: &Entry, bare: bool) -> Result<()> {
        let t = e.etype();
        if type_class(t) == TypeClass::Refused {
            return Err(Error::RefusedType);
        }
        // term 0 holds only the genesis and the rotations; term starts are seq 0, every other entry seq 1
        // and up (5.1)
        let p = e.pos();
        let placed = match t {
            types::GENESIS | types::ROTATION | types::TRANSFER => true,
            types::TERM_START => p.term > 0 && p.seq == 0,
            _ => p.term > 0 && p.seq > 0,
        };
        if !placed {
            return Err(Error::Position);
        }
        if t == types::GENESIS {
            if Genesis::parse(&e.body)?.cid() != self.cid {
                return Err(Error::Cid);
            }
            owner::check_genesis(e)?;
            return Ok(());
        }
        if e.header.prefix.cid != self.cid {
            return Err(Error::Cid);
        }
        match t {
            types::ROTATION => {
                if !e.trailer.is_empty() {
                    return Err(Error::Trailer);
                }
                e.verify_sig(&Rotation::parse(&e.body)?.owner_key)
            }
            // self-signed under the key it reveals, its pin under the key it names: both checkable now, and the
            // control stream never carries a transfer without its pin (4.3); only kind 3 does
            types::TRANSFER => {
                if e.trailer.pin.is_none() && !bare {
                    return Err(Error::Trailer);
                }
                owner::check_transfer_alone(e, &self.cid).map(|_| ())
            }
            types::TERM_START => {
                let ts = TermStart::parse(&e.body)?;
                if ts.is_owner() {
                    return if e.trailer.is_empty() {
                        Ok(())
                    } else {
                        Err(Error::Trailer)
                    };
                }
                quorum_trailer(e, &ts)?;
                e.verify_sig(&ts.keeper_admin)
            }
            _ if type_class(t) == TypeClass::Known => {
                if e.trailer.is_empty() {
                    Ok(())
                } else {
                    Err(Error::Trailer)
                }
            }
            // unknown and skippable types: their trailer is not this version's to judge
            _ => Ok(()),
        }
    }

    /// a copy whose header signature passed under a key its ids fix
    fn verified(&self, id: &Id, e: &Entry) -> bool {
        self.good
            .range((*id, e.sig, [0u8; 32])..=(*id, e.sig, [0xFFu8; 32]))
            .next()
            .is_some()
    }

    /// ids nobody could check yet; `known` only names held ids
    fn pending(&self) -> usize {
        self.entries.len() - self.known.len()
    }

    /// marks a held id as checked
    fn know(&mut self, id: &Id) {
        if let Some(v) = self.entries.get(id)
            && self.known.insert(*id)
        {
            self.pend -= v.iter().map(copy_bytes).sum::<usize>();
        }
    }

    /// puts a checked id back in the pending budget
    fn unknow(&mut self, id: &Id) {
        if let Some(v) = self.entries.get(id)
            && self.known.remove(id)
        {
            self.pend += v.iter().map(copy_bytes).sum::<usize>();
        }
    }

    /// `st` is the state the copy verified against; none for a copy nobody checked
    fn put(&mut self, e: Entry, st: Option<&State>, capped: bool) -> Result<Inserted> {
        let verified = st.is_some();
        let owner = st.and_then(|s| s.owners.key(e.pos().rotations)).copied();
        let owner = owner.as_ref();
        let id = e.id();
        let n = copy_bytes(&e);
        let v = self.entries.get(&id);
        if v.is_some_and(|v| v.iter().any(|c| c == &e)) {
            return Ok(Inserted::Duplicate);
        }
        if v.is_some_and(|v| v.len() >= COPIES) {
            if !verified {
                return Err(Error::NotHeld);
            }
            // every held copy passed as well: one that cannot be voided beats one that can
            let held = &self.entries[&id];
            let Some(worst) = held.iter().max_by_key(|c| copy_rank(c, owner)) else {
                return Ok(Inserted::Duplicate);
            };
            if copy_rank(worst, owner) <= copy_rank(&e, owner) {
                return Ok(Inserted::Duplicate);
            }
            let worst = worst.clone();
            self.remove_copy(&id, &worst);
        }
        if capped && self.bytes + n > caps::STATE_BLOB {
            // a copy nobody checked: fetch it again after the next compact
            let Some(st) = st else {
                return Err(Error::NotHeld);
            };
            self.evict_pending(st, n);
            if self.bytes + n > caps::STATE_BLOB {
                return Err(Error::Cap);
            }
        }
        self.bytes += n;
        if !self.known.contains(&id) {
            self.pend += n;
        }
        let v = self.entries.entry(id).or_default();
        let first = v.is_empty();
        v.push(e);
        Ok(if first { Inserted::New } else { Inserted::Copy })
    }

    fn remove_copy(&mut self, id: &Id, c: &Entry) {
        if let Some(v) = self.entries.get_mut(id)
            && let Some(i) = v.iter().position(|x| x == c)
        {
            let n = copy_bytes(&v[i]);
            self.bytes -= n;
            if !self.known.contains(id) {
                self.pend -= n;
            }
            v.remove(i);
            if v.is_empty() {
                self.entries.remove(id);
                self.known.remove(id);
            }
        }
    }

    fn remove_id(&mut self, id: &Id) {
        if let Some(v) = self.entries.remove(id) {
            let n = v.iter().map(copy_bytes).sum::<usize>();
            self.bytes -= n;
            if !self.known.contains(id) {
                self.pend -= n;
            }
        }
        self.known.remove(id);
    }

    /// pending ids, best ranked first
    fn ranked_pending(&self, st: Option<&State>) -> Vec<(Rank, Id)> {
        let mut p: Vec<(Rank, Id)> = self
            .entries
            .iter()
            .filter(|(id, _)| !self.known.contains(*id))
            .map(|(id, c)| (rank(st, id, &c[0], self.verified(id, &c[0])), *id))
            .collect();
        p.sort();
        p
    }

    /// makes room for a verified copy: pending ids go, worst ranked first
    fn evict_pending(&mut self, st: &State, need: usize) {
        let mut p = self.ranked_pending(Some(st));
        while self.bytes + need > caps::STATE_BLOB {
            let Some((_, id)) = p.pop() else { break };
            self.remove_id(&id);
        }
    }

    /// after each resolve: keeps one passing copy of every id the state can check (the one the state
    /// used where it is a node), drops copies and ids that fail for good, keeps at most `PENDING` ids
    /// nobody can check yet and `MARKS` fork markers, and under pressure drops entries no state can use.
    /// The next resolve gives the same state, except `held_ahead`: it counts held objects ahead of the
    /// clock, valid or not, and an object that fails for good is dropped while it is ahead too.
    pub fn compact(&mut self, st: &State) {
        self.compact_with(Some(st));
    }

    fn compact_with(&mut self, st: Option<&State>) {
        if let Some(st) = st {
            self.see(st);
            self.prune_copies(st);
        }
        // pending ids beyond the budget, worst ranked first; an id that does not fit keeps one copy
        let (mut n, mut b) = (0usize, 0usize);
        for (_, id) in self.ranked_pending(st) {
            let copies = &self.entries[&id];
            let all: usize = copies.iter().map(copy_bytes).sum();
            let one = copy_bytes(&copies[0]);
            if n < PENDING && b + all <= PENDING_BYTES {
                b += all;
            } else if n < PENDING && b + one <= PENDING_BYTES {
                let rest: Vec<usize> = (1..copies.len()).collect();
                self.remove_copies_at(&id, &rest);
                b += one;
            } else {
                self.remove_id(&id);
                continue;
            }
            n += 1;
        }
        // fork markers: drop the ones that fail under the key of their term; one whose term has no valid
        // start any more is judged again as one nobody checked
        if let Some(st) = st {
            let marks = core::mem::take(&mut self.marks);
            for m in marks {
                match st.mark_verdict(&m) {
                    Some(false) => self.bytes -= 4 + m.len(),
                    Some(true) => {
                        self.marks_known.insert(m.clone());
                        self.marks.push(m);
                    }
                    None => {
                        self.marks_known.remove(&m);
                        self.marks.push(m);
                    }
                }
            }
        }
        while self.marks.len() > MARKS {
            let i = self.mark_to_drop().unwrap_or(0);
            let m = self.marks.remove(i);
            self.bytes -= 4 + m.len();
        }
        let marks = &self.marks;
        self.marks_known.retain(|m| marks.contains(m));
        // good signatures of copies no longer held
        let good = core::mem::take(&mut self.good);
        self.good = good
            .into_iter()
            .filter(|(id, sg, _)| {
                self.entries
                    .get(id)
                    .is_some_and(|v| v.iter().any(|c| c.sig == *sg))
            })
            .collect();
        // under pressure: pending ids, then entries of older terms that are not on the path, then the
        // furthest ahead
        if let Some(st) = st
            && self.bytes > caps::STATE_BLOB - caps::STATE_BLOB / 8
        {
            self.relieve(st);
        }
        if let Some(st) = st {
            self.keep_pins(st);
        }
        debug_assert_eq!(
            self.pend,
            self.entries
                .iter()
                .filter(|(id, _)| !self.known.contains(*id))
                .map(|(_, c)| c.iter().map(copy_bytes).sum::<usize>())
                .sum::<usize>()
        );
    }

    /// keeps one passing copy of every id the state can check (the one the state used where it is a node)
    /// and drops copies and ids that fail for good. Decided with the store borrowed, then applied.
    fn prune_copies(&mut self, st: &State) {
        let mut gone: Vec<Id> = Vec::new();
        let mut cut: Vec<(Id, Vec<usize>)> = Vec::new();
        let mut good: Vec<(Id, Sig, PublicKey)> = Vec::new();
        let mut checked: Vec<Id> = Vec::new();
        let mut bounded: Vec<Id> = Vec::new();
        for (id, copies) in &self.entries {
            let judged: Vec<(Verdict, Option<PublicKey>)> =
                copies.iter().map(|c| st.judge(self, id, c)).collect();
            for (c, (v, k)) in copies.iter().zip(&judged) {
                if *v == Verdict::Pass
                    && let Some(k) = k
                {
                    good.push((*id, c.sig, *k));
                }
            }
            let verdicts: Vec<Verdict> = judged.into_iter().map(|(v, _)| v).collect();
            if verdicts.iter().all(|v| matches!(v, Verdict::Fail(_))) {
                gone.push(*id);
                continue;
            }
            if !verdicts.contains(&Verdict::Pass) {
                let bad: Vec<usize> = (0..copies.len())
                    .filter(|i| matches!(verdicts[*i], Verdict::Fail(_)))
                    .collect();
                if !bad.is_empty() {
                    cut.push((*id, bad));
                }
                continue;
            }
            let used = st
                .ctx
                .nodes
                .get(id)
                .map(|n| n.copy)
                .filter(|i| verdicts.get(*i) == Some(&Verdict::Pass));
            let keep = used.unwrap_or_else(|| {
                (0..copies.len())
                    .filter(|i| verdicts[*i] == Verdict::Pass)
                    .min_by_key(|i| copy_rank(&copies[*i], st.owners.key(copies[*i].pos().rotations)))
                    .unwrap_or(0)
            });
            let rest: Vec<usize> = (0..copies.len()).filter(|i| *i != keep).collect();
            if !rest.is_empty() {
                cut.push((*id, rest));
            }
            if st.bounded(id, &copies[keep]) {
                bounded.push(*id);
            } else {
                checked.push(*id);
            }
        }
        for id in gone {
            self.remove_id(&id);
        }
        for (id, idx) in cut {
            self.remove_copies_at(&id, &idx);
        }
        self.good.extend(good);
        for id in checked {
            self.know(&id);
        }
        for id in bounded {
            self.unknow(&id);
        }
        self.learn(st);
    }

    /// marks as checked the ids the state holds as nodes or owner chain versions
    fn learn(&mut self, st: &State) {
        let ids: Vec<Id> = st
            .ctx
            .nodes
            .keys()
            .chain(st.owners.versions.iter().flatten())
            .chain(st.owners.dispute.iter())
            .copied()
            .collect();
        for id in ids {
            self.know(&id);
        }
    }

    /// removes the copies of one id at these indices
    fn remove_copies_at(&mut self, id: &Id, idx: &[usize]) {
        let Some(v) = self.entries.get_mut(id) else {
            return;
        };
        let mut idx = idx.to_vec();
        idx.sort_unstable();
        idx.dedup();
        let mut freed = 0;
        for i in idx.into_iter().rev() {
            if i < v.len() {
                freed += copy_bytes(&v.remove(i));
            }
        }
        let empty = v.is_empty();
        self.bytes -= freed;
        if !self.known.contains(id) {
            self.pend -= freed;
        }
        if empty {
            self.entries.remove(id);
            self.known.remove(id);
        }
    }

    /// pending starts that passed and rest on a term dead at the newest count, the pending entries of their
    /// terms that rest on them, and their base path down to the path in force: the next rotation makes them
    /// count (Amendment 22). `relieve` drops them last, never keeps them whatever the cost: a whole dead term
    /// may sit under one such start
    fn revivable(&self, st: &State) -> BTreeSet<Id> {
        let mut pend: Vec<(Pos, &Id)> = self
            .entries
            .iter()
            .filter(|(id, _)| !self.known.contains(*id))
            .map(|(id, c)| (c[0].pos(), id))
            .collect();
        pend.sort();
        let mut out: BTreeSet<Id> = BTreeSet::new();
        for (p, id) in pend {
            let e = &self.entries[id][0];
            let prev = &e.header.prefix.prev;
            let revived = if is_start(e) {
                st.on_dead_term(e) && self.verified(id, e)
            } else {
                out.contains(prev)
                    && self.entries[prev][0].pos().rotations == p.rotations
                    && self.entries[prev][0].pos().term == p.term
            };
            if revived {
                out.insert(*id);
            }
        }
        // the base path of each such start, down to the path in force
        let on_path: BTreeSet<&Id> = st.path.iter().collect();
        let starts: Vec<Id> = out
            .iter()
            .filter(|id| is_start(&self.entries[*id][0]))
            .copied()
            .collect();
        for id in starts {
            let mut cur = self.entries[&id][0].header.prefix.prev;
            while !on_path.contains(&cur)
                && let Some(c) = self.entries.get(&cur)
                && out.insert(cur)
            {
                cur = c[0].header.prefix.prev;
            }
        }
        out
    }

    fn relieve(&mut self, st: &State) {
        let revivable = self.revivable(st);
        // pending ids first, worst ranked first
        for (_, id) in self.ranked_pending(Some(st)).into_iter().rev() {
            if self.bytes <= caps::STATE_BLOB - caps::STATE_BLOB / 4 {
                return;
            }
            if !revivable.contains(&id) && !st.ctx.wanted_path.contains(&id) {
                self.remove_id(&id);
            }
        }
        // the path, the owner chain, every valid start and the entries the current fork evidence rests on
        let keep: BTreeSet<Id> = st
            .path
            .iter()
            .chain(st.owners.versions.iter().flatten())
            .chain(st.owners.dispute.iter())
            .chain(
                st.ctx
                    .nodes
                    .iter()
                    .filter(|(id, n)| n.start == **id)
                    .map(|(id, _)| id),
            )
            .chain(st.ctx.fork_ids.iter())
            .chain(st.ctx.wanted_path.iter())
            .copied()
            .collect();
        let newest: Vec<(u16, u32)> = {
            let mut t: Vec<(u16, u32)> = st
                .ctx
                .nodes
                .iter()
                .filter(|(id, n)| n.start == **id)
                .map(|(_, n)| (n.pos.rotations, n.pos.term))
                .collect();
            t.sort();
            t.dedup();
            t.into_iter().rev().take(2).collect()
        };
        let in_force = st
            .term_start
            .and_then(|s| st.ctx.nodes.get(&s))
            .map(|n| ((n.pos.rotations, n.pos.term), kid(&n.term_key)));
        let mut drop: Vec<(DropKey, Pos, Id)> = self
            .entries
            .iter()
            .filter(|(id, c)| !keep.contains(*id) && c[0].etype() != types::GENESIS)
            .map(|(id, c)| {
                let p = c[0].pos();
                let mine = in_force
                    .is_some_and(|(rt, k)| rt == (p.rotations, p.term) && c[0].header.prefix.signer == k);
                let prev_held = self.entries.contains_key(&c[0].header.prefix.prev);
                (
                    (
                        revivable.contains(id),
                        mine,
                        newest.contains(&(p.rotations, p.term)),
                        prev_held,
                    ),
                    p,
                    *id,
                )
            })
            .collect();
        // what a rotation would revive last; before it entries under a key not in force, then older terms,
        // then those whose prev is not held, then the furthest ahead
        drop.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        for (_, _, id) in drop {
            if self.bytes <= caps::STATE_BLOB - caps::STATE_BLOB / 4 {
                break;
            }
            self.remove_id(&id);
        }
    }

    /// the pin of every transfer on the line stays held: it travels in the transfer's trailer, so a pin a
    /// budget pushed out comes back from there, and its base stays wanted
    fn keep_pins(&mut self, st: &State) {
        let pins: Vec<Entry> = st
            .owners
            .versions
            .iter()
            .zip(&st.owners.transfers)
            .filter(|(_, t)| **t)
            .flat_map(|(v, _)| v.iter())
            .filter_map(|id| self.entries.get(id).and_then(|c| c.iter().find_map(pin_of)))
            .filter(|p| !self.entries.contains_key(&p.id()))
            .collect();
        for p in pins {
            let _ = self.put(p, None, false);
        }
    }

    /// state blob: version, cid, blob type, each wire copy with its length, then each fork marker with its
    /// length
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.bytes);
        v.put_u8(BLOB_VERSION);
        v.put(&self.cid);
        v.put_u8(BLOB_CHAIN);
        let n: usize = self.entries.values().map(|c| c.len()).sum();
        v.put_u32(n as u32);
        for c in self.entries.values().flatten() {
            let w = c.encode();
            v.put_u32(w.len() as u32);
            v.put(&w);
        }
        v.put_u32(self.marks.len() as u32);
        for m in &self.marks {
            v.put_u32(m.len() as u32);
            v.put(m);
        }
        v
    }

    /// reads a blob of this version or the one before. An object this version refuses is left out, and a
    /// blob over the cap is pruned the way compact prunes, never lost as a whole.
    pub fn from_bytes(b: &[u8], cid: &Cid) -> Result<Self> {
        let mut r = Reader::new(b);
        let version = r.u8()?;
        if version != 1 && version != BLOB_VERSION {
            return Err(Error::Blob);
        }
        let c: Cid = r.array()?;
        if c != *cid || r.u8()? != BLOB_CHAIN {
            return Err(Error::Blob);
        }
        let n = r.u32()? as usize;
        let mut s = Store::new(c);
        for _ in 0..n {
            let len = r.len_u32(caps::ENTRY_BODY + caps::ENTRY_TRAILER + crate::entry::OVERHEAD)?;
            let w = r.bytes(len)?;
            if let Ok(e) = Entry::parse(w)
                && s.precheck_as(&e, true).is_ok()
            {
                let _ = s.put(e, None, false);
            }
        }
        if version == BLOB_VERSION {
            let m = r.u32()? as usize;
            for _ in 0..m {
                let len = r.len_u32(42 + 2 * caps::FORK_EVIDENCE_ITEM)?;
                let w = r.bytes(len)?;
                if s.marks.len() < MARKS {
                    let _ = s.insert_evidence(w);
                }
            }
        }
        r.finish()?;
        // no clock here: every entry in view. What the state checks counts as checked again, as before
        // the blob was written
        let st = resolve(&s, u64::MAX);
        if let Some(st) = st.as_ref() {
            s.learn(st);
            let mut known: Vec<Id> = Vec::new();
            let mut good: Vec<(Id, Sig, PublicKey)> = Vec::new();
            for (id, c) in &s.entries {
                let mut checked = false;
                for x in c {
                    if let (Verdict::Pass, k) = st.judge(&s, id, x) {
                        if let Some(k) = k {
                            good.push((*id, x.sig, k));
                        }
                        checked |= !st.bounded(id, x);
                    }
                }
                if checked {
                    known.push(*id);
                }
            }
            s.good.extend(good);
            for id in known {
                s.know(&id);
            }
            for m in &s.marks {
                if st.mark_verdict(m) == Some(true) {
                    s.marks_known.insert(m.clone());
                }
            }
            s.see(st);
        }
        if s.bytes > caps::STATE_BLOB {
            // prune with every entry in view, which drops nothing a later clock needs
            s.compact_with(st.as_ref());
            if s.bytes > caps::STATE_BLOB
                && let Some(st) = st.as_ref()
            {
                s.relieve(st);
            }
        }
        Ok(s)
    }
}

/// drop order under pressure, smaller first: (revivable, under the key in force, a newest term, prev held)
type DropKey = (bool, bool, bool, bool);

/// keep order of an id in the pending budget, smaller first: an entry whose signer a valid start of its
/// term names (or a term with no valid start yet), before one that names none, and a quorum start whose
/// candidate a held voter list names, before one by a stranger; one not under the key of a start that is
/// not in force before one that is (bounded), and a start the state judged of no use last among its kind;
/// then what the newest owner key's starts need (an owner start at the newest count that passed, or an id
/// on the base path of one that is no node) before the rest; then at or above the head nearest first, then
/// below it nearest first. A rank never refuses: it only says which pending id makes room
type Rank = (bool, bool, bool, bool, u16, u32, u64);

fn rank(st: Option<&State>, id: &Id, e: &Entry, verified: bool) -> Rank {
    let p = e.pos();
    let head = st.map(|s| s.head.pos).unwrap_or_default();
    let (junk, stale, newest_owner) = st.map(|s| s.judged_rank(id, e)).unwrap_or_default();
    let first = st.is_some_and(|s| s.serves_newest(id, newest_owner, verified));
    if p >= head {
        (junk, stale, !first, false, p.rotations, p.term, p.seq)
    } else {
        (
            junk,
            stale,
            !first,
            true,
            u16::MAX - p.rotations,
            u32::MAX - p.term,
            u64::MAX - p.seq,
        )
    }
}

/// the part of a rank a state decides, kept per state: what a rank reads of a copy beyond its id is the
/// signer of a lost report in its trailer
type RankKey = (Id, Option<crate::types::Kid>);

fn rank_key(id: &Id, e: &Entry) -> RankKey {
    let report = match &e.trailer.trigger {
        Some(Trigger::LostReport { signer, .. }) => Some(*signer),
        _ => None,
    };
    (*id, report)
}

fn is_start(e: &Entry) -> bool {
    e.etype() == types::TERM_START && e.pos().seq == 0
}

/// an owner step: term 0 holds only these and the genesis
fn is_step(t: u8) -> bool {
    matches!(t, types::ROTATION | types::TRANSFER)
}

/// the pin a transfer carries, as an entry of its own
fn pin_of(e: &Entry) -> Option<Entry> {
    if e.etype() != types::TRANSFER {
        return None;
    }
    e.trailer.pin.as_deref().cloned()
}

/// a fork marker that verifies under the term key of a valid start of its term
fn mark_strong(keys: &BTreeMap<(u16, u32), Vec<PublicKey>>, m: &[u8]) -> bool {
    let Ok(ev) = Evidence::parse(m) else {
        return false;
    };
    let Ok(((ha, _), _)) = ev.entry_pair() else {
        return false;
    };
    let p = ha.prefix;
    keys.get(&(p.pos.rotations, p.pos.term)).is_some_and(|ks| {
        ks.iter()
            .any(|k| kid(k) == p.signer && ev.check_entries(k).is_ok())
    })
}

/// a quorum start's trailer: votes always, a trigger proof exactly for reasons 3 and 4, no co-signature
/// while the flags are zero
fn quorum_trailer(e: &Entry, ts: &TermStart) -> Result<()> {
    let t = &e.trailer;
    if (t.cosig.is_some() && e.header.prefix.flags == 0) || t.pin.is_some() {
        return Err(Error::Trailer);
    }
    if t.votes.is_empty() {
        return Err(Error::Votes);
    }
    match (ts.reason, &t.trigger) {
        (term::Reason::Silence | term::Reason::ForkEvidence, None)
        | (term::Reason::KeeperLost, Some(Trigger::LostReport { .. }))
        | (term::Reason::HandOff, Some(Trigger::HandOff { .. })) => Ok(()),
        _ => Err(Error::Trigger),
    }
}

/// a keeper lost report signed by the owner key of the start's rotation count can be voided by a later
/// rotation (OW-3), one signed by the lost keeper's admin key cannot; of two passing copies the one that
/// cannot be voided is kept
fn copy_rank(e: &Entry, owner: Option<&PublicKey>) -> u8 {
    // a transfer without its pin counts in a dispute only: its pinned copy goes first
    if e.etype() == types::TRANSFER && e.trailer.pin.is_none() {
        return 2;
    }
    match (&e.trailer.trigger, owner) {
        (Some(Trigger::LostReport { signer, .. }), Some(k)) if *signer == kid(k) => 1,
        _ => 0,
    }
}

/// one entry that is valid on a valid chain back to the genesis
#[derive(Clone, Debug)]
struct Node {
    pos: Pos,
    prev: Id,
    /// the term start of its term (itself for a start); zero for the genesis
    start: Id,
    term_key: PublicKey,
    keeper_admin: PublicKey,
    /// the owner start whose voter list the term's votes index into
    list_of: Id,
    in_set: Vec<usize>,
    epoch_after: Id,
    period: u32,
    /// an unknown type at or before this node in its chain
    unknown: bool,
    /// the index of the copy that passed
    copy: usize,
}

/// the owner line as held (4.3): rotations and transfers, one step per count
#[derive(Clone, Debug)]
pub struct Owners {
    /// newest owner step count K on the line
    pub newest: u16,
    /// O(0) to O(K): the key a rotation reveals or the new owner key a transfer names
    pub keys: Vec<PublicKey>,
    /// accepted versions of each step, level 0 is the genesis; a transfer has one
    pub versions: Vec<Vec<Id>>,
    /// void position of step k (index k), for objects signed by O(k-1); none at index 0
    pub voids: Vec<Option<Pos>>,
    /// step k is a transfer (index k)
    pub transfers: Vec<bool>,
    /// the base head a transfer at count k names (index k); a start that rests on that id where it is held at
    /// another position does not count (4.3)
    pub bases: Vec<Option<Head>>,
    /// the count of an owner dispute: a transfer and another step there, the community is frozen
    pub frozen: Option<u16>,
    /// the two steps of the dispute, in id order
    pub dispute: Vec<Id>,
    /// the steps at the frozen count that stay checked: the dispute, then the lowest ids, `FROZEN_STEPS` in all
    pub frozen_steps: Vec<Id>,
}

impl Owners {
    fn key(&self, r: u16) -> Option<&PublicKey> {
        self.keys.get(r as usize)
    }

    /// owner-signed objects at rotations r and at or after the void position of rotation r+1 are void
    fn voided(&self, r: u16, pos: Pos) -> bool {
        match self.voids.get(r as usize + 1) {
            Some(Some(v)) => pos >= *v,
            _ => false,
        }
    }
}

/// what the evaluation knew, kept so a later insert or compact can check copies against it
#[derive(Clone, Debug, Default)]
struct Ctx {
    nodes: BTreeMap<Id, Node>,
    lists: BTreeMap<Id, Vec<PublicKey>>,
    /// term keys of the valid starts at each (rotations, term)
    term_keys: BTreeMap<(u16, u32), Vec<PublicKey>>,
    /// c_1 to c_K+1: the commitment rotation k must open, at index k-1
    commitments: Vec<[u8; 32]>,
    /// held entries the fork evidence of the newest term rests on
    fork_ids: Vec<Id>,
    /// objects with a time after this were held back from the evaluation (5.6)
    limit: u64,
    /// (rotations, term) of each valid owner start
    owner_terms: BTreeSet<(u16, u32)>,
    genesis: Option<Genesis>,
    /// held ids on the base path of a newest-count owner start that is no node, up to a wanted id
    wanted_path: BTreeSet<Id>,
}

/// what a device holds as the state of the chain
#[derive(Clone, Debug)]
pub struct State {
    pub genesis: Id,
    pub owners: Owners,
    /// entry ids from the genesis to the head, in chain order
    pub path: Vec<Id>,
    pub head: Head,
    /// the term start in force, none before the first term or while the newest term is disputed
    pub term_start: Option<Id>,
    pub term_key: Option<PublicKey>,
    pub keeper_admin: Option<PublicKey>,
    /// voter set in force after the term start
    pub voters: Vec<PublicKey>,
    /// the epoch in force after the head, zero before the first rekey
    pub epoch: Id,
    pub period: u32,
    /// entries at or below this head are settled (5.3): the base of the newest unique start
    pub settled: Option<Head>,
    /// the term key signed two entries at this seq of the newest term
    pub fork_at: Option<u64>,
    /// two or more valid starts of the counting kind at the newest (rotations, term): two owner starts, or
    /// two quorum starts and no owner start (Amendment 17)
    pub disputed: bool,
    /// the starts in dispute at the newest term, in id order; empty unless disputed
    pub dispute: Vec<Id>,
    /// the chain holds an entry of a type below 0x80 this version does not know, at the head's next
    /// position or under the base of a validly signed start
    pub update_needed: bool,
    /// held objects whose time is more than 3 hours after the caller's clock (5.6), valid or not
    pub held_ahead: usize,
    /// fork evidence (12) for what was found in the newest term, or the two owner steps of a dispute
    pub evidence: Vec<Vec<u8>>,
    /// an owner dispute (4.3): no term start counts, at any count; path and head are the genesis. Only this
    /// decides: `owners` and the checks against it still show the line below the dispute, not an owner in force
    pub frozen: bool,
    /// ids to fetch: missing from the base path of a held owner start at the newest rotation count that is no
    /// node yet (at most `WANTED`, newest start first)
    pub wanted: Vec<Id>,
    ctx: Ctx,
    /// the state's part of the rank of each pending copy it was asked about, so a full budget does not rank
    /// every pending id again on every insert
    ranks: RefCell<BTreeMap<RankKey, (bool, bool, bool)>>,
    rank_work: core::cell::Cell<usize>,
}

/// where an entry stands against the resolved chain (`State::on_chain`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnChain {
    /// nothing is proven: above the head, a disputed newest term with the entry off its common prefix, an
    /// owner dispute, or an owner step. never read as voided
    Unresolved,
    /// on the path from the genesis to the head, above the settled line
    On,
    /// on the path, at or below the settled line (5.3)
    Settled,
    /// not on the path, and the path reaches past its position: another entry holds the position, or the
    /// path left its (rotations, term) below it. the store need not hold the entry
    Off,
}

impl State {
    /// is the entry (pos, id) on the resolved chain. off only with proof from the path itself, so a void is
    /// read from positions, not from the settled line: a base above the entry in its own term on another
    /// branch is off. a later resolution can move the chain again; ask again after every insert. an id on
    /// the path at another position is refused (Value)
    pub fn on_chain(&self, pos: Pos, id: &Id) -> Result<OnChain> {
        if self.frozen {
            return Ok(OnChain::Unresolved);
        }
        if self.path.contains(id) {
            let at = self.ctx.nodes.get(id).map(|n| n.pos);
            if at != Some(pos) {
                return Err(Error::Value);
            }
            let settled = self.settled.is_some_and(|s| pos <= s.pos);
            return Ok(if settled { OnChain::Settled } else { OnChain::On });
        }
        let step = self.owners.versions.iter().flatten().any(|x| x == id);
        if step || self.disputed {
            return Ok(OnChain::Unresolved);
        }
        if pos <= self.head.pos {
            return Ok(OnChain::Off);
        }
        // above the head: off only when the state holds it under a term start that is off by position (an
        // outranked start at the head's term, or one the path left), so it is not read as waiting until the
        // new term writes past its seq
        let off = self.ctx.nodes.get(id).is_some_and(|n| {
            n.pos == pos
                && !self.path.contains(&n.start)
                && self
                    .ctx
                    .nodes
                    .get(&n.start)
                    .is_some_and(|s| s.pos <= self.head.pos)
        });
        Ok(if off { OnChain::Off } else { OnChain::Unresolved })
    }

    /// how many pending copies this state ranked; each is ranked once
    #[doc(hidden)]
    pub fn rank_work(&self) -> usize {
        self.rank_work.get()
    }

    /// how many ranks this state keeps; never more than the ids it ranked that are still held
    #[doc(hidden)]
    pub fn ranks_kept(&self) -> usize {
        self.ranks.borrow().len()
    }

    /// drops the kept ranks of an id that is gone or was refused
    fn forget_rank(&self, id: &Id) {
        let mut m = self.ranks.borrow_mut();
        let keys: Vec<RankKey> = m
            .range((*id, None)..=(*id, Some([0xFFu8; 8])))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            m.remove(&k);
        }
    }

    /// what the newest owner key's starts need: one such start that passed, or an id on the base path of
    /// one that is no node (`wanted`)
    fn serves_newest(&self, id: &Id, newest_owner: bool, verified: bool) -> bool {
        (newest_owner && verified) || self.wanted.contains(id) || self.ctx.wanted_path.contains(id)
    }

    /// (junk, stale, a newest-count owner start) of a rank (`rank`), once per copy and state
    fn judged_rank(&self, id: &Id, e: &Entry) -> (bool, bool, bool) {
        let key = rank_key(id, e);
        if let Some(x) = self.ranks.borrow().get(&key) {
            return *x;
        }
        self.rank_work.set(self.rank_work.get() + 1);
        let p = e.pos();
        let unnamed = p.seq > 0
            && self
                .ctx
                .term_keys
                .get(&(p.rotations, p.term))
                .is_some_and(|ks| !ks.iter().any(|k| kid(k) == e.header.prefix.signer));
        let stranger = e.etype() == types::TERM_START
            && TermStart::parse(&e.body).is_ok_and(|ts| {
                !ts.is_owner() && !self.ctx.lists.values().any(|l| l.contains(&ts.keeper_admin))
            });
        let stale = (self.named_key(e).is_some() && self.bounded(id, e)) || self.start_stale(id, e);
        let newest_owner = is_start(e)
            && p.rotations == self.owners.newest
            && TermStart::parse(&e.body).is_ok_and(|ts| ts.is_owner());
        let x = (unnamed || stranger, stale, newest_owner);
        self.ranks.borrow_mut().insert(key, x);
        x
    }

    /// the key that must have signed this copy's header, where ids fix it already
    fn signer_key(&self, _id: &Id, e: &Entry) -> Option<PublicKey> {
        let p = &e.header.prefix;
        match p.etype {
            types::GENESIS => Genesis::parse(&e.body).ok().map(|g| g.owner_key),
            types::ROTATION => Rotation::parse(&e.body).ok().map(|r| r.owner_key),
            types::TRANSFER => Transfer::parse(&e.body).ok().map(|t| t.revealed),
            types::TERM_START if p.pos.seq == 0 => {
                let ts = TermStart::parse(&e.body).ok()?;
                if ts.is_owner() {
                    self.owners.key(p.pos.rotations).copied()
                } else {
                    Some(ts.keeper_admin)
                }
            }
            _ => match self.ctx.nodes.get(&p.prev) {
                Some(n) if n.start != [0u8; 32] => Some(n.term_key),
                Some(_) => None,
                None => self
                    .ctx
                    .term_keys
                    .get(&(p.pos.rotations, p.pos.term))
                    .and_then(|ks| ks.iter().find(|k| kid(*k) == p.signer).copied()),
            },
        }
    }

    /// the term key of a valid start at an entry's (rotations, term) that its signer kid names
    fn named_key(&self, e: &Entry) -> Option<PublicKey> {
        let p = &e.header.prefix;
        if matches!(p.etype, types::GENESIS | types::TERM_START) || is_step(p.etype) {
            return None;
        }
        self.ctx
            .term_keys
            .get(&(p.pos.rotations, p.pos.term))
            .and_then(|ks| ks.iter().find(|k| kid(*k) == p.signer).copied())
    }

    /// an entry that is no node here and passed only under the term key of a start not in force (an older
    /// term, an outranked or disputed start): it stays under the pending budget, so a stolen or outranked
    /// term key never fills the store. The keeper in force is not bounded: its twins are fork evidence and
    /// its entries held ahead are the chain to come. A term start that is no node is bounded too: voided, on
    /// a dead term or on a base nobody holds; one on a base of an unknown type is not, it says an update is
    /// needed. An owner step is bounded only at the frozen count, past `FROZEN_STEPS` (`Owners::frozen_steps`)
    fn bounded(&self, id: &Id, e: &Entry) -> bool {
        let p = &e.header.prefix;
        if is_step(p.etype) {
            return self.owners.frozen == Some(p.pos.rotations) && !self.owners.frozen_steps.contains(id);
        }
        if self.ctx.nodes.contains_key(id) || p.etype == types::GENESIS {
            return false;
        }
        if is_start(e) {
            return !self.ctx.nodes.get(&p.prev).is_some_and(|n| n.unknown);
        }
        !self
            .term_start
            .and_then(|s| self.ctx.nodes.get(&s))
            .is_some_and(|n| {
                (n.pos.rotations, n.pos.term) == (p.pos.rotations, p.pos.term) && kid(&n.term_key) == p.signer
            })
    }

    /// as `bounded`, for a copy this state was not resolved with: a new start is bounded unless it is a node
    /// against this state's nodes, so a start that will count is never held to the budget and one that will
    /// not is from arrival on, compact or not
    fn bounded_on_arrival(&self, s: &Store, id: &Id, e: &Entry) -> bool {
        if is_start(e) && !self.ctx.nodes.contains_key(id) {
            return !self.start_counts(s, id, e);
        }
        self.bounded(id, e)
    }

    /// the start rule run on one start that arrived after this state, against its nodes: a start held ahead
    /// of the clock counts later, not now
    fn start_counts(&self, s: &Store, id: &Id, e: &Entry) -> bool {
        let Some(g) = self.ctx.genesis.as_ref() else {
            return false;
        };
        if e.header.prefix.time > self.ctx.limit {
            return false;
        }
        let sig =
            |id: &Id, e: &Entry, k: &PublicKey| s.good.contains(&(*id, e.sig, *k)) || e.verify_sig(k).is_ok();
        let j = StartJudge {
            cid: &s.cid,
            g,
            owners: &self.owners,
            nodes: &self.ctx.nodes,
            lists: &self.ctx.lists,
            owner_terms: &self.ctx.owner_terms,
            sig: &sig,
        };
        matches!(j.judge(id, core::slice::from_ref(e)), StartVerdict::Node(..))
    }

    /// a start whose base is in a term that is dead at the newest rotation count held: the next rotation
    /// makes it count again (Amendment 22), so it is never judged of no use
    fn on_dead_term(&self, e: &Entry) -> bool {
        let Some(base) = self.ctx.nodes.get(&e.header.prefix.prev) else {
            return false;
        };
        self.ctx.nodes.get(&base.start).is_some_and(|st| {
            st.list_of != base.start
                && st.pos.rotations >= self.owners.newest
                && self.ctx.owner_terms.contains(&(st.pos.rotations, st.pos.term))
        })
    }

    /// an owner start, or a quorum start whose lost report the owner key of its count signed, at or after
    /// the void position of the next rotation (OW-3, Amendment 21)
    fn start_voided(&self, e: &Entry) -> bool {
        let p = &e.header.prefix;
        let Ok(ts) = TermStart::parse(&e.body) else {
            return false;
        };
        let r = p.pos.rotations;
        let owner_signed = ts.is_owner()
            || matches!((&e.trailer.trigger, self.owners.key(r)),
                (Some(Trigger::LostReport { signer, .. }), Some(k)) if *signer == kid(k));
        owner_signed && self.owners.voided(r, p.pos)
    }

    /// a start this state judged and found of no use: voided by position, or with its base a node and every
    /// key it needs held, yet no node itself. It makes room before any other pending id of its rank. A start
    /// on a dead term is not stale: the next rotation revives it
    fn start_stale(&self, id: &Id, e: &Entry) -> bool {
        let p = &e.header.prefix;
        if !is_start(e) || self.ctx.nodes.contains_key(id) {
            return false;
        }
        self.start_voided(e)
            || (p.pos.rotations <= self.owners.newest
                && p.time <= self.ctx.limit
                && self.ctx.nodes.get(&p.prev).is_some_and(|n| !n.unknown)
                && !self.on_dead_term(e))
    }

    /// checks one copy against what this state fixes; only a failure under a key fixed by ids is final
    fn check_copy(&self, s: &Store, id: &Id, e: &Entry) -> Verdict {
        let p = &e.header.prefix;
        let sig_ok = |k: &PublicKey| s.good.contains(&(*id, e.sig, *k)) || e.verify_sig(k).is_ok();
        match p.etype {
            // self-signed: insert checked the signature already
            types::GENESIS => Verdict::Pass,
            // anyone can sign a rotation with a key of their own: it must open the commitment of its level
            // on a held version of the level before
            types::ROTATION => {
                if self
                    .owners
                    .versions
                    .iter()
                    .flatten()
                    .chain(&self.owners.dispute)
                    .any(|x| x == id)
                {
                    return Verdict::Pass;
                }
                let k = p.pos.rotations as usize;
                let (Some(before), Some(c)) = (
                    k.checked_sub(1).and_then(|i| self.owners.versions.get(i)),
                    k.checked_sub(1).and_then(|i| self.ctx.commitments.get(i)),
                ) else {
                    return Verdict::Later;
                };
                if !before.contains(&p.prev) {
                    return Verdict::Later;
                }
                match owner::check_rotation(e, &s.cid, c, &p.prev) {
                    Ok(_) => Verdict::Pass,
                    Err(x) => Verdict::Fail(x),
                }
            }
            // as a rotation, under the key of the step below
            types::TRANSFER => {
                if self
                    .owners
                    .versions
                    .iter()
                    .flatten()
                    .chain(&self.owners.dispute)
                    .any(|x| x == id)
                {
                    return Verdict::Pass;
                }
                let k = p.pos.rotations as usize;
                let (Some(before), Some(c), Some(key)) = (
                    k.checked_sub(1).and_then(|i| self.owners.versions.get(i)),
                    k.checked_sub(1).and_then(|i| self.ctx.commitments.get(i)),
                    k.checked_sub(1).and_then(|i| self.owners.keys.get(i)),
                ) else {
                    return Verdict::Later;
                };
                if !before.contains(&p.prev) {
                    return Verdict::Later;
                }
                // without its pin a transfer is a step of a dispute only: until it is one, it waits in the budget
                if e.trailer.pin.is_none() {
                    return match owner::check_transfer(e, &s.cid, c, &p.prev, key) {
                        Ok(_) if self.owners.frozen_steps.contains(id) => Verdict::Pass,
                        Ok(_) => Verdict::Later,
                        Err(x) => Verdict::Fail(x),
                    };
                }
                match owner::check_transfer_pinned(e, &s.cid, c, &p.prev, key) {
                    Ok(_) => Verdict::Pass,
                    Err(x) => Verdict::Fail(x),
                }
            }
            types::TERM_START if p.pos.seq == 0 => {
                let Ok(ts) = TermStart::parse(&e.body) else {
                    return Verdict::Fail(Error::TermStart);
                };
                if ts.is_owner() {
                    return match self.owners.key(p.pos.rotations) {
                        Some(k) if sig_ok(k) => Verdict::Pass,
                        Some(_) => Verdict::Fail(Error::Signature),
                        None => Verdict::Later,
                    };
                }
                let Some(base) = self.ctx.nodes.get(&p.prev) else {
                    return Verdict::Later;
                };
                if base.start == [0u8; 32] {
                    return Verdict::Fail(Error::TermStart);
                }
                let (Some(list), Some(owner_key)) = (
                    self.ctx.lists.get(&base.list_of),
                    self.owners.key(base.pos.rotations),
                ) else {
                    return Verdict::Later;
                };
                let parent = Parent {
                    cid: &s.cid,
                    rotations: base.pos.rotations,
                    term: base.pos.term,
                    term_key: &base.term_key,
                    keeper_admin: &base.keeper_admin,
                    list,
                    in_set: &base.in_set,
                    owner_key,
                };
                match term::check_quorum_start(e, &parent) {
                    Ok(_) => Verdict::Pass,
                    Err(x) => Verdict::Fail(x),
                }
            }
            _ => self.check_entry(s, id, e).0,
        }
    }

    /// an entry above seq 0, with the key it passed under
    fn check_entry(&self, s: &Store, id: &Id, e: &Entry) -> (Verdict, Option<PublicKey>) {
        let p = &e.header.prefix;
        let sig_ok = |k: &PublicKey| s.good.contains(&(*id, e.sig, *k)) || e.verify_sig(k).is_ok();
        // signed by the term key of a valid start at its term: fork evidence wherever its prev points
        if let Some(k) = self.named_key(e)
            && sig_ok(&k)
        {
            return (Verdict::Pass, Some(k));
        }
        if let Some(n) = self.ctx.nodes.get(&p.prev)
            && n.start == [0u8; 32]
        {
            return (Verdict::Fail(Error::Position), None);
        }
        let fixed = self.ctx.nodes.contains_key(&p.prev);
        match self.signer_key(id, e) {
            Some(k) if sig_ok(&k) => (Verdict::Pass, Some(k)),
            Some(_) => (Verdict::Fail(Error::Signature), None),
            // the prev is a node, so its term key is fixed: a kid naming another key fails
            None if fixed => (Verdict::Fail(Error::Signer), None),
            None => (Verdict::Later, None),
        }
    }

    /// a copy's verdict and, where it passed, the key its signature verified under
    fn judge(&self, s: &Store, id: &Id, e: &Entry) -> (Verdict, Option<PublicKey>) {
        let p = &e.header.prefix;
        match p.etype {
            types::GENESIS | types::ROTATION | types::TRANSFER => {
                (self.check_copy(s, id, e), self.signer_key(id, e))
            }
            types::TERM_START if p.pos.seq == 0 => (self.check_copy(s, id, e), self.signer_key(id, e)),
            _ => self.check_entry(s, id, e),
        }
    }

    /// a fork marker against the term key of its term: none while that term has no valid start
    fn mark_verdict(&self, m: &[u8]) -> Option<bool> {
        let ev = Evidence::parse(m).ok()?;
        let ((ha, _), _) = ev.entry_pair().ok()?;
        let p = ha.prefix;
        let ks = self.ctx.term_keys.get(&(p.pos.rotations, p.pos.term))?;
        let k = ks.iter().find(|k| kid(*k) == p.signer)?;
        Some(ev.check_entries(k).is_ok())
    }
}

fn find_genesis(s: &Store) -> Option<(Id, Genesis)> {
    for (id, copies) in &s.entries {
        for e in copies {
            if e.etype() == types::GENESIS
                && let Ok(g) = owner::check_genesis(e)
                && g.cid() == s.cid
            {
                return Some((*id, g));
            }
        }
    }
    None
}

/// the steps that passed at each count, oldest first
type Levels = Vec<Vec<(Id, Step)>>;

/// one owner step that passed on the line's step below
#[derive(Clone, Debug)]
enum Step {
    Rotation(Rotation),
    Transfer(Transfer),
}

impl Step {
    /// O(k): the key a rotation reveals, the new owner key a transfer names
    fn key(&self) -> PublicKey {
        match self {
            Step::Rotation(r) => r.owner_key,
            Step::Transfer(t) => t.new_owner,
        }
    }

    /// the commitment the next step opens: the chain in force goes on, or the transfer's new chain starts
    fn next(&self) -> [u8; 32] {
        match self {
            Step::Rotation(r) => r.next,
            Step::Transfer(t) => t.new_head,
        }
    }

    fn predecessor(&self) -> Id {
        match self {
            Step::Rotation(r) => r.predecessor,
            Step::Transfer(t) => t.predecessor,
        }
    }

    fn void_pos(&self, k: u16) -> Result<Pos> {
        match self {
            Step::Rotation(r) => r.void_pos(k),
            Step::Transfer(t) => t.void_pos(),
        }
    }
}

/// a transfer is a step by itself and the step below it, never by what else is held: a base not held yet, or held
/// at another position than it names, only keeps its pin from counting. So adding objects can only keep or add
/// an owner dispute, never undo one
fn transfer_on(s: &Store, e: &Entry, commitment: &[u8; 32], prev_owner: &PublicKey) -> Option<Transfer> {
    owner::check_transfer_pinned(e, &s.cid, commitment, &e.header.prefix.prev, prev_owner).ok()
}

/// a transfer without its pin, as kind 3 carries it: a step of a dispute, never the line's step
fn bare_on(s: &Store, e: &Entry, commitment: &[u8; 32], prev_owner: &PublicKey) -> Option<Transfer> {
    if e.trailer.pin.is_some() {
        return None;
    }
    owner::check_transfer(e, &s.cid, commitment, &e.header.prefix.prev, prev_owner).ok()
}

/// the owner line (4.3): at each count the steps on the line's step below, under the commitment in force.
/// Versions of one rotation are one step, one transfer alone is one step, a transfer and any other step are an
/// owner dispute and the line ends below them. A transfer without its pin (from kind 3) counts in a dispute
/// only, so the state agrees with the evidence it took
fn owner_chain(
    s: &Store,
    gid: Id,
    g: &Genesis,
    ahead: &dyn Fn(&Entry) -> bool,
) -> (Owners, Levels, Vec<Vec<u8>>) {
    let mut levels: Levels = Vec::new();
    let mut keys = alloc::vec![g.owner_key];
    let mut versions = alloc::vec![alloc::vec![gid]];
    let mut transfers = alloc::vec![false];
    let mut bases: Vec<Option<Head>> = alloc::vec![None];
    let mut commitment = g.chain_head;
    let mut prev_ids: BTreeSet<Id> = BTreeSet::from([gid]);
    let mut frozen = None;
    let mut dispute: Vec<(Id, Vec<u8>)> = Vec::new();
    let mut frozen_steps: Vec<Id> = Vec::new();
    for k in 1..=caps::OWNER_ROTATIONS {
        let mut rots: Vec<(Id, Step, Vec<u8>)> = Vec::new();
        let mut xfers: Vec<(Id, Step, Vec<u8>)> = Vec::new();
        let mut bares: Vec<(Id, Step, Vec<u8>)> = Vec::new();
        let below = keys[k as usize - 1];
        for (id, copies) in &s.entries {
            let Some(e0) = copies.first() else { continue };
            if !is_step(e0.etype()) || e0.pos().rotations != k || ahead(e0) {
                continue;
            }
            if !prev_ids.contains(&e0.header.prefix.prev) {
                continue;
            }
            // a pinned copy first: a bare one counts only where no copy carries the pin
            let mut bare = None;
            let mut found = false;
            for e in copies {
                if e.etype() == types::ROTATION {
                    if let Ok(r) = owner::check_rotation(e, &s.cid, &commitment, &e.header.prefix.prev) {
                        rots.push((*id, Step::Rotation(r), e.encode()));
                        found = true;
                        break;
                    }
                } else if let Some(t) = transfer_on(s, e, &commitment, &below) {
                    xfers.push((*id, Step::Transfer(t), e.encode()));
                    found = true;
                    break;
                } else if bare.is_none()
                    && let Some(t) = bare_on(s, e, &commitment, &below)
                {
                    bare = Some((*id, Step::Transfer(t), e.encode()));
                }
            }
            if !found && let Some(b) = bare {
                bares.push(b);
            }
        }
        let n_xfers = xfers.len() + bares.len();
        if n_xfers > 0 && (!rots.is_empty() || n_xfers > 1) {
            // the first transfer by id and the first other step by id: any two show it
            let mut all: Vec<Id> = xfers.iter().chain(&bares).chain(&rots).map(|x| x.0).collect();
            all.sort();
            let mut xfers: Vec<(Id, Step, Vec<u8>)> = xfers.into_iter().chain(bares).collect();
            xfers.sort_by_key(|x| x.0);
            let (a, _, wa) = xfers.remove(0);
            let (b, _, wb) = xfers
                .into_iter()
                .chain(rots)
                .min_by_key(|x| x.0)
                .expect("a second step");
            frozen = Some(k);
            frozen_steps = alloc::vec![a, b];
            frozen_steps.extend(all.into_iter().filter(|i| *i != a && *i != b));
            frozen_steps.truncate(FROZEN_STEPS);
            dispute = alloc::vec![(a, wa), (b, wb)];
            dispute.sort();
            break;
        }
        let lvl: Vec<(Id, Step)> = if xfers.is_empty() { rots } else { xfers }
            .into_iter()
            .map(|(i, st, _)| (i, st))
            .collect();
        if lvl.is_empty() {
            break;
        }
        commitment = lvl[0].1.next();
        keys.push(lvl[0].1.key());
        transfers.push(matches!(lvl[0].1, Step::Transfer(_)));
        bases.push(match &lvl[0].1 {
            Step::Transfer(t) => Some(t.base),
            Step::Rotation(_) => None,
        });
        prev_ids = lvl.iter().map(|(i, _)| *i).collect();
        versions.push(lvl.iter().map(|(i, _)| *i).collect());
        levels.push(lvl);
    }
    let newest = levels.len() as u16;
    let mut voids = alloc::vec![None; levels.len() + 1];
    for k in 1..=levels.len() {
        // below the newest, step k is fixed by the predecessors step k+1 names
        let pinning: Vec<&Step> = if k < levels.len() {
            let named: BTreeSet<Id> = levels[k].iter().map(|(_, r)| r.predecessor()).collect();
            levels[k - 1]
                .iter()
                .filter(|(i, _)| named.contains(i))
                .map(|(_, r)| r)
                .collect()
        } else {
            levels[k - 1].iter().map(|(_, r)| r).collect()
        };
        // two versions: the later void position counts, it voids less (OW-3)
        voids[k] = pinning.iter().filter_map(|r| r.void_pos(k as u16).ok()).max();
    }
    let evidence = if dispute.len() == 2 {
        alloc::vec![evidence::encode(
            evidence::Kind::OwnerSteps,
            &s.cid,
            &dispute[0].1,
            &dispute[1].1
        )]
    } else {
        Vec::new()
    };
    (
        Owners {
            newest,
            keys,
            versions,
            voids,
            transfers,
            bases,
            frozen,
            dispute: dispute.into_iter().map(|(i, _)| i).collect(),
            frozen_steps,
        },
        levels,
        evidence,
    )
}

/// header signatures checked once per resolve, and not at all where an earlier compact saw them pass
struct Sigs<'a> {
    good: &'a BTreeSet<(Id, Sig, PublicKey)>,
    memo: RefCell<BTreeMap<(Id, Sig, PublicKey), bool>>,
}

impl Sigs<'_> {
    fn ok(&self, id: &Id, e: &Entry, key: &PublicKey) -> bool {
        let k = (*id, e.sig, *key);
        if self.good.contains(&k) {
            return true;
        }
        if let Some(x) = self.memo.borrow().get(&k) {
            return *x;
        }
        let x = e.verify_sig(key).is_ok();
        self.memo.borrow_mut().insert(k, x);
        x
    }
}

struct Eval<'a> {
    s: &'a Store,
    g: &'a Genesis,
    owners: &'a Owners,
    sigs: &'a Sigs<'a>,
    nodes: BTreeMap<Id, Node>,
    /// owner start id to its voter list
    lists: BTreeMap<Id, Vec<PublicKey>>,
    /// a validly signed start whose base path holds an unknown type
    unknown_base: bool,
    /// (rotations, term) of each valid owner start
    owner_terms: BTreeSet<(u16, u32)>,
}

/// the period never drops along the chain, across a term start included; a signer whose clock is behind
/// stamps the start forward (`Genesis::start_time`)
fn period_ok(g: &Genesis, e: &Entry, prev: &Node) -> bool {
    let p = &e.header.prefix;
    p.period == g.period_of(p.time) && p.period >= prev.period
}

/// what one term start is against the nodes of the starts below it
enum StartVerdict {
    /// a node: the copy that passed and its body
    Node(usize, TermStart),
    /// validly signed on a base path this version cannot follow: an update is needed
    UnknownBase,
    No,
}

/// the start rule (FK-0), shared by the evaluation and by a state judging a start that arrives after it
struct StartJudge<'a> {
    cid: &'a Cid,
    g: &'a Genesis,
    owners: &'a Owners,
    nodes: &'a BTreeMap<Id, Node>,
    lists: &'a BTreeMap<Id, Vec<PublicKey>>,
    /// (rotations, term) of each valid owner start
    owner_terms: &'a BTreeSet<(u16, u32)>,
    sig: &'a dyn Fn(&Id, &Entry, &PublicKey) -> bool,
}

impl StartJudge<'_> {
    /// the base is the outranked quorum start of its term or an entry of that term: the term lost to an owner
    /// start at its (rotations, term) and is dead (Amendment 20), but only at the newest rotation count held:
    /// a key rotated out may still sign below its void position (Amendment 22). Starts are evaluated in
    /// position order, so every start of the base's term is judged before this one
    fn dead(&self, base: &Node) -> bool {
        self.nodes.get(&base.start).is_some_and(|st| {
            st.list_of != base.start
                && st.pos.rotations >= self.owners.newest
                && self.owner_terms.contains(&(st.pos.rotations, st.pos.term))
        })
    }

    fn judge(&self, id: &Id, copies: &[Entry]) -> StartVerdict {
        let e0 = &copies[0];
        let p = &e0.header.prefix;
        let Some(base) = self.nodes.get(&p.prev) else {
            return StartVerdict::No;
        };
        if base.pos >= p.pos || p.epoch != base.epoch_after || !period_ok(self.g, e0, base) {
            return StartVerdict::No;
        }
        let r = p.pos.rotations;
        if r > self.owners.newest {
            return StartVerdict::No;
        }
        let Ok(ts) = TermStart::parse(&e0.body) else {
            return StartVerdict::No;
        };
        if self.dead(base) {
            return StartVerdict::No;
        }
        if base.unknown {
            // this version cannot follow the base path: a signed start there says an update is needed
            let signer = if ts.is_owner() {
                self.owners.key(r)
            } else {
                Some(&ts.keeper_admin)
            };
            if signer.is_some_and(|k| copies.iter().any(|e| (self.sig)(id, e, k))) {
                return StartVerdict::UnknownBase;
            }
            return StartVerdict::No;
        }
        let checked = if ts.is_owner() {
            let Some(owner_key) = self.owners.key(r) else {
                return StartVerdict::No;
            };
            if self.owners.voided(r, p.pos) {
                return StartVerdict::No;
            }
            // the pin rests on the head its transfer names, at the position named
            if let Some(Some(b)) = self.owners.bases.get(r as usize)
                && b.id == p.prev
                && b.pos != base.pos
            {
                return StartVerdict::No;
            }
            let versions = &self.owners.versions[r as usize];
            let pinned_ok = |x: &Id| versions.contains(x);
            let ctx = OwnerContext {
                cid: self.cid,
                owner_key,
                base_term: Some(base.pos.term),
                pinned_ok: &pinned_ok,
            };
            copies
                .iter()
                .enumerate()
                .find_map(|(i, e)| term::check_owner_start(e, &ctx).ok().map(|t| (i, t)))
        } else {
            if base.start == [0u8; 32] {
                return StartVerdict::No;
            }
            let Some(list) = self.lists.get(&base.list_of) else {
                return StartVerdict::No;
            };
            let Some(owner_key) = self.owners.key(base.pos.rotations) else {
                return StartVerdict::No;
            };
            // a quorum start stays valid after a newer rotation is held: positions decide, the void
            // position says which voter sets and owner-signed reports survive
            let parent = Parent {
                cid: self.cid,
                rotations: base.pos.rotations,
                term: base.pos.term,
                term_key: &base.term_key,
                keeper_admin: &base.keeper_admin,
                list,
                in_set: &base.in_set,
                owner_key,
            };
            let owners = self.owners;
            let usable = |e: &Entry| match &e.trailer.trigger {
                // a report signed by the owner key of the start's rotation count is an owner object, void from
                // the start's own position (OW-3, Amendment 21)
                Some(Trigger::LostReport { signer, .. }) if *signer == kid(owner_key) => {
                    !owners.voided(r, p.pos)
                }
                _ => true,
            };
            let mut found: Vec<(usize, TermStart, u8)> = copies
                .iter()
                .enumerate()
                .filter(|(_, e)| usable(e))
                .filter_map(|(i, e)| {
                    term::check_quorum_start(e, &parent)
                        .ok()
                        .map(|t| (i, t, copy_rank(e, Some(owner_key))))
                })
                .collect();
            found.sort_by_key(|x| x.2);
            found.into_iter().next().map(|(i, t, _)| (i, t))
        };
        match checked {
            Some((copy, ts)) => StartVerdict::Node(copy, ts),
            None => StartVerdict::No,
        }
    }
}

impl Eval<'_> {
    fn entry(&mut self, id: Id, copies: &[Entry]) {
        let e0 = &copies[0];
        let p = &e0.header.prefix;
        let Some(prev) = self.nodes.get(&p.prev) else {
            return;
        };
        if prev.start == [0u8; 32]
            || prev.pos.rotations != p.pos.rotations
            || prev.pos.term != p.pos.term
            || prev.pos.seq.checked_add(1) != Some(p.pos.seq)
        {
            return;
        }
        if matches!(p.etype, types::GENESIS | types::TERM_START) || is_step(p.etype) {
            return;
        }
        if p.flags != 0 || p.epoch != prev.epoch_after || !period_ok(self.g, e0, prev) {
            return;
        }
        if is_sealed(p.etype) && e0.body.len() < crate::entry::SALT_LEN + crate::entry::TAG_LEN {
            return;
        }
        // copies differ in signature and trailer only; insert refused trailers a known type may not carry
        let Some(copy) = copies.iter().position(|e| self.sigs.ok(&id, e, &prev.term_key)) else {
            return;
        };
        let n = Node {
            pos: p.pos,
            prev: p.prev,
            start: prev.start,
            term_key: prev.term_key,
            keeper_admin: prev.keeper_admin,
            list_of: prev.list_of,
            in_set: prev.in_set.clone(),
            epoch_after: if p.etype == types::REKEY {
                id
            } else {
                prev.epoch_after
            },
            period: p.period,
            unknown: prev.unknown || type_class(p.etype) == TypeClass::Unknown,
            copy,
        };
        self.nodes.insert(id, n);
    }

    fn start(&mut self, id: Id, copies: &[Entry]) {
        let sigs = self.sigs;
        let sig = |id: &Id, e: &Entry, k: &PublicKey| sigs.ok(id, e, k);
        let verdict = StartJudge {
            cid: &self.s.cid,
            g: self.g,
            owners: self.owners,
            nodes: &self.nodes,
            lists: &self.lists,
            owner_terms: &self.owner_terms,
            sig: &sig,
        }
        .judge(&id, copies);
        let (copy, ts) = match verdict {
            StartVerdict::Node(copy, ts) => (copy, ts),
            StartVerdict::UnknownBase => {
                self.unknown_base = true;
                return;
            }
            StartVerdict::No => return,
        };
        let p = &copies[0].header.prefix;
        let base = &self.nodes[&p.prev];
        let (list_of, in_set) = match &ts.owner {
            Some(o) => (id, (0..o.voters.len()).collect()),
            None => (
                base.list_of,
                term::set_after(&self.lists[&base.list_of], &base.in_set, &ts),
            ),
        };
        let n = Node {
            pos: p.pos,
            prev: p.prev,
            start: id,
            term_key: ts.term_key,
            keeper_admin: ts.keeper_admin,
            list_of,
            in_set,
            epoch_after: base.epoch_after,
            period: p.period,
            unknown: false,
            copy,
        };
        if let Some(o) = &ts.owner {
            self.owner_terms.insert((p.pos.rotations, p.pos.term));
            self.lists.insert(id, o.voters.clone());
        }
        self.nodes.insert(id, n);
    }
}

type Order<'a> = Vec<(&'a Id, &'a Vec<Entry>)>;

fn evaluate(s: &Store, gid: Id, g: &Genesis, owners: &Owners, order: &Order, sigs: &Sigs) -> Eval_ {
    let mut ev = Eval {
        s,
        g,
        owners,
        sigs,
        nodes: BTreeMap::new(),
        lists: BTreeMap::new(),
        unknown_base: false,
        owner_terms: BTreeSet::new(),
    };
    ev.nodes.insert(
        gid,
        Node {
            pos: Pos::default(),
            prev: [0u8; 32],
            start: [0u8; 32],
            term_key: [0u8; 32],
            keeper_admin: [0u8; 32],
            list_of: [0u8; 32],
            in_set: Vec::new(),
            epoch_after: [0u8; 32],
            period: 0,
            unknown: false,
            copy: 0,
        },
    );
    for (id, copies) in order {
        if copies[0].etype() == types::TERM_START && copies[0].pos().seq == 0 {
            ev.start(**id, copies);
        } else {
            ev.entry(**id, copies);
        }
    }
    Eval_ {
        nodes: ev.nodes,
        lists: ev.lists,
        unknown_base: ev.unknown_base,
        owner_terms: ev.owner_terms,
    }
}

struct Eval_ {
    nodes: BTreeMap<Id, Node>,
    lists: BTreeMap<Id, Vec<PublicKey>>,
    unknown_base: bool,
    owner_terms: BTreeSet<(u16, u32)>,
}

impl Eval_ {
    fn is_start(&self, id: &Id) -> bool {
        self.nodes.get(id).is_some_and(|n| n.start == *id)
    }

    fn path_to(&self, id: &Id, gid: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        let mut cur = *id;
        loop {
            out.push(cur);
            if cur == *gid {
                break;
            }
            cur = self.nodes[&cur].prev;
        }
        out.reverse();
        out
    }

    /// owner starts at rotation k: the pin of the unique top one, none when two at the top disagree
    fn pin(&self, s: &Store, k: u16) -> Option<Id> {
        let owner_starts: Vec<(&Id, &Node)> = self
            .nodes
            .iter()
            .filter(|(id, n)| n.start == **id && n.list_of == **id && n.pos.rotations == k)
            .collect();
        let top = owner_starts.iter().map(|(_, n)| n.pos).max()?;
        let pins: BTreeSet<Id> = owner_starts
            .iter()
            .filter(|(_, n)| n.pos == top)
            .filter_map(|(id, n)| {
                let e = s.entries.get(*id)?.get(n.copy)?;
                TermStart::parse(&e.body).ok()?.owner.map(|o| o.pinned_rotation)
            })
            .collect();
        // no hash tie-break (CH-2): two pins at one position keep the later void position
        if pins.len() == 1 {
            pins.into_iter().next()
        } else {
            None
        }
    }
}

/// computes the state from the held set and the caller's corrected clock (FK-1)
pub fn resolve(s: &Store, now: u64) -> Option<State> {
    let limit = now.saturating_add(caps::CLOCK_AHEAD);
    let ahead = |e: &Entry| e.header.prefix.time > limit;
    let held_ahead = s.entries.values().filter(|c| ahead(&c[0])).count();
    let (gid, g) = find_genesis(s)?;
    let (mut owners, levels, owner_evidence) = owner_chain(s, gid, &g, &ahead);
    let sigs = Sigs {
        good: &s.good,
        memo: RefCell::new(BTreeMap::new()),
    };

    let mut order: Order = s
        .entries
        .iter()
        .filter(|(_, c)| {
            let e = &c[0];
            !ahead(e) && e.etype() != types::GENESIS && !is_step(e.etype())
        })
        .collect();
    order.sort_by_key(|(_, c)| c[0].pos());

    let mut ev = evaluate(s, gid, &g, &owners, &order, &sigs);
    // two versions of the newest rotation: a valid owner start at that count pins one (OW-3)
    let k = owners.newest;
    if k > 0
        && owners.versions[k as usize].len() > 1
        && let Some(pin) = ev.pin(s, k)
        && let Some((_, r)) = levels[k as usize - 1].iter().find(|(i, _)| *i == pin)
        && let Ok(void) = r.void_pos(k)
    {
        let mut o2 = owners.clone();
        o2.voids[k as usize] = Some(void);
        let ev2 = evaluate(s, gid, &g, &o2, &order, &sigs);
        // a pin that would void the pinning start itself is not taken
        let still = ev2
            .nodes
            .iter()
            .any(|(id, n)| n.start == *id && n.list_of == *id && n.pos.rotations == k);
        if still {
            ev = ev2;
            owners = o2;
        }
    }
    // c_1 from the genesis, then the commitment in force after step k: a rotation's next, a transfer's new
    // chain head (every version of a level opens the same commitment)
    let mut commitments = alloc::vec![g.chain_head];
    commitments.extend(levels.iter().map(|l| l[0].1.next()));
    let owner_terms = ev.owner_terms.clone();
    let mut st = finish(s, gid, owners, ev, held_ahead, &sigs, commitments);
    st.ctx.limit = limit;
    st.ctx.owner_terms = owner_terms;
    st.ctx.genesis = Some(g);
    if st.owners.frozen.is_some() {
        // an owner dispute: no term start counts, at any count, and nothing is fetched for one (4.3)
        st.frozen = true;
        st.path = alloc::vec![gid];
        st.head = Head {
            pos: Pos::default(),
            id: gid,
        };
        st.term_start = None;
        st.term_key = None;
        st.keeper_admin = None;
        st.voters.clear();
        st.epoch = [0u8; 32];
        st.period = 0;
        st.settled = None;
        st.fork_at = None;
        st.disputed = false;
        st.dispute.clear();
        st.evidence = owner_evidence;
        return Some(st);
    }
    (st.wanted, st.ctx.wanted_path) = wanted(s, &st, &ahead, &sigs);
    Some(st)
}

/// ids not held on the base path of a held owner start at the newest rotation count that is no node, the
/// newest starts first: what sync fetches next, since a flood or `relieve` may have dropped them. Only the
/// newest owner key signs such starts, so junk cannot fill the list
fn wanted(s: &Store, st: &State, ahead: &dyn Fn(&Entry) -> bool, sigs: &Sigs) -> (Vec<Id>, BTreeSet<Id>) {
    let k = st.owners.newest;
    let Some(key) = st.owners.key(k) else {
        return (Vec::new(), BTreeSet::new());
    };
    let mut starts: Vec<(Pos, Id)> = s
        .entries
        .iter()
        .filter(|(id, c)| {
            let e = &c[0];
            is_start(e)
                && e.pos().rotations == k
                && !ahead(e)
                && !st.ctx.nodes.contains_key(*id)
                && TermStart::parse(&e.body).is_ok_and(|ts| ts.is_owner())
                && c.iter().any(|x| sigs.ok(id, x, key))
        })
        .map(|(id, c)| (c[0].pos(), *id))
        .collect();
    starts.sort();
    let mut out: Vec<Id> = Vec::new();
    let mut path: BTreeSet<Id> = BTreeSet::new();
    for (_, id) in starts.into_iter().rev() {
        if out.len() >= WANTED {
            break;
        }
        let mut cur = s.entries[&id][0].header.prefix.prev;
        let mut walked: Vec<Id> = Vec::new();
        // entry ids hash their prev, so a walk has no cycle; the bound is for safety only
        for _ in 0..=s.entries.len() {
            if st.ctx.nodes.contains_key(&cur) {
                break;
            }
            match s.entries.get(&cur) {
                None => {
                    if !out.contains(&cur) {
                        out.push(cur);
                    }
                    path.extend(walked.iter());
                    break;
                }
                Some(c) if c[0].etype() == types::GENESIS || is_step(c[0].etype()) => break,
                Some(c) => {
                    walked.push(cur);
                    cur = c[0].header.prefix.prev;
                }
            }
        }
    }
    (out, path)
}

/// headers the term key signed at one seq, with the signature and the held entry id where there is one
type Signed = BTreeMap<[u8; crate::entry::HEADER_LEN], (Sig, Option<Id>)>;

fn head_of(ev: &Eval_, id: &Id) -> Head {
    Head {
        pos: ev.nodes[id].pos,
        id: *id,
    }
}

fn finish(
    s: &Store,
    gid: Id,
    owners: Owners,
    ev: Eval_,
    held_ahead: usize,
    sigs: &Sigs,
    commitments: Vec<[u8; 32]>,
) -> State {
    let mut term_keys: BTreeMap<(u16, u32), Vec<PublicKey>> = BTreeMap::new();
    for (id, n) in &ev.nodes {
        if n.start == *id {
            term_keys
                .entry((n.pos.rotations, n.pos.term))
                .or_default()
                .push(n.term_key);
        }
    }
    let mut st = State {
        genesis: gid,
        owners,
        path: alloc::vec![gid],
        head: Head {
            pos: Pos::default(),
            id: gid,
        },
        term_start: None,
        term_key: None,
        keeper_admin: None,
        voters: Vec::new(),
        epoch: [0u8; 32],
        period: 0,
        settled: None,
        fork_at: None,
        disputed: false,
        dispute: Vec::new(),
        update_needed: ev.unknown_base,
        held_ahead,
        evidence: Vec::new(),
        frozen: false,
        wanted: Vec::new(),
        ctx: Ctx::default(),
        ranks: RefCell::new(BTreeMap::new()),
        rank_work: core::cell::Cell::new(0),
    };
    let starts: Vec<(&Id, &Node)> = ev.nodes.iter().filter(|(id, _)| ev.is_start(id)).collect();
    let Some(top) = starts.iter().map(|(_, n)| (n.pos.rotations, n.pos.term)).max() else {
        st.ctx = Ctx {
            nodes: ev.nodes,
            lists: ev.lists,
            term_keys,
            commitments,
            fork_ids: Vec::new(),
            limit: 0,
            ..Default::default()
        };
        return st;
    };
    let mut tops: Vec<&Id> = starts
        .iter()
        .filter(|(_, n)| (n.pos.rotations, n.pos.term) == top)
        .map(|(id, _)| *id)
        .collect();
    // an owner start outranks quorum starts at its term (Amendment 17): one owner start is the term's
    // start, two or more are a dispute among themselves, and the quorum starts there stay outranked
    let owner_tops: Vec<&Id> = tops
        .iter()
        .copied()
        .filter(|id| ev.nodes[*id].list_of == **id)
        .collect();
    if !owner_tops.is_empty() {
        tops = owner_tops;
    }
    if tops.len() > 1 {
        // no start counts; stay at the longest common prefix of their bases
        st.disputed = true;
        st.dispute = tops.iter().map(|id| **id).collect();
        let paths: Vec<Vec<Id>> = tops
            .iter()
            .map(|id| ev.path_to(&ev.nodes[*id].prev, &gid))
            .collect();
        let mut common = Vec::new();
        for i in 0.. {
            let Some(x) = paths[0].get(i) else { break };
            if paths.iter().all(|p| p.get(i) == Some(x)) {
                common.push(*x);
            } else {
                break;
            }
        }
        let head = *common.last().unwrap_or(&gid);
        st.head = head_of(&ev, &head);
        st.epoch = ev.nodes[&head].epoch_after;
        st.period = ev.nodes[&head].period;
        st.path = common;
        // the copies that passed, so anyone can check the evidence (FK-0). two quorum starts below the
        // newest rotation count held are no evidence (12, Amendment 40): the dead-term test is gone at that
        // count, so they need no voter in both trailers. the start at the new count ends the wait
        let quorum = ev.nodes[tops[0]].list_of != *tops[0];
        let below_newest = quorum && top.0 < st.owners.newest;
        if !below_newest {
            let mut pair: Vec<Vec<u8>> = tops
                .iter()
                .take(2)
                .map(|id| s.entries[*id][ev.nodes[*id].copy].encode())
                .collect();
            pair.sort();
            st.evidence.push(evidence::encode(
                evidence::Kind::Entries,
                &s.cid,
                &pair[0],
                &pair[1],
            ));
        }
        st.ctx = Ctx {
            nodes: ev.nodes,
            lists: ev.lists,
            term_keys,
            commitments,
            fork_ids: Vec::new(),
            limit: 0,
            ..Default::default()
        };
        return st;
    }
    let sid = *tops[0];
    let sn = ev.nodes[&sid].clone();
    let tk_kid = kid(&sn.term_key);
    // the first seq at which the term key signed two different entries, wherever their prev points. An
    // entry held back by the clock is evidence all the same: the hold is about applying, not about proof
    let mut at_seq: BTreeMap<u64, Signed> = BTreeMap::new();
    for (id, copies) in &s.entries {
        let e = &copies[0];
        let p = &e.header.prefix;
        if p.pos.rotations != sn.pos.rotations
            || p.pos.term != sn.pos.term
            || p.pos.seq == 0
            || p.signer != tk_kid
        {
            continue;
        }
        let ok = match ev.nodes.get(id) {
            Some(n) if n.start == sid => copies.get(n.copy),
            _ => copies.iter().find(|c| sigs.ok(id, c, &sn.term_key)),
        };
        if let Some(ok) = ok {
            at_seq
                .entry(p.pos.seq)
                .or_default()
                .insert(ok.header.encode(), (ok.sig, Some(*id)));
        }
    }
    for m in &s.marks {
        let Ok(evd) = Evidence::parse(m) else { continue };
        let Ok(((ha, sa), (hb, sb))) = evd.entry_pair() else {
            continue;
        };
        let p = ha.prefix;
        if p.pos.rotations != sn.pos.rotations || p.pos.term != sn.pos.term || p.signer != tk_kid {
            continue;
        }
        if evd.check_entries(&sn.term_key).is_ok() {
            let x = at_seq.entry(p.pos.seq).or_default();
            x.entry(ha.encode()).or_insert((sa, None));
            x.entry(hb.encode()).or_insert((sb, None));
        }
    }
    let mut fork_ids = Vec::new();
    if let Some((seq, es)) = at_seq.iter().find(|(_, v)| v.len() > 1) {
        st.fork_at = Some(*seq);
        fork_ids = es.values().filter_map(|(_, id)| *id).collect();
        let mut pair: Vec<Vec<u8>> = es
            .iter()
            .take(2)
            .map(|(h, (sg, _))| {
                let mut v = h.to_vec();
                v.extend_from_slice(sg);
                v
            })
            .collect();
        pair.sort();
        st.evidence.push(evidence::encode(
            evidence::Kind::Entries,
            &s.cid,
            &pair[0],
            &pair[1],
        ));
    }
    // children of each node in the top term, built once
    let mut next_of: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for (id, n) in &ev.nodes {
        if n.start == sid && *id != sid {
            next_of.entry(n.prev).or_default().push(*id);
        }
    }
    let mut path = ev.path_to(&sid, &gid);
    let mut cur = sid;
    loop {
        let cseq = ev.nodes[&cur].pos.seq;
        let next: Vec<&Id> = next_of
            .get(&cur)
            .map(|v| v.iter().filter(|i| ev.nodes[*i].pos.seq == cseq + 1).collect())
            .unwrap_or_default();
        if next.len() != 1 {
            break;
        }
        let nid = *next[0];
        let nn = &ev.nodes[&nid];
        if st.fork_at.is_some_and(|f| nn.pos.seq >= f) {
            break;
        }
        if nn.unknown {
            st.update_needed = true;
            break;
        }
        path.push(nid);
        cur = nid;
    }
    let hn = &ev.nodes[&cur];
    st.head = head_of(&ev, &cur);
    st.epoch = hn.epoch_after;
    st.period = hn.period;
    st.path = path;
    st.term_start = Some(sid);
    st.term_key = Some(sn.term_key);
    st.keeper_admin = Some(sn.keeper_admin);
    if let Some(list) = ev.lists.get(&sn.list_of) {
        st.voters = sn.in_set.iter().filter_map(|&i| list.get(i).copied()).collect();
    }
    st.settled = Some(head_of(&ev, &sn.prev));
    st.ctx = Ctx {
        nodes: ev.nodes,
        lists: ev.lists,
        term_keys,
        commitments,
        fork_ids,
        limit: 0,
        ..Default::default()
    };
    st
}
