//! the oracle: the simulator's own record of every object it had signed, and the stage 1 properties
//! checked against it. nothing here asks the chain under test whether a start is valid.

use crate::chain::{Admin, Id, View};
use std::collections::{BTreeMap, BTreeSet};

/// held, not applied, when more than this after the device's clock (SPEC 5.6)
pub const D: u64 = 3 * 3600;
/// an owner start raises the term by at most this (FK-0)
pub const OWNER_TERM_STEP: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Genesis,
    OwnerStart,
    QuorumStart,
    Entry,
}

/// who had an object signed
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum By {
    Honest,
    Owner,
    Thief,
    Adversary,
}

#[derive(Clone, Debug)]
pub struct Meta {
    pub kind: Kind,
    pub term: u32,
    pub seq: u64,
    pub prev: Option<Id>,
    pub time: u64,
    /// starts: the admin that holds the term
    pub keeper: Admin,
    /// starts: the voter set in force after this start (an owner start's list; a quorum start's parent
    /// set minus its candidate)
    pub voters: Vec<Admin>,
    /// quorum starts: the admins whose votes it carries, candidate included when counted
    pub votes: Vec<Admin>,
    /// entries: the start whose term key signed it
    pub start: Option<Id>,
    pub by: By,
}

/// faults that make some checks expect more (two starts at one term need one of the first three)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Flag {
    DoubleVote,
    OwnerSameTerm,
    OwnerTwice,
    Equivocation,
    Takeover,
    KeeperLost,
    Stolen,
    OldKeeperWrites,
    OwnerReplacedVoters,
    StaleVoters,
    NoQuorumStart,
    Contested,
}

pub const TWO_STARTS_OK: [Flag; 3] = [Flag::DoubleVote, Flag::OwnerSameTerm, Flag::OwnerTwice];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// the invariant (or spec rule) that broke
    pub inv: &'static str,
    pub time: u64,
    pub detail: String,
}

pub fn short(id: &Id) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
pub struct Book {
    pub meta: BTreeMap<Id, Meta>,
}

impl Book {
    pub fn get(&self, id: &Id) -> &Meta {
        &self.meta[id]
    }

    pub fn is_start(&self, id: &Id) -> bool {
        matches!(
            self.meta.get(id).map(|m| m.kind),
            Some(Kind::OwnerStart | Kind::QuorumStart)
        )
    }

    /// the start (or genesis) of the term an object is in
    pub fn term_start_of(&self, id: &Id) -> Option<Id> {
        let mut cur = *id;
        loop {
            let m = self.meta.get(&cur)?;
            if m.kind != Kind::Entry {
                return Some(cur);
            }
            cur = m.prev?;
        }
    }

    /// genesis to `id`
    pub fn path_to(&self, id: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        let mut cur = Some(*id);
        while let Some(c) = cur {
            let Some(m) = self.meta.get(&c) else { break };
            out.push(c);
            cur = m.prev;
        }
        out.reverse();
        out
    }

    /// `head` is `base` or one of its ancestors
    pub fn extends(&self, base: &Id, head: &Id) -> bool {
        let mut cur = Some(*base);
        while let Some(c) = cur {
            if c == *head {
                return true;
            }
            cur = self.meta.get(&c).and_then(|m| m.prev);
        }
        false
    }

    fn chain_held(&self, id: &Id, held: &BTreeSet<Id>) -> bool {
        let mut cur = Some(*id);
        while let Some(c) = cur {
            if !held.contains(&c) {
                return false;
            }
            cur = self.meta.get(&c).and_then(|m| m.prev);
        }
        true
    }

    /// FK-0 from the record: which held starts are valid
    pub fn valid_starts(&self, held: &BTreeSet<Id>) -> BTreeSet<Id> {
        let mut memo: BTreeMap<Id, bool> = BTreeMap::new();
        let mut out = BTreeSet::new();
        let owners: Vec<Id> = held
            .iter()
            .filter(|id| self.meta.get(*id).is_some_and(|m| m.kind == Kind::OwnerStart))
            .copied()
            .collect();
        let held = &Held { all: held, owners };
        for id in held.all {
            if self.is_start(id) && self.valid(id, held, &mut memo) {
                out.insert(*id);
            }
        }
        out
    }

    fn valid(&self, id: &Id, held: &Held, memo: &mut BTreeMap<Id, bool>) -> bool {
        if let Some(v) = memo.get(id) {
            return *v;
        }
        let v = self.valid_uncached(id, held, memo);
        memo.insert(*id, v);
        v
    }

    fn valid_uncached(&self, id: &Id, held: &Held, memo: &mut BTreeMap<Id, bool>) -> bool {
        let m = self.get(id);
        let Some(base) = m.prev else { return false };
        if !self.chain_held(id, held.all) {
            return false;
        }
        let b = self.get(&base);
        // a term that lost to an owner start is dead: no start rests on it (amendment 20)
        if let Some(parent) = self.term_start_of(&base)
            && self.get(&parent).kind == Kind::QuorumStart
        {
            let t = self.get(&parent).term;
            let outranked = held
                .owners
                .iter()
                .any(|o| self.get(o).term == t && self.valid(o, held, memo));
            if outranked {
                return false;
            }
        }
        match m.kind {
            // base held and valid (6.1): the start of the base's term is the genesis or a valid start
            Kind::OwnerStart => {
                let Some(parent) = self.term_start_of(&base) else {
                    return false;
                };
                let parent_ok = match self.get(&parent).kind {
                    Kind::Genesis => true,
                    _ => self.valid(&parent, held, memo),
                };
                parent_ok && m.term > b.term && m.term - b.term <= OWNER_TERM_STEP
            }
            Kind::QuorumStart => {
                let Some(parent) = self.term_start_of(&base) else {
                    return false;
                };
                if !self.is_start(&parent) || !self.valid(&parent, held, memo) || m.term != b.term + 1 {
                    return false;
                }
                let set = &self.get(&parent).voters;
                if !set.contains(&m.keeper) {
                    return false;
                }
                let good: BTreeSet<Admin> = m.votes.iter().filter(|v| set.contains(v)).copied().collect();
                good.len() > set.len() / 2
            }
            _ => false,
        }
    }
}

/// a held set, with its owner starts picked out once
struct Held<'a> {
    all: &'a BTreeSet<Id>,
    owners: Vec<Id>,
}

/// what a device's state looked like before and after one step, for the step checks
pub struct Step<'a> {
    pub book: &'a Book,
    pub genesis: Id,
    pub flags: &'a BTreeSet<Flag>,
    pub old: &'a View,
    pub old_app: &'a BTreeSet<Id>,
    pub new: &'a View,
    pub new_app: &'a BTreeSet<Id>,
}

type Res = Result<(), (&'static str, String)>;

fn fail(inv: &'static str, detail: String) -> Res {
    Err((inv, detail))
}

impl Step<'_> {
    pub fn check(&self) -> Res {
        let valid = self.book.valid_starts(self.new_app);
        self.shape(&valid)?;
        self.fence(&valid)?;
        self.top(&valid)?;
        self.key_fork(&valid)?;
        self.one_start_per_term(&valid)?;
        self.no_rollback(&valid)
    }

    /// 2 order and 7 authority: one chain from the genesis, valid starts, each entry signed by the key
    /// of the start before it, seqs without gaps; clock rule 5.6: nothing held ahead is applied
    fn shape(&self, valid: &BTreeSet<Id>) -> Res {
        let p = &self.new.path;
        if p.first() != Some(&self.genesis) {
            return fail("2 order", "state does not begin at the genesis".into());
        }
        for w in p.windows(2) {
            if self.book.get(&w[1]).prev != Some(w[0]) {
                return fail(
                    "2 order",
                    format!("{} does not follow {}", short(&w[1]), short(&w[0])),
                );
            }
        }
        let mut cur: Option<Id> = None;
        let mut seq = 0u64;
        for id in p {
            if !self.new_app.contains(id) {
                return fail(
                    "clock 5.6",
                    format!("{} applied while held ahead or not held", short(id)),
                );
            }
            let m = self.book.get(id);
            match m.kind {
                Kind::Genesis => {}
                Kind::OwnerStart | Kind::QuorumStart => {
                    if !valid.contains(id) {
                        return fail(
                            "7 authority",
                            format!("invalid start {} t{} applied", short(id), m.term),
                        );
                    }
                    cur = Some(*id);
                    seq = 0;
                }
                Kind::Entry => {
                    let Some(s) = cur else {
                        return fail("7 authority", format!("entry {} before any start", short(id)));
                    };
                    if m.start != Some(s) || m.term != self.book.get(&s).term {
                        return fail(
                            "7 authority",
                            format!("entry {} not signed by the key of {}", short(id), short(&s)),
                        );
                    }
                    if m.seq != seq + 1 {
                        return fail(
                            "2 order",
                            format!("entry {} seq {} after seq {}", short(id), m.seq, seq),
                        );
                    }
                    seq = m.seq;
                }
            }
        }
        Ok(())
    }

    /// the newest term's starts that count: an owner start outranks every quorum start at one term
    /// (amendment 17)
    fn top_starts(&self, valid: &BTreeSet<Id>) -> Vec<Id> {
        let top = valid.iter().map(|s| self.book.get(s).term).max();
        let at: Vec<Id> = valid
            .iter()
            .filter(|s| Some(self.book.get(s).term) == top)
            .copied()
            .collect();
        let owners: Vec<Id> = at
            .iter()
            .filter(|s| self.book.get(s).kind == Kind::OwnerStart)
            .copied()
            .collect();
        if owners.is_empty() { at } else { owners }
    }

    /// 16 fence: no entry of a newest start's base term after its base, disputed or not (FK-1 point 3)
    fn fence(&self, valid: &BTreeSet<Id>) -> Res {
        for s in self.top_starts(valid) {
            let Some(base) = self.book.get(&s).prev else {
                continue;
            };
            let b = self.book.get(&base);
            for id in &self.new.path {
                let e = self.book.get(id);
                if e.kind == Kind::Entry && e.term == b.term && e.seq > b.seq {
                    return fail(
                        "16 fence",
                        format!(
                            "{} t{} s{} applied past the base of start {}",
                            short(id),
                            e.term,
                            e.seq,
                            short(&s)
                        ),
                    );
                }
            }
        }
        Ok(())
    }

    /// FK-1 point 1: the newest valid term decides; disputed when more than one of its starts counts
    fn top(&self, valid: &BTreeSet<Id>) -> Res {
        let tops = self.top_starts(valid);
        let ok = match tops.len() {
            0 => self.new.term_start.is_none() && !self.new.disputed,
            1 => self.new.term_start == Some(tops[0]) && !self.new.disputed,
            _ => self.new.term_start.is_none() && self.new.disputed,
        };
        if ok {
            Ok(())
        } else {
            fail(
                "1 top start",
                format!(
                    "{} newest valid starts, state says start {:?} disputed {}",
                    tops.len(),
                    self.new.term_start.map(|s| short(&s)),
                    self.new.disputed
                ),
            )
        }
    }

    /// FK-1 point 2 and FK-4: with one newest start, the state stops before the first seq its term key
    /// signed twice
    fn key_fork(&self, valid: &BTreeSet<Id>) -> Res {
        let tops = self.top_starts(valid);
        let [s] = tops.as_slice() else { return Ok(()) };
        let mut seen: BTreeMap<u64, Id> = BTreeMap::new();
        let mut first: Option<u64> = None;
        for id in self.new_app {
            let m = self.book.get(id);
            if m.kind != Kind::Entry || m.start != Some(*s) {
                continue;
            }
            if let Some(other) = seen.insert(m.seq, *id)
                && other != *id
            {
                first = Some(first.map_or(m.seq, |f| f.min(m.seq)));
            }
        }
        if self.new.fork_at != first {
            return fail(
                "FK-4 key fork",
                format!("fork at {first:?}, state says {:?}", self.new.fork_at),
            );
        }
        if let Some(f) = first
            && let Some(id) = self.new.path.iter().find(|i| {
                let m = self.book.get(i);
                m.start == Some(*s) && m.seq >= f
            })
        {
            return fail(
                "FK-4 key fork",
                format!("{} applied at or past the fork at seq {f}", short(id)),
            );
        }
        Ok(())
    }

    /// 17, per kind, read at the newest rotation count (Amendment 40; the simulator makes no rotations, so
    /// its one count is always the newest): two quorum starts at one term need a voter that signed twice, two
    /// owner starts the owner on two devices (or its second device racing a quorum). An owner start and a
    /// quorum start at one term need no fault and are no dispute: the owner start is the term's start
    /// (amendment 17).
    fn one_start_per_term(&self, valid: &BTreeSet<Id>) -> Res {
        let mut per: BTreeMap<(u32, Kind), usize> = BTreeMap::new();
        for s in valid {
            let m = self.book.get(s);
            *per.entry((m.term, m.kind)).or_default() += 1;
        }
        for ((term, kind), n) in &per {
            let excused = match kind {
                Kind::QuorumStart => self.flags.contains(&Flag::DoubleVote),
                _ => self.flags.contains(&Flag::OwnerTwice) || self.flags.contains(&Flag::OwnerSameTerm),
            };
            if *n > 1 && !excused {
                return fail(
                    "17 one start per term",
                    format!("{n} valid {kind:?}s at term {term}"),
                );
            }
        }
        Ok(())
    }

    /// 3: the state only stops extending itself on a start, a second entry at a held position or a gap
    /// filled; the settled line moves back only through a valid start (FK-3)
    fn no_rollback(&self, valid: &BTreeSet<Id>) -> Res {
        let fresh: Vec<Id> = self.new_app.difference(self.old_app).copied().collect();
        let filler = |x: &Id| self.new_app.iter().any(|h| self.book.get(h).prev == Some(*x));
        let twin = |x: &Id| {
            let m = self.book.get(x);
            m.kind == Kind::Entry
                && self.new_app.iter().any(|h| {
                    let o = self.book.get(h);
                    h != x && o.kind == Kind::Entry && o.term == m.term && o.seq == m.seq
                })
        };
        if !self.old.path.is_empty() && !self.new.path.starts_with(&self.old.path) {
            let why = fresh
                .iter()
                .any(|x| self.book.is_start(x) || twin(x) || filler(x));
            if !why {
                return fail(
                    "3 rollback",
                    format!(
                        "state stepped back from {} to {} with no start, twin or gap filled",
                        self.old.path.len(),
                        self.new.path.len()
                    ),
                );
            }
        }
        let line = |v: &View| v.settled.map(|s| self.book.path_to(&s)).unwrap_or_default();
        let (old_line, new_line) = (line(self.old), line(self.new));
        if !new_line.starts_with(&old_line) && !old_line.iter().all(|x| self.new.path.contains(x)) {
            let why = fresh.iter().any(|x| valid.contains(x) || filler(x));
            if !why {
                return fail(
                    "3 settled moved",
                    "settled line moved back without a valid start".into(),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id {
        [n; 32]
    }

    #[allow(clippy::too_many_arguments)]
    fn put(
        b: &mut Book,
        n: u8,
        kind: Kind,
        term: u32,
        seq: u64,
        prev: Option<u8>,
        keeper: Admin,
        voters: &[Admin],
        votes: &[Admin],
    ) {
        b.meta.insert(
            id(n),
            Meta {
                kind,
                term,
                seq,
                prev: prev.map(id),
                time: 0,
                keeper,
                voters: voters.to_vec(),
                votes: votes.to_vec(),
                start: None,
                by: By::Honest,
            },
        );
    }

    fn base(b: &mut Book) {
        put(b, 0, Kind::Genesis, 0, 0, None, 0, &[], &[]);
        put(b, 5, Kind::OwnerStart, 1, 0, Some(0), 0, &[1, 2, 3], &[]);
        put(b, 1, Kind::Entry, 1, 1, Some(5), 0, &[], &[]);
        put(b, 2, Kind::Entry, 1, 2, Some(1), 0, &[], &[]);
    }

    fn valid(b: &Book) -> BTreeSet<Id> {
        let held: BTreeSet<Id> = b.meta.keys().copied().collect();
        b.valid_starts(&held)
    }

    /// an owner start on a start that rests on a dead term is not valid, nor one on an entry of a quorum
    /// start without a quorum: the start under its base must be valid (6.1)
    #[test]
    fn an_owner_start_needs_a_valid_start_under_its_base() {
        let mut b = Book::default();
        base(&mut b);
        // a quorum start at term 2 and the owner start that outranks it
        put(&mut b, 10, Kind::QuorumStart, 2, 0, Some(2), 1, &[2, 3], &[1, 2]);
        put(&mut b, 11, Kind::OwnerStart, 2, 0, Some(1), 0, &[1, 2, 3], &[]);
        // a quorum start at term 3 on the dead term, then owner starts at term 4 on it and on its entry
        put(&mut b, 20, Kind::QuorumStart, 3, 0, Some(10), 2, &[3], &[2, 3]);
        put(&mut b, 21, Kind::Entry, 3, 1, Some(20), 0, &[], &[]);
        put(&mut b, 30, Kind::OwnerStart, 4, 0, Some(20), 0, &[1, 2, 3], &[]);
        put(&mut b, 31, Kind::OwnerStart, 4, 0, Some(21), 0, &[1, 2, 3], &[]);
        let v = valid(&b);
        assert!(v.contains(&id(10)) && v.contains(&id(11)));
        for n in [20, 30, 31] {
            assert!(!v.contains(&id(n)), "start {n}");
        }
        // a quorum start without a quorum, an entry of it, and an owner start on that entry
        let mut b = Book::default();
        base(&mut b);
        put(&mut b, 40, Kind::QuorumStart, 2, 0, Some(2), 1, &[2, 3], &[1]);
        put(&mut b, 41, Kind::Entry, 2, 1, Some(40), 0, &[], &[]);
        put(&mut b, 42, Kind::OwnerStart, 3, 0, Some(41), 0, &[1, 2, 3], &[]);
        let v = valid(&b);
        assert!(v.contains(&id(5)));
        for n in [40, 42] {
            assert!(!v.contains(&id(n)), "start {n}");
        }
    }
}
