//! the seam between the simulator and a chain implementation. the simulator never parses chain bytes:
//! it keeps its own record of what it asked to be signed and reads states only through `View`.
//!
//! [`crate::real::Real`] implements it over `kryfo_ktk` (the core's builders, `fork::Store::insert` and
//! `fork::resolve`), [`crate::standin::StandIn`] over a stand-in rule, and [`crate::real::Pair`] runs
//! both and compares every state. Nothing in the world or the checks depends on which one runs.

/// an entry id
pub type Id = [u8; 32];

/// a keeper-capable admin, by its device number in the run
pub type Admin = u8;

/// the reason a quorum start gives (SPEC 6.1)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    Silence,
    Fork,
    Lost,
}

/// what a candidate asks the voters to sign (SPEC 6.4): the vote message is rebuilt from it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub candidate: Admin,
    pub term: u32,
    pub base: Id,
    pub reason: Reason,
    /// random bytes the new term key is made from
    pub term_key: [u8; 32],
}

/// the part of a device's chain state the checks read (fork::State in the core)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    /// entry ids from the genesis to the head
    pub path: Vec<Id>,
    /// the term start in force; none while the newest term is disputed
    pub term_start: Option<Id>,
    /// head of the settled line: the base of the newest unique start
    pub settled: Option<Id>,
    /// two or more valid starts at the newest term
    pub disputed: bool,
    /// the term key signed two entries at this seq of the newest term
    pub fork_at: Option<u64>,
    /// entries held back because their time is more than 3 hours after the caller's clock
    pub held_ahead: usize,
}

impl View {
    pub fn head(&self) -> Option<&Id> {
        self.path.last()
    }
}

/// what a chain implementation gives the simulator. Builders sign and return wire bytes; time and
/// random bytes are always inputs. `resolve` is the held-set rule (FK-1): a pure function of the
/// wire objects held and the caller's clock.
pub trait Chain {
    /// registers keeper-capable admin `who`, its admin key made from `rand`
    fn admin_key(&mut self, who: Admin, rand: [u8; 32]);
    /// the genesis, the owner key made from `rand`
    fn genesis(&mut self, rand: [u8; 32], time: u64) -> Vec<u8>;
    /// an owner term start at `term` on `base`, held by `keeper`, naming `voters` in succession order
    fn owner_start(
        &mut self,
        term: u32,
        base: &Id,
        keeper: Admin,
        voters: &[Admin],
        term_key: [u8; 32],
        time: u64,
    ) -> Vec<u8>;
    /// `voter`'s signed vote for a proposal
    fn vote(&mut self, voter: Admin, p: &Proposal) -> Vec<u8>;
    /// the candidate's quorum start carrying the given votes, in any order
    fn quorum_start(&mut self, p: &Proposal, votes: &[(Admin, Vec<u8>)], time: u64) -> Vec<u8>;
    /// a plain entry of the term `start` opened, signed by that term's key
    fn entry(&mut self, start: &Id, seq: u64, prev: &Id, time: u64, rand: [u8; 16]) -> Vec<u8>;
    /// the entry id of wire bytes this implementation built
    fn id(&self, wire: &[u8]) -> Id;
    /// the state for a held set, none without a genesis
    fn resolve(&self, held: &[&[u8]], now: u64) -> Option<View>;
}
