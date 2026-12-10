//! the ban set (7.1, 9.2) as bans and lifts change it, the lines the next rekey shuts out, and the order of
//! requests restated after a repair (FK-5).

use crate::caps::STATE_BLOB;
use crate::codec::{Put, Reader, check_sorted};
use crate::dispute::Dispute;
use crate::door;
use crate::error::{Error, Result};
use crate::request::{Action, Request};
use crate::sets::{SetKind, set_root};
use crate::sig::PublicKey;
use crate::types::{Cid, Id, Kid, Pos};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// the ban record's blob version and type (types 2 and 3 are the tree's)
const BLOB_VERSION: u8 = 1;
const BLOB_BANS: u8 = 4;

/// ban set item kinds: a ban, and a line frozen by a dispute (10.7)
pub const KIND_BAN: u8 = 1;
pub const KIND_FROZEN: u8 = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bans {
    set: BTreeMap<[u8; 32], u8>,
    /// every line an applied ban named since the last rekey, lifted or not; the keeper stores it beside
    /// the set (with_named)
    named: BTreeSet<[u8; 32]>,
}

impl Bans {
    /// the ban set as a checkpoint or a member's state holds it: line head and kind 1 or 2. nothing is named
    pub fn new(items: &[([u8; 32], u8)]) -> Result<Bans> {
        Bans::with_named(items, &[])
    }

    /// the keeper's state across a restart: the ban set and the lines named since its last rekey, which
    /// are not in the set's bytes. a lift inside the ban window leaves the line only in named, so a keeper
    /// that loses named would keep a banned member in
    pub fn with_named(items: &[([u8; 32], u8)], named: &[[u8; 32]]) -> Result<Bans> {
        let mut set = BTreeMap::new();
        for &(h, k) in items {
            if (k != KIND_BAN && k != KIND_FROZEN) || set.insert(h, k).is_some() {
                return Err(Error::Value);
            }
        }
        Ok(Bans {
            set,
            named: named.iter().copied().collect(),
        })
    }

    /// applies a ban or a lift; other actions leave the set alone. a lift is refused (Value) unless every
    /// line it names is banned as kind 1, and then changes nothing. a lift before the ban's rekey does not
    /// stop it: the line stays named. a keeper applies through keeper::Keeper, which stores the set and named
    /// in one write before the change counts
    pub fn apply(&mut self, a: &Action) -> Result<()> {
        match a {
            Action::Ban { heads, .. } => {
                for h in heads {
                    self.set.entry(*h).or_insert(KIND_BAN);
                    self.named.insert(*h);
                }
            }
            Action::LiftBan { heads } => {
                if !heads.iter().all(|h| self.set.get(h) == Some(&KIND_BAN)) {
                    return Err(Error::Value);
                }
                for h in heads {
                    self.set.remove(h);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// a valid dispute (10.7) freezes the line: kind 2 from the next entry on, a kind 1 ban of it included
    /// (one item per line), and named, so the next rekey removes its leaf. a frozen line
    /// stays frozen; nothing unfreezes it in version 1
    pub fn freeze(&mut self, head: &[u8; 32]) {
        self.set.insert(*head, KIND_FROZEN);
        self.named.insert(*head);
    }

    pub fn is_banned(&self, head: &[u8; 32]) -> bool {
        self.set.contains_key(head)
    }

    pub fn is_frozen(&self, head: &[u8; 32]) -> bool {
        self.set.get(head) == Some(&KIND_FROZEN)
    }

    /// line head || kind, ascending
    pub fn items(&self) -> Vec<[u8; 33]> {
        self.set
            .iter()
            .map(|(h, k)| {
                let mut x = [0u8; 33];
                x[..32].copy_from_slice(h);
                x[32] = *k;
                x
            })
            .collect()
    }

    pub fn root(&self) -> Id {
        let items = self.items();
        let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
        set_root(SetKind::Bans, &refs)
    }

    /// the lines whose leaves the keeper's next rekey removes, ascending
    pub fn named(&self) -> Vec<[u8; 32]> {
        self.named.iter().copied().collect()
    }

    /// the rekey that removes their leaves was written: the record starts again. a keeper calls it through
    /// keeper::Keeper, which stores the cleared record first
    pub fn rekeyed(&mut self) -> Vec<[u8; 32]> {
        let out = self.named();
        self.named.clear();
        out
    }

    /// a rekey removed these lines' leaves: they leave named, and lines named since stay. a keeper calls it
    /// through keeper::Keeper, which stores the record first
    pub fn shut_out(&mut self, lines: &[[u8; 32]]) {
        for h in lines {
            self.named.remove(h);
        }
    }

    /// the keeper's ban record, the ban set and named in one blob for one write (keeper::Store): version,
    /// cid, blob type 4, u32 count and the items (line head, kind) ascending, u32 count and the named heads
    /// ascending
    pub fn to_bytes(&self, cid: &Cid) -> Vec<u8> {
        let mut v = Vec::with_capacity(42 + 33 * self.set.len() + 32 * self.named.len());
        v.put_u8(BLOB_VERSION);
        v.put(cid);
        v.put_u8(BLOB_BANS);
        v.put_u32(self.set.len() as u32);
        for x in self.items() {
            v.put(&x);
        }
        v.put_u32(self.named.len() as u32);
        for h in &self.named {
            v.put(h);
        }
        v
    }

    pub fn from_bytes(cid: &Cid, b: &[u8]) -> Result<Bans> {
        if b.len() > STATE_BLOB {
            return Err(Error::Cap);
        }
        let mut r = Reader::new(b);
        if r.u8()? != BLOB_VERSION {
            return Err(Error::Blob);
        }
        let c: Cid = r.array()?;
        if &c != cid || r.u8()? != BLOB_BANS {
            return Err(Error::Blob);
        }
        let n = r.len_u32(r.remaining() / 33)?;
        let items: Vec<[u8; 33]> = (0..n).map(|_| r.array()).collect::<Result<_>>()?;
        check_sorted(&items)?;
        let m = r.len_u32(r.remaining() / 32)?;
        let named: Vec<[u8; 32]> = (0..m).map(|_| r.array()).collect::<Result<_>>()?;
        check_sorted(&named)?;
        r.finish()?;
        let items: Vec<([u8; 32], u8)> = items
            .iter()
            .map(|x| {
                let mut h = [0u8; 32];
                h.copy_from_slice(&x[..32]);
                (h, x[32])
            })
            .collect();
        Bans::with_named(&items, &named)
    }
}

/// a restated request: its branch (index in the caller's order), the position of the voided entry that
/// carried it, and its index in that entry
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restated {
    pub branch: usize,
    pub pos: Pos,
    pub index: usize,
}

fn group(r: &Request) -> u8 {
    match r.action {
        Action::Remove { .. } | Action::Leave => 0,
        Action::Ban { .. } | Action::LiftBan { .. } => 1,
        _ => 2,
    }
}

/// the order restated requests are applied in (FK-5, Amendments 33 and 35): removals first, then bans and
/// lifts together in chain order (position, then branch, then entry order), then the rest. a lift that names
/// a line head more than one branch bans or lifts at its position goes before the other bans and lifts
/// there, so a ban and a lift of one line from two branches end banned; nothing else moves, so a branch's
/// own ban and lift of a line no other branch names there keep its order. the order is total: no input is
/// refused, and the keeper can always restate. branches go in the caller's order; members replay the
/// requests entry the keeper writes, so that order decides only which admin hears "refused"
pub fn restate_order(branches: &[Vec<(Pos, Vec<Request>)>]) -> Vec<Restated> {
    // per position and line head: the branches whose bans or lifts name it there
    let mut naming: BTreeMap<(Pos, [u8; 32]), BTreeSet<usize>> = BTreeMap::new();
    for (b, es) in branches.iter().enumerate() {
        for (pos, reqs) in es {
            for h in reqs.iter().flat_map(ban_heads) {
                naming.entry((*pos, *h)).or_default().insert(b);
            }
        }
    }
    let mut rows = Vec::new();
    for (b, es) in branches.iter().enumerate() {
        for (pos, reqs) in es {
            for (i, r) in reqs.iter().enumerate() {
                let moved = matches!(r.action, Action::LiftBan { .. })
                    && ban_heads(r).any(|h| naming.get(&(*pos, *h)).is_some_and(|s| s.len() > 1));
                rows.push((
                    (group(r), *pos, u8::from(!moved), b, i),
                    Restated {
                        branch: b,
                        pos: *pos,
                        index: i,
                    },
                ));
            }
        }
    }
    rows.sort_by_key(|(k, _)| *k);
    rows.into_iter().map(|(_, r)| r).collect()
}

/// the line heads a ban or lift names, none for other actions
fn ban_heads(r: &Request) -> impl Iterator<Item = &[u8; 32]> {
    match &r.action {
        Action::Ban { heads, .. } | Action::LiftBan { heads } => heads.as_slice(),
        _ => &[],
    }
    .iter()
}

/// what the chain at or below the base names for removal (8.2, Amendments 39 and 42), each ascending once
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Named {
    /// the line head of every line a ban named, lifted or not (Amendment 32)
    pub lines: Vec<[u8; 32]>,
    /// every key a removal named
    pub keys: Vec<PublicKey>,
    /// the signer of every leave
    pub leavers: Vec<Kid>,
}

/// the pending removals of a repair as the keeper derives them from the chain at the base (8.2, Amendment
/// 42): requests are every applied request at or below the base (a root-only rekey or a grow removes no one,
/// so no later rekey bounds them; lines already out cost nothing, repair_removals drops them). never from a queue (a new keeper holds none, 10.2) or the ban set alone: a ban lifted inside its
/// window before its rekey is in no ban set, yet its rekey still removes the line. the caller maps each to
/// the leaf its roster gives at the base and passes the leaves to KeeperTree::repair_removals, which leaves
/// aside a leaf a rekey on the base line already removed
pub fn named_at_base(requests: &[Request]) -> Named {
    let (mut lines, mut keys, mut leavers) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for r in requests {
        match &r.action {
            Action::Ban { heads, .. } => lines.extend(heads.iter().copied()),
            Action::Remove { keys: k } => keys.extend(k.iter().copied()),
            Action::Leave => {
                leavers.insert(r.signer);
            }
            _ => {}
        }
    }
    Named {
        lines: lines.into_iter().collect(),
        keys: keys.into_iter().collect(),
        leavers: leavers.into_iter().collect(),
    }
}

/// a restate's bans and lifts (FK-5, 9.2, Amendments 32, 43 and 44)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestatedBans {
    /// the ban set after the restated bans and lifts; named holds every line a restated ban named
    pub bans: Bans,
    /// the lifts refused (their admin is told, 7.2), in restate order
    pub refused: Vec<Restated>,
    /// the live keys whose leaves the repair shuts out, ascending: of every base line a pending or restated
    /// ban named, lifted or not, and the old key of every voided rollover
    pub shut_out: Vec<PublicKey>,
    /// the live keys that go to the removed set once the repair is stored, ascending: of every base line a
    /// pending or restated ban or a restated dispute named, lifted or not, and a restated dispute's removed
    /// keys; never a voided rollover's old key for the rollover alone
    pub removed: Vec<PublicKey>,
}

/// applies the bans and lifts of restated requests in restate order, checked against the ban set at the
/// base (base: the checkpoint's set, nothing named). pending: the lines named_at_base gives. rolled: the old
/// key of every rollover in a voided branch, restated as the removal of its old leaf. live: the live
/// key of a line the base held, member or out; None for a line the base never held (a newcomer of a voided
/// branch). a ban of such a line is applied to the set with the key it joined with as its line head
/// (Amendment 44): the repair shuts it out, and the door refuses its join sent again (door_check). a voided
/// rollover is restated as the removal of its old leaf and puts no key in the removed set; a ban of its
/// line does (Amendment 43), so a banned line's rollover sent again is refused and an innocent one taken
pub fn restate_bans(
    base: &Bans,
    pending: &[[u8; 32]],
    rolled: &[PublicKey],
    branches: &[Vec<(Pos, Vec<Request>)>],
    live: impl Fn(&[u8; 32]) -> Option<PublicKey>,
) -> RestatedBans {
    restate_with_disputes(base, pending, rolled, &[], branches, live)
}

/// restate_bans with the voided disputes (10.7, FK-5): each freezes its line again before any restated ban
/// or lift, so a void never unfreezes a copied phone. a lift of that line from a voided branch is then
/// refused, and a ban of it keeps kind 2. its removed keys go to the removed set and are shut out with the
/// live key of its line. disputes: the voided dispute entries, each verified again by the caller
/// (Dispute::verify) as a member would; one that fails is not restated
pub fn restate_with_disputes(
    base: &Bans,
    pending: &[[u8; 32]],
    rolled: &[PublicKey],
    disputes: &[Dispute],
    branches: &[Vec<(Pos, Vec<Request>)>],
    live: impl Fn(&[u8; 32]) -> Option<PublicKey>,
) -> RestatedBans {
    let mut bans = Bans {
        set: base.set.clone(),
        named: BTreeSet::new(),
    };
    for d in disputes {
        bans.freeze(&d.line);
    }
    let mut refused = Vec::new();
    for x in restate_order(branches) {
        let Some((_, rs)) = branches[x.branch].iter().find(|(p, _)| *p == x.pos) else {
            continue;
        };
        let r = &rs[x.index];
        if group(r) != 1 {
            continue;
        }
        if bans.apply(&r.action).is_err() {
            refused.push(x);
        }
    }
    let removed: BTreeSet<PublicKey> = pending
        .iter()
        .chain(bans.named.iter())
        .filter_map(&live)
        .chain(disputes.iter().flat_map(|d| d.removed.iter().copied()))
        .collect();
    let shut_out: BTreeSet<PublicKey> = removed.iter().chain(rolled).copied().collect();
    RestatedBans {
        bans,
        refused,
        shut_out: shut_out.into_iter().collect(),
        removed: removed.into_iter().collect(),
    }
}

/// the door's check against the ban record (10.2, 10.3, Amendment 44), for a public join and an ask to join
/// alike, and again at an approval: a join whose pseudonym key is a line head in the ban set (kind 1 or 2)
/// is refused (Value). a rollover is refused (Value) when its old key is a line head in the ban set or is
/// in the removed set (removed: the caller's lookup), so a banned line's voided rollover sent again stays
/// out and an innocent one is taken. a person banned in a public community can still join by hand with a
/// new key; this closes the automatic path
pub fn door_check(q: &door::Request, bans: &Bans, removed: impl Fn(&PublicKey) -> bool) -> Result<()> {
    let refused = match q {
        door::Request::Join(j) => bans.is_banned(&j.mc),
        door::Request::Rollover(r) => bans.is_banned(&r.old_mc) || removed(&r.old_mc),
    };
    if refused {
        return Err(Error::Value);
    }
    Ok(())
}

/// why a line's leaf is out of the tree, as the keeper's roster records it. only the first three put the
/// line's live key in the removed set (9.2 kind 4); a voided rollover's restate does not (Amendment 43)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafOut {
    /// the leaf is in the tree
    Member = 0,
    /// a removal or a leave (7.1 actions 6 and 9), or a dispute's removed keys (10.7)
    Removed = 1,
    /// a rekey for a ban shut the line out, the ban lifted or not (Amendments 11 and 32)
    Banned = 2,
    /// the restate of a voided rollover shut its old leaf out (8.2, FK-5, Amendment 43)
    RolledVoid = 3,
}

impl LeafOut {
    /// an unknown code is refused (Value): the door fails closed
    pub fn from_code(c: u32) -> Result<LeafOut> {
        Ok(match c {
            0 => LeafOut::Member,
            1 => LeafOut::Removed,
            2 => LeafOut::Banned,
            3 => LeafOut::RolledVoid,
            _ => return Err(Error::Value),
        })
    }

    /// the line's live key is in the removed set (9.2 kind 4)
    pub fn in_removed_set(self) -> bool {
        matches!(self, LeafOut::Removed | LeafOut::Banned)
    }
}

impl RestatedBans {
    /// the leaf of a base line whose live key is `live`, as this restate leaves it: shut out and in the
    /// removed set (a ban or a dispute), shut out alone (a voided rollover), or in the tree
    pub fn leaf_out(&self, live: &PublicKey) -> LeafOut {
        if self.removed.contains(live) {
            LeafOut::Banned
        } else if self.shut_out.contains(live) {
            LeafOut::RolledVoid
        } else {
            LeafOut::Member
        }
    }
}

/// the door's rollover check (10.3, Amendments 43 and 44): old Mc must be the live key of its line on the
/// resolved chain, the line not in the ban set (kind 1 or 2, by its line head) and the live key not in the
/// removed set. line: the line head the roster gives old Mc. live: the line's live key on the resolved chain;
/// a rollover applied only in a voided branch does not move it. out: why the line's leaf is out, if it is. a
/// voided rollover's old leaf, shut out by the restate alone, is live: its rollover sent again is taken. any
/// failure is Value
pub fn rollover_check(
    r: &door::Rollover,
    bans: &Bans,
    line: &PublicKey,
    live: &PublicKey,
    out: LeafOut,
) -> Result<()> {
    let refused =
        bans.is_banned(line) || bans.is_banned(&r.old_mc) || *live != r.old_mc || out.in_removed_set();
    if refused {
        return Err(Error::Value);
    }
    Ok(())
}

/// a post or request signer (10.7): refused (Value) when its line is frozen, from the entry after the
/// dispute on. line: the signer's line head, as the caller's roster gives it for the signing key. a kind 1
/// ban is not checked here: its rekey takes the line's keys
pub fn signer_check(bans: &Bans, line: &[u8; 32]) -> Result<()> {
    if bans.is_frozen(line) {
        return Err(Error::Value);
    }
    Ok(())
}
