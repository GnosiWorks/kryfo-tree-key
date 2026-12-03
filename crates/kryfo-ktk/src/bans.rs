//! the ban set (7.1, 9.2) as bans and lifts change it, the lines the next rekey shuts out, and the order of
//! requests restated after a repair (FK-5).

use crate::caps::STATE_BLOB;
use crate::codec::{Put, Reader, check_sorted};
use crate::error::{Error, Result};
use crate::request::{Action, Request};
use crate::sets::{SetKind, set_root};
use crate::types::{Cid, Id, Pos};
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

    pub fn is_banned(&self, head: &[u8; 32]) -> bool {
        self.set.contains_key(head)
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
