//! the current object among several a relay serves: relays keep one dated more than D after their clock
//! beside the newest (5.6), so a reader gets several descriptors, heartbeats or running digests per stream
//! and picks by its own corrected clock. a held one is kept by the caller, not used, and replaces nothing
//! until the clock is within D of its time. the picks do not depend on the order they are given in

use crate::caps::CLOCK_AHEAD;
use crate::descriptor::Descriptor;
use crate::digest::{DIGEST_RUNNING, DigestHeader};
use crate::entry::types;
use crate::error::{Error, Result};
use crate::fork::{State, Store};
use crate::heartbeat::Heartbeat;
use crate::label::kid;
use crate::owner::Genesis;
use crate::sig::PublicKey;
use crate::term::TermStart;
use crate::types::Cid;
use alloc::vec::Vec;

/// what a pick found among the offered objects
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pick {
    /// the offered one that is now current, by its index in the list; none: the kept one (or nothing) stays
    pub index: Option<usize>,
    /// the kept one still counts
    pub kept: bool,
    /// offered ones more than D after the clock: valid as far as checked, kept, not used yet
    pub held: u32,
    /// offered ones that do not parse, are another community's, or are signed by no signer in force
    pub bad: u32,
}

fn limit(now: u64) -> u64 {
    now.saturating_add(CLOCK_AHEAD)
}

/// a descriptor's time as the clock hold reads it: the newest owner step or start header it carries (the
/// genesis has none of its own that counts), as relaycheck's Descriptor.Time
pub fn descriptor_time(d: &Descriptor) -> u64 {
    d.rotations
        .iter()
        .chain(&d.starts)
        .map(|e| e.header.prefix.time)
        .max()
        .unwrap_or(0)
}

/// more than D after the caller's corrected clock: kept, not judged, not taken
pub fn descriptor_held(d: &Descriptor, now: u64) -> bool {
    descriptor_time(d) > limit(now)
}

/// is_newer_than at the caller's clock: a held one is never newer (relaycheck NewerAt)
pub fn descriptor_newer_at(offered: &Descriptor, held: &Descriptor, now: u64) -> Result<()> {
    if descriptor_held(offered, now) {
        return Err(Error::NotNewer);
    }
    offered.is_newer_than(held)
}

/// the current descriptor: from the kept one (none: from nothing), the newest by the spec order (11.2)
/// among the offered ones not held, step by step, so a line is followed and the kept one stays on a tie or
/// an owner dispute. of two offered ones at one step, the higher order key wins, then the smaller bytes.
/// dispute: the lowest owner count where an offered one, not held, splits from the current one with a
/// transfer there (4.3)
pub fn current_descriptor(
    cid: &Cid,
    kept: Option<&Descriptor>,
    offered: &[&[u8]],
    now: u64,
) -> (Pick, Option<u16>) {
    let mut pick = Pick {
        kept: kept.is_some(),
        ..Pick::default()
    };
    let mut due: Vec<(usize, Descriptor)> = Vec::new();
    for (i, b) in offered.iter().enumerate() {
        match Descriptor::parse(b) {
            Ok(d) if d.cid == *cid => {
                if descriptor_held(&d, now) {
                    pick.held += 1;
                } else {
                    due.push((i, d));
                }
            }
            _ => pick.bad += 1,
        }
    }
    let mut cur: Option<usize> = None;
    loop {
        let base = cur.map(|c| &due[c].1).or(kept);
        let next = (0..due.len())
            .filter(|&j| base.is_none_or(|b| due[j].1.is_newer_than(b).is_ok()))
            .max_by(|&a, &b| {
                let (x, y) = (&due[a], &due[b]);
                x.1.order_key()
                    .cmp(&y.1.order_key())
                    .then_with(|| offered[y.0].cmp(offered[x.0]))
            });
        match next {
            Some(j) => cur = Some(j),
            None => break,
        }
    }
    let base = cur.map(|c| &due[c].1).or(kept);
    let dispute = base.and_then(|b| due.iter().filter_map(|(_, d)| b.owner_dispute(d)).min());
    pick.index = cur.map(|c| due[c].0);
    (pick, dispute)
}

/// who may sign a heartbeat under the start in force (11.1): its term key, its keeper admin key and the
/// voters in the set after it; a heartbeat under another start is ignored (TK-8)
pub struct BeatSigners {
    pub genesis: Genesis,
    pub rotations: u16,
    pub term: u32,
    pub keys: Vec<PublicKey>,
}

fn genesis_of(s: &Store, st: &State) -> Result<Genesis> {
    let g = s.copies(&st.genesis).first().ok_or(Error::NotHeld)?;
    Genesis::parse(&g.body)
}

impl BeatSigners {
    /// from a resolved state: none while no start is in force (no term yet, or the newest term disputed)
    pub fn of(s: &Store, st: &State) -> Result<BeatSigners> {
        let (Some(id), Some(tk), Some(admin)) = (st.term_start, st.term_key, st.keeper_admin) else {
            return Err(Error::NotHeld);
        };
        let at = s.copies(&id).first().ok_or(Error::NotHeld)?.pos();
        let mut keys = Vec::with_capacity(2 + st.voters.len());
        keys.push(tk);
        keys.push(admin);
        keys.extend(st.voters.iter().copied());
        Ok(BeatSigners {
            genesis: genesis_of(s, st)?,
            rotations: at.rotations,
            term: at.term,
            keys,
        })
    }

    /// a heartbeat of this community under the start in force, signed by one of its signers
    pub fn check(&self, cid: &Cid, b: &[u8]) -> Result<Heartbeat> {
        let h = Heartbeat::parse(b)?;
        if h.cid != *cid {
            return Err(Error::Cid);
        }
        if h.head.pos.rotations != self.rotations || h.head.pos.term != self.term {
            return Err(Error::TermStart);
        }
        let key = self
            .keys
            .iter()
            .find(|k| kid(&k[..]) == h.signer)
            .ok_or(Error::Signer)?;
        h.verify(key)?;
        Ok(h)
    }
}

/// the newest heartbeat not held (5.6, 11.1). the kept one counts when it still checks; an offered one
/// replaces it only when later. of offered ones at one time the smaller bytes win
pub fn newest_heartbeat(
    cid: &Cid,
    signers: &BeatSigners,
    kept: Option<&[u8]>,
    offered: &[&[u8]],
    now: u64,
) -> (Pick, Option<u64>) {
    let kept = kept.and_then(|b| signers.check(cid, b).ok());
    let mut pick = Pick {
        kept: kept.is_some(),
        ..Pick::default()
    };
    let g = &signers.genesis;
    let mut best: Option<(usize, Heartbeat)> = None;
    for (i, b) in offered.iter().enumerate() {
        let Ok(h) = signers.check(cid, b) else {
            pick.bad += 1;
            continue;
        };
        if h.held(g, now) {
            pick.held += 1;
            continue;
        }
        let better = best
            .as_ref()
            .is_none_or(|(j, x)| h.time > x.time || h.time == x.time && offered[i] < offered[*j]);
        if better {
            best = Some((i, h));
        }
    }
    match best {
        Some((i, h)) if h.replaces(kept.as_ref(), g, now) => {
            pick.index = Some(i);
            (pick, Some(h.time))
        }
        _ => {
            let t = kept.map(|k| k.time);
            (pick, t)
        }
    }
}

/// the term keys of every start on the resolved chain, by (rotations, term), and the genesis
pub struct DigestSigners {
    pub genesis: Genesis,
    pub keys: Vec<(u16, u32, PublicKey)>,
}

impl DigestSigners {
    pub fn of(s: &Store, st: &State) -> Result<DigestSigners> {
        let mut keys = Vec::new();
        for id in &st.path {
            let e = s.copies(id).first().ok_or(Error::NotHeld)?;
            if e.etype() == types::TERM_START {
                let p = e.pos();
                keys.push((p.rotations, p.term, TermStart::parse(&e.body)?.term_key));
            }
        }
        Ok(DigestSigners {
            genesis: genesis_of(s, st)?,
            keys,
        })
    }

    /// a running digest header of this community, signed by the term key of the start at its (rotations,
    /// term); a daily one is refused here (Value)
    pub fn check(&self, cid: &Cid, b: &[u8]) -> Result<DigestHeader> {
        let d = DigestHeader::parse(b)?;
        if d.cid != *cid {
            return Err(Error::Cid);
        }
        if d.dtype != DIGEST_RUNNING {
            return Err(Error::Value);
        }
        let key = self
            .keys
            .iter()
            .find(|(r, t, _)| *r == d.rotations && *t == d.term)
            .ok_or(Error::Signer)?;
        d.verify(&key.2)?;
        Ok(d)
    }
}

/// the current running digest (9.1, 5.6): the latest window end not held, where with history off the
/// start of the end ER's period counts for the hold too. the kept one counts when it still checks; an
/// offered one replaces it only when its window ends later. of offered ones with one end the smaller bytes
/// win
pub fn newest_digest(
    cid: &Cid,
    signers: &DigestSigners,
    kept: Option<&[u8]>,
    offered: &[&[u8]],
    now: u64,
) -> (Pick, Option<u64>) {
    let kept = kept.and_then(|b| signers.check(cid, b).ok());
    let mut pick = Pick {
        kept: kept.is_some(),
        ..Pick::default()
    };
    let g = &signers.genesis;
    let mut best: Option<(usize, DigestHeader)> = None;
    for (i, b) in offered.iter().enumerate() {
        let Ok(d) = signers.check(cid, b) else {
            pick.bad += 1;
            continue;
        };
        if d.held(g, now) {
            pick.held += 1;
            continue;
        }
        let better = best.as_ref().is_none_or(|(j, x)| {
            d.end_time > x.end_time || d.end_time == x.end_time && offered[i] < offered[*j]
        });
        if better {
            best = Some((i, d));
        }
    }
    match best {
        Some((i, d)) if d.replaces(kept.as_ref(), g, now) == Ok(true) => {
            pick.index = Some(i);
            (pick, Some(d.end_time))
        }
        _ => {
            let t = kept.map(|k| k.end_time);
            (pick, t)
        }
    }
}
