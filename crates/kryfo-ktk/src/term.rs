//! term start, vote, hand-off and keeper lost report (6), and the FK-0 checks a member and a relay
//! both run.

use crate::caps;
use crate::codec::{Put, Reader};
use crate::entry::{self, Entry, Prefix, Trailer, Trigger, types};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Id, Kid};
use alloc::vec::Vec;

pub const QUORUM_BODY_LEN: usize = 98;
pub const VOTE_LEN: usize = 208;
pub const LOST_REPORT_LEN: usize = 119;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Reason {
    Owner = 0,
    Silence = 1,
    ForkEvidence = 2,
    KeeperLost = 3,
    HandOff = 4,
}

impl Reason {
    fn from_u8(x: u8) -> Result<Reason> {
        Ok(match x {
            0 => Reason::Owner,
            1 => Reason::Silence,
            2 => Reason::ForkEvidence,
            3 => Reason::KeeperLost,
            4 => Reason::HandOff,
            _ => return Err(Error::Value),
        })
    }
}

/// the fields an owner start names and a quorum start inherits (6.1, FK-0)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerFields {
    pub pinned_rotation: Id,
    pub silence_minutes: u16,
    pub step_minutes: u16,
    pub vote_wait_seconds: u16,
    pub voters: Vec<PublicKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermStart {
    pub reason: Reason,
    pub keeper_admin: PublicKey,
    pub term_key: PublicKey,
    pub relay_write_key: [u8; 32],
    /// present on an owner start, absent on a quorum start
    pub owner: Option<OwnerFields>,
}

impl TermStart {
    pub fn is_owner(&self) -> bool {
        self.owner.is_some()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.put_u8(if self.owner.is_some() { 1 } else { 2 });
        v.put_u8(self.reason as u8);
        v.put(&self.keeper_admin);
        v.put(&self.term_key);
        v.put(&self.relay_write_key);
        if let Some(o) = &self.owner {
            v.put(&o.pinned_rotation);
            v.put_u16(o.silence_minutes);
            v.put_u16(o.step_minutes);
            v.put_u16(o.vote_wait_seconds);
            v.put_u8(o.voters.len() as u8);
            for k in &o.voters {
                v.put(k);
            }
        }
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let kind = r.u8()?;
        let reason = Reason::from_u8(r.u8()?)?;
        let keeper_admin = r.array()?;
        let term_key = r.array()?;
        let relay_write_key = r.array()?;
        sig::check_key(&keeper_admin)?;
        sig::check_key(&term_key)?;
        let owner = match kind {
            1 => {
                if reason != Reason::Owner {
                    return Err(Error::Value);
                }
                let pinned_rotation = r.array()?;
                let silence_minutes = r.u16()?;
                if !(60..=4320).contains(&silence_minutes) {
                    return Err(Error::Value);
                }
                let step_minutes = r.u16()?;
                let vote_wait_seconds = r.u16()?;
                let n = r.u8()? as usize;
                if n > caps::VOTERS {
                    return Err(Error::Cap);
                }
                let mut voters: Vec<PublicKey> = Vec::with_capacity(n);
                for _ in 0..n {
                    let k: PublicKey = r.array()?;
                    sig::check_key(&k)?;
                    if k == keeper_admin || voters.contains(&k) {
                        return Err(Error::Value);
                    }
                    voters.push(k);
                }
                Some(OwnerFields {
                    pinned_rotation,
                    silence_minutes,
                    step_minutes,
                    vote_wait_seconds,
                    voters,
                })
            }
            2 => {
                if reason == Reason::Owner {
                    return Err(Error::Value);
                }
                None
            }
            _ => return Err(Error::Value),
        };
        r.finish()?;
        Ok(TermStart {
            reason,
            keeper_admin,
            term_key,
            relay_write_key,
            owner,
        })
    }
}

/// the bytes a vote signs after its label (6.4 bytes 1 to 135)
pub fn vote_fields(
    cid: &Cid,
    rotations: u16,
    term: u32,
    candidate: &PublicKey,
    term_key: &PublicKey,
    base: &Id,
    reason: Reason,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(135);
    v.put(cid);
    v.put_u16(rotations);
    v.put_u32(term);
    v.put(candidate);
    v.put(term_key);
    v.put(base);
    v.put_u8(reason as u8);
    v
}

/// the vote fields a quorum start stands for
pub fn vote_fields_of(start: &Entry, ts: &TermStart) -> Vec<u8> {
    let p = &start.header.prefix;
    vote_fields(
        &p.cid,
        p.pos.rotations,
        p.pos.term,
        &ts.keeper_admin,
        &ts.term_key,
        &p.prev,
        ts.reason,
    )
}

/// a standalone vote (6.4), 208 B
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub fields: Vec<u8>,
    pub voter: Kid,
    pub sig: Sig,
}

impl Vote {
    pub fn sign(voter: &Keypair, fields: Vec<u8>) -> Vote {
        let sig = voter.sign("vote", &fields);
        Vote {
            fields,
            voter: voter.kid(),
            sig,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(VOTE_LEN);
        v.put_u8(1);
        v.put(&self.fields);
        v.put(&self.voter);
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Vote> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let fields = r.bytes(135)?.to_vec();
        Reason::from_u8(fields[134])?;
        let v = Vote {
            fields,
            voter: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(v)
    }

    pub fn verify(&self, voter: &PublicKey) -> Result<()> {
        if kid(voter) != self.voter {
            return Err(Error::Signer);
        }
        sig::verify(voter, "vote", &self.fields, &self.sig)
    }

    pub fn cid(&self) -> &[u8] {
        &self.fields[..32]
    }

    pub fn rotations(&self) -> u16 {
        u16::from_be_bytes([self.fields[32], self.fields[33]])
    }

    pub fn term(&self) -> u32 {
        u32::from_be_bytes([self.fields[34], self.fields[35], self.fields[36], self.fields[37]])
    }
}

/// what a hand-off signs: cid, rotations, old term, base, candidate admin key, new term key (6.5)
pub fn hand_off_fields(
    cid: &Cid,
    rotations: u16,
    old_term: u32,
    base: &Id,
    candidate: &PublicKey,
    term_key: &PublicKey,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(134);
    v.put(cid);
    v.put_u16(rotations);
    v.put_u32(old_term);
    v.put(base);
    v.put(candidate);
    v.put(term_key);
    v
}

/// a standalone keeper lost report (6.6), 119 B
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostReport {
    pub cid: Cid,
    pub rotations: u16,
    pub term: u32,
    pub time: u64,
    pub signer: Kid,
    pub sig: Sig,
}

impl LostReport {
    pub fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(54);
        v.put(&self.cid);
        v.put_u16(self.rotations);
        v.put_u32(self.term);
        v.put_u64(self.time);
        v.put(&self.signer);
        v
    }

    pub fn sign(signer: &Keypair, cid: Cid, rotations: u16, term: u32, time: u64) -> LostReport {
        let mut l = LostReport {
            cid,
            rotations,
            term,
            time,
            signer: signer.kid(),
            sig: [0u8; 64],
        };
        l.sig = signer.sign("keeper lost", &l.fields());
        l
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(LOST_REPORT_LEN);
        v.put_u8(1);
        v.put(&self.fields());
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<LostReport> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let l = LostReport {
            cid: r.array()?,
            rotations: r.u16()?,
            term: r.u32()?,
            time: r.u64()?,
            signer: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(l)
    }
}

/// what an owner start needs from the chain to be checked
pub struct OwnerContext<'a> {
    pub cid: &'a Cid,
    /// the owner key of the start's rotation count
    pub owner_key: &'a PublicKey,
    /// the term of the base entry; none where the base is not held (a descriptor)
    pub base_term: Option<u32>,
    /// is the pinned rotation id a held, valid version of the start's rotation (or the genesis)
    pub pinned_ok: &'a dyn Fn(&Id) -> bool,
}

/// the parent a quorum start is checked against: the start of its base's term (FK-0)
pub struct Parent<'a> {
    pub cid: &'a Cid,
    pub rotations: u16,
    pub term: u32,
    pub term_key: &'a PublicKey,
    pub keeper_admin: &'a PublicKey,
    /// the voter list of the owner start the chain of quorum starts comes from
    pub list: &'a [PublicKey],
    /// indices into `list` still in the voter set in force
    pub in_set: &'a [usize],
    /// the owner key of the start's rotation count, for a keeper lost report the owner signed; the caller
    /// applies the void position of the next rotation to such a report (OW-3)
    pub owner_key: &'a PublicKey,
}

fn check_common(e: &Entry, cid: &Cid) -> Result<TermStart> {
    let p = &e.header.prefix;
    if p.etype != types::TERM_START || p.pos.seq != 0 || p.pos.term == 0 {
        return Err(Error::Position);
    }
    if p.cid != *cid {
        return Err(Error::Cid);
    }
    if p.flags != 0 || e.trailer.cosig.is_some() {
        return Err(Error::Unsupported);
    }
    // a pin rides only on a transfer
    if e.trailer.pin.is_some() {
        return Err(Error::Trailer);
    }
    TermStart::parse(&e.body)
}

/// an owner start: newest owner key of its rotation count, term at most 1,000 above the base's,
/// a held pinned rotation, no trailer
pub fn check_owner_start(e: &Entry, ctx: &OwnerContext) -> Result<TermStart> {
    let ts = check_common(e, ctx.cid)?;
    let o = ts.owner.as_ref().ok_or(Error::TermStart)?;
    let term = e.pos().term;
    if let Some(b) = ctx.base_term
        && (term <= b || term - b > caps::MAX_TERM_JUMP)
    {
        return Err(Error::TermStart);
    }
    if !(ctx.pinned_ok)(&o.pinned_rotation) {
        return Err(Error::Predecessor);
    }
    if !e.trailer.is_empty() {
        return Err(Error::Trailer);
    }
    e.verify_sig(ctx.owner_key)?;
    Ok(ts)
}

/// a quorum start against its parent: term exactly one above, the same rotations, a candidate in the
/// set, a strict majority of valid votes, and the trigger proof reasons 3 and 4 need
pub fn check_quorum_start(e: &Entry, parent: &Parent) -> Result<TermStart> {
    let ts = check_common(e, parent.cid)?;
    if ts.is_owner() {
        return Err(Error::TermStart);
    }
    let p = &e.header.prefix;
    if p.pos.rotations != parent.rotations
        || p.pos.term != parent.term.wrapping_add(1)
        || parent.term == u32::MAX
    {
        return Err(Error::TermStart);
    }
    if !parent
        .in_set
        .iter()
        .any(|&i| parent.list.get(i) == Some(&ts.keeper_admin))
    {
        return Err(Error::TermStart);
    }
    e.verify_sig(&ts.keeper_admin)?;
    let fields = vote_fields_of(e, &ts);
    let mut good = 0usize;
    for (i, s) in &e.trailer.votes {
        let i = *i as usize;
        let Some(voter) = parent.list.get(i) else {
            return Err(Error::Votes);
        };
        if !parent.in_set.contains(&i) {
            return Err(Error::Votes);
        }
        sig::verify(voter, "vote", &fields, s).map_err(|_| Error::Votes)?;
        good += 1;
    }
    if good * 2 <= parent.in_set.len() {
        return Err(Error::Votes);
    }
    match (ts.reason, &e.trailer.trigger) {
        (Reason::Silence | Reason::ForkEvidence, None) => {}
        (Reason::HandOff, Some(Trigger::HandOff { sig })) => {
            let m = hand_off_fields(
                &p.cid,
                p.pos.rotations,
                parent.term,
                &p.prev,
                &ts.keeper_admin,
                &ts.term_key,
            );
            sig::verify(parent.term_key, "hand-off", &m, sig).map_err(|_| Error::Trigger)?;
        }
        (Reason::KeeperLost, Some(Trigger::LostReport { signer, time, sig })) => {
            let key = if *signer == kid(parent.owner_key) {
                parent.owner_key
            } else if *signer == kid(parent.keeper_admin) {
                parent.keeper_admin
            } else {
                return Err(Error::Trigger);
            };
            let l = LostReport {
                cid: p.cid,
                rotations: p.pos.rotations,
                term: parent.term,
                time: *time,
                signer: *signer,
                sig: *sig,
            };
            sig::verify(key, "keeper lost", &l.fields(), sig).map_err(|_| Error::Trigger)?;
        }
        _ => return Err(Error::Trigger),
    }
    Ok(ts)
}

/// the voter set in force after a start: an owner start's own list, a quorum start's parent set minus
/// its candidate; an index outside the list is not in any set
pub fn set_after(list: &[PublicKey], in_set: &[usize], ts: &TermStart) -> Vec<usize> {
    match &ts.owner {
        Some(o) => (0..o.voters.len()).collect(),
        None => in_set
            .iter()
            .copied()
            .filter(|&i| list.get(i).is_some_and(|k| *k != ts.keeper_admin))
            .collect(),
    }
}

/// fields of a term start header the builders need
pub struct StartHeader {
    pub cid: Cid,
    pub rotations: u16,
    pub term: u32,
    pub base: Id,
    pub time: u64,
    pub epoch: Id,
    pub period: u32,
}

fn start_prefix(h: &StartHeader, signer: &PublicKey) -> Prefix {
    Prefix {
        etype: types::TERM_START,
        flags: 0,
        cid: h.cid,
        pos: crate::types::Pos::new(h.rotations, h.term, 0),
        prev: h.base,
        time: h.time,
        epoch: h.epoch,
        period: h.period,
        signer: kid(signer),
    }
}

/// builds an owner start signed by the newest owner key
pub fn build_owner_start(h: &StartHeader, ts: &TermStart, owner: &Keypair) -> Entry {
    entry::build(
        start_prefix(h, &owner.public()),
        ts.encode(),
        owner,
        Trailer::default(),
    )
}

/// builds a quorum start signed by its candidate; the trailer carries the votes and any trigger proof
pub fn build_quorum_start(h: &StartHeader, ts: &TermStart, candidate: &Keypair, trailer: Trailer) -> Entry {
    entry::build(
        start_prefix(h, &candidate.public()),
        ts.encode(),
        candidate,
        trailer,
    )
}
