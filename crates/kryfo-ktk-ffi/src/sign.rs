//! signatures a device makes outside the keeper loop: admin requests, rollovers, and the takeover objects
//! (term key, vote, hand-off, keeper lost report, owner and quorum starts). none of them stamps a keeper
//! period, so none takes a floor. the once-only ones (a vote per term, a start per term, a hand-off per
//! base) are the app's to keep once: it looks for the object in ktk_out at that slot before it calls, and
//! sends the stored bytes again instead of signing twice

use ktk::Error;
use ktk::door::{self, Request as DoorRequest, Rollover};
use ktk::entry::{Entry, Trailer, Trigger, types};
use ktk::fork::{self, State, Store};
use ktk::label;
use ktk::request::{Action, Request};
use ktk::sig::{Keypair, PublicKey, check_key};
use ktk::term::{self, LostReport, OwnerFields, Reason, StartHeader, TermStart, Vote};
use ktk::xwing;
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE, rand};

fn seed(r: &mut Reader) -> Result<Zeroizing<[u8; 32]>, Code> {
    Ok(Zeroizing::new(r.array()?))
}

/// in: cid, signer seed (the acting admin's key, or the member's pseudonym for a leave), made at (head pos,
/// head id), time u64, action code u32, action body (7.1). out: request, request id (16, drawn here)
pub(crate) fn request_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let s = seed(&mut r)?;
    let made_at = head_of(&mut r)?;
    let time = r.u64()?;
    let code = r.u8()?;
    let action = Action::parse(code, r.bytes()?)?;
    r.end()?;
    let id = rand::bytes::<16>()?;
    let q = Request::sign(&Keypair::from_seed(&s), cid, made_at, time, *id, action);
    let b = q.encode();
    // what is handed out parses under the same caps as what a keeper takes
    Request::parse(&b)?;
    let mut w = Writer::default();
    w.bytes(&b).bytes(&*id);
    Ok(w.done())
}

/// in: cid, old pseudonym seed, rollover seed RK, new mention commitment, last head (pos, id), time u64.
/// out: request, request hash, new pseudonym seed, new rollover seed, x-wing seed, reply secret
pub(crate) fn rollover_request(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let old = seed(&mut r)?;
    let rk = seed(&mut r)?;
    let new_mention_commitment = r.array()?;
    let last_head = head_of(&mut r)?;
    let time = r.u64()?;
    r.end()?;
    let mc = rand::bytes::<32>()?;
    let rk2 = rand::bytes::<32>()?;
    let xw = rand::bytes::<32>()?;
    let reply = rand::bytes::<32>()?;
    let nonce = rand::bytes::<16>()?;
    let q = Rollover {
        cid,
        old_mc: [0; 32],
        rk: [0; 32],
        new_mc: [0; 32],
        new_rollover_commitment: door::rollover_commitment(&Keypair::from_seed(&rk2).public()),
        new_mention_commitment,
        xwing_public: xwing::public_key(&xw)?,
        reply_secret: reply.clone(),
        last_head,
        time,
        nonce: *nonce,
        sigs: [[0; 64]; 3],
    }
    .sign(
        &Keypair::from_seed(&old),
        &Keypair::from_seed(&rk),
        &Keypair::from_seed(&mc),
    );
    let req = DoorRequest::Rollover(q);
    let b = req.encode();
    DoorRequest::parse(&b)?.verify()?;
    let mut w = Writer::default();
    w.bytes(&b)
        .bytes(&door::request_hash(&b))
        .bytes(&*mc)
        .bytes(&*rk2)
        .bytes(&*xw)
        .bytes(&*reply);
    Ok(w.done())
}

/// in: nothing. out: term key seed, term key. made on the device that will hold the term and never sent
/// anywhere (AO-3): the public key goes into a proposal or to the owner for an owner start
pub(crate) fn term_key_new(inp: &[u8]) -> Result<Out, Code> {
    Reader::new(inp).end()?;
    let s = rand::bytes::<32>()?;
    let k = Keypair::from_seed(&s);
    let mut w = Writer::default();
    w.bytes(&*s).bytes(&k.public());
    Ok(w.done())
}

/// the store and its resolved state; a store with no state, or a frozen one, takes no takeover object
fn resolved(r: &mut Reader, cid: &[u8; 32]) -> Result<(Store, State), Code> {
    let blob = r.bytes()?;
    let now = r.u64()?;
    let s = Store::from_bytes(blob, cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if st.frozen {
        return Err(VALUE);
    }
    Ok((s, st))
}

fn held(s: &Store, id: &[u8; 32]) -> Result<Entry, Code> {
    s.copies(id).first().cloned().ok_or(Error::NotHeld.into())
}

/// the newest owner start on the resolved path: its voter list is the one votes index (6.1, FK-0)
fn parent_owner_start(s: &Store, st: &State) -> Result<(Entry, TermStart), Code> {
    for id in st.path.iter().rev() {
        let e = held(s, id)?;
        if e.etype() == types::TERM_START {
            let ts = TermStart::parse(&e.body)?;
            if ts.is_owner() {
                return Ok((e, ts));
            }
        }
    }
    Err(Error::TermStart.into())
}

fn reason(x: u32) -> Result<Reason, Code> {
    match x {
        1 => Ok(Reason::Silence),
        2 => Ok(Reason::ForkEvidence),
        3 => Ok(Reason::KeeperLost),
        4 => Ok(Reason::HandOff),
        _ => Err(VALUE),
    }
}

/// the base a proposal names must be the resolved head (TK-5), so a vote is never spent on a base the
/// candidate did not propose (18 otherwise); with fork evidence in the newest term the head must sit below
/// the fork (6)
fn base_head(st: &State, base: &[u8; 32]) -> Result<ktk::types::Head, Code> {
    let h = st.head;
    if &h.id != base {
        return Err(Error::Prev.into());
    }
    if st.fork_at.is_some_and(|f| h.pos.seq >= f) {
        return Err(VALUE);
    }
    Ok(h)
}

/// the voter set of the term after the head: the start in force's set, as the state view gives it
fn in_set(st: &State, k: &PublicKey) -> bool {
    st.voters.contains(k)
}

/// in: cid, store blob, now u64, voter seed, candidate admin key, new term key, base id (the proposal's),
/// reason u32 (1 silence, 2 fork evidence, 3 keeper lost, 4 hand-off). The base must be the head of the
/// resolved state (TK-5: insert what the candidate's base rests on first; 18 otherwise), the term the head's
/// plus one at the head's rotations. The voter and the candidate must be in the voter set in force (6.2).
/// out: vote (208 B). One vote per term (TK-4): the app keeps it at (cid, term) and never calls twice
pub(crate) fn vote_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let (_, st) = resolved(&mut r, &cid)?;
    let voter = Keypair::from_seed(&*seed(&mut r)?);
    let candidate: PublicKey = r.array()?;
    let term_key: PublicKey = r.array()?;
    let base: [u8; 32] = r.array()?;
    let why = reason(r.u32()?)?;
    r.end()?;
    check_key(&candidate)?;
    check_key(&term_key)?;
    if !in_set(&st, &voter.public()) || !in_set(&st, &candidate) {
        return Err(Error::Signer.into());
    }
    let h = base_head(&st, &base)?;
    let next = h.pos.term.checked_add(1).ok_or(VALUE)?;
    let f = term::vote_fields(&cid, h.pos.rotations, next, &candidate, &term_key, &h.id, why);
    Ok(Zeroizing::new(Vote::sign(&voter, f).encode()))
}

/// in: cid, store blob, now u64, term key seed (the term in force's), candidate admin key, new term key, base
/// id. The base must be the resolved head (18 otherwise), the old term its term. out: hand-off signature (64 B; the trailer value
/// is kind 1 then these bytes, 6.5)
pub(crate) fn hand_off_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let (_, st) = resolved(&mut r, &cid)?;
    let tk = Keypair::from_seed(&*seed(&mut r)?);
    let candidate: PublicKey = r.array()?;
    let term_key: PublicKey = r.array()?;
    let base: [u8; 32] = r.array()?;
    r.end()?;
    check_key(&candidate)?;
    check_key(&term_key)?;
    if st.term_key != Some(tk.public()) || !in_set(&st, &candidate) {
        return Err(Error::Signer.into());
    }
    let h = base_head(&st, &base)?;
    let f = term::hand_off_fields(&cid, h.pos.rotations, h.pos.term, &h.id, &candidate, &term_key);
    Ok(Zeroizing::new(tk.sign("hand-off", &f).to_vec()))
}

/// in: cid, store blob, now u64, signer seed (the owner key of the head's rotations, or the keeper admin key
/// of the term in force), time u64. Reports the head's (rotations, term). out: keeper lost report (119 B)
pub(crate) fn lost_report_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let (_, st) = resolved(&mut r, &cid)?;
    let k = Keypair::from_seed(&*seed(&mut r)?);
    let time = r.u64()?;
    r.end()?;
    let h = st.head.pos;
    let owner = st.owners.keys.get(usize::from(h.rotations));
    if st.keeper_admin != Some(k.public()) && owner != Some(&k.public()) {
        return Err(Error::Signer.into());
    }
    Ok(Zeroizing::new(
        LostReport::sign(&k, cid, h.rotations, h.term, time).encode(),
    ))
}

/// the header fields of a start on the resolved head: time stamped as 5.6 says, period the base's
fn start_header(s: &Store, st: &State, cid: [u8; 32], term: u32, time: u64) -> Result<StartHeader, Code> {
    let g = ktk::owner::Genesis::parse(&held(s, &st.genesis)?.body)?;
    let base = held(s, &st.head.id)?;
    // the clock moved up to the base's period, stamped with its own period (4.1): never the base's period on
    // a later time
    let time = g.start_time(time, base.header.prefix.period);
    let period = g.period_of(time);
    Ok(StartHeader {
        cid,
        rotations: st.head.pos.rotations,
        term,
        base: st.head.id,
        time,
        epoch: st.epoch,
        period,
    })
}

/// a start is handed out only when the store takes it and it moves the state to its term
fn takes(mut s: Store, st: &State, e: &Entry, now: u64) -> Result<(), Code> {
    s.insert_checked(&e.encode(), st)?;
    let after = fork::resolve(&s, now).ok_or(Error::TermStart)?;
    if after.head.id != e.id() || after.term_start != Some(e.id()) {
        return Err(Error::TermStart.into());
    }
    Ok(())
}

/// in: cid, store blob, now u64, owner seed (O(r), r the newest owner count), keeper admin key, term key,
/// relay write key, pinned step? (the step's entry id at r; empty when the line holds one version there),
/// silence minutes u32, step minutes u32, vote wait seconds u32, voters (32 B each). The base is the
/// resolved head, the term one above its term, the time now (5.6 stamps it with history off). out: owner
/// start (wire). One start per term: the app keeps it at (cid, term)
pub(crate) fn term_start_owner(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let o = Keypair::from_seed(&*seed(&mut r)?);
    let keeper_admin = r.array()?;
    let term_key = r.array()?;
    let relay_write_key = r.array()?;
    let pinned = r.bytes()?;
    let silence = r.u16()?;
    let step = r.u16()?;
    let wait = r.u16()?;
    let voters = r.arrays::<32>(ktk::caps::VOTERS)?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if st.frozen {
        return Err(VALUE);
    }
    let n = st.owners.newest;
    if st.owners.keys.get(usize::from(n)) != Some(&o.public()) {
        return Err(Error::Signer.into());
    }
    let versions = st.owners.versions.get(usize::from(n)).ok_or(Error::NotHeld)?;
    let pinned_rotation = match pinned {
        [] if versions.len() == 1 => versions[0],
        [] => return Err(Error::NotHeld.into()),
        p => {
            let id: [u8; 32] = p.try_into().map_err(|_| crate::FRAMING)?;
            if !versions.contains(&id) {
                return Err(Error::NotHeld.into());
            }
            id
        }
    };
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin,
        term_key,
        relay_write_key,
        owner: Some(OwnerFields {
            pinned_rotation,
            silence_minutes: silence,
            step_minutes: step,
            vote_wait_seconds: wait,
            voters,
        }),
    };
    // the body's own rules (keys, voters, timeout range) before anything is signed
    TermStart::parse(&ts.encode())?;
    let term = st.head.pos.term.checked_add(1).ok_or(VALUE)?;
    let mut h = start_header(&s, &st, cid, term, now)?;
    h.rotations = n;
    let e = term::build_owner_start(&h, &ts, &o);
    takes(s, &st, &e, now)?;
    Ok(Zeroizing::new(e.encode()))
}

/// in: cid, store blob, now u64, candidate admin seed, term key seed (from ktk_term_key_new, the one the
/// votes name), relay write key, reason u32 (1 to 4), list of votes (208 B each), trigger kind u32 (0 none, 1
/// hand-off, 2 keeper lost report), trigger bytes (the 64 B hand-off signature, or the 119 B report). Every
/// vote is checked against this start and indexed into the parent owner start's list; the start is handed out
/// only when the store takes it (FK-0). out: quorum start (wire). One start per term: the app keeps it
pub(crate) fn term_start_quorum(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let cand = Keypair::from_seed(&*seed(&mut r)?);
    let tk = Keypair::from_seed(&*seed(&mut r)?);
    let relay_write_key = r.array()?;
    let why = reason(r.u32()?)?;
    let votes = r.list(ktk::caps::VOTERS)?;
    let tkind = r.u32()?;
    let tbytes = r.bytes()?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if st.frozen {
        return Err(VALUE);
    }
    let (_, parent) = parent_owner_start(&s, &st)?;
    let list = parent
        .owner
        .as_ref()
        .map(|o| o.voters.clone())
        .unwrap_or_default();
    let term = st.head.pos.term.checked_add(1).ok_or(VALUE)?;
    let h = start_header(&s, &st, cid, term, now)?;
    let want = term::vote_fields(
        &cid,
        h.rotations,
        term,
        &cand.public(),
        &tk.public(),
        &h.base,
        why,
    );
    let mut picked: Vec<(u8, [u8; 64])> = Vec::with_capacity(votes.len());
    for b in votes {
        let v = Vote::parse(b)?;
        if v.fields != want {
            return Err(Error::Votes.into());
        }
        let i = list
            .iter()
            .position(|k| label::kid(k) == v.voter)
            .ok_or(Error::Votes)?;
        v.verify(&list[i])?;
        if picked.iter().any(|(j, _)| usize::from(*j) == i) {
            return Err(Error::Votes.into());
        }
        picked.push((i as u8, v.sig));
    }
    picked.sort_by_key(|x| x.0);
    let trigger = match tkind {
        0 => None,
        1 => Some(Trigger::HandOff {
            sig: tbytes.try_into().map_err(|_| crate::FRAMING)?,
        }),
        2 => {
            let l = LostReport::parse(tbytes)?;
            if l.cid != cid || l.rotations != h.rotations || l.term != st.head.pos.term {
                return Err(Error::Trigger.into());
            }
            Some(Trigger::LostReport {
                signer: l.signer,
                time: l.time,
                sig: l.sig,
            })
        }
        _ => return Err(VALUE),
    };
    let ts = TermStart {
        reason: why,
        keeper_admin: cand.public(),
        term_key: tk.public(),
        relay_write_key,
        owner: None,
    };
    let tr = Trailer {
        votes: picked,
        trigger,
        ..Trailer::default()
    };
    let e = term::build_quorum_start(&h, &ts, &cand, tr);
    takes(s, &st, &e, now)?;
    Ok(Zeroizing::new(e.encode()))
}
