//! the sealed entries the keeper writes besides checkpoints: requests (7.2), continuity (10.3) and dispute
//! (10.7). the plaintext is checked by its type's rules before anything is signed, the position against the
//! keeper's own store, the period against the stored floor and the clock rules (5.6)

use std::collections::{BTreeMap, BTreeSet};

use ktk::bans::Bans;
use ktk::caps;
use ktk::dispute::Dispute;
use ktk::door::{self, ROLLOVER_LEN};
use ktk::entry::{self, Entry, Prefix, SALT_LEN, TAG_LEN, types};
use ktk::epoch::EpochKeys;
use ktk::fork::Store;
use ktk::owner::Genesis;
use ktk::request::{self, Action};
use ktk::sig::{Keypair, check_key};
use ktk::term::TermStart;
use ktk::tree::History;
use ktk::types::{Er, Id, Pos};
use ktk::{Error, Result as KtkResult};
use zeroize::Zeroizing;

use crate::catchup::keeper_in;
use crate::chain::pos_of;
use crate::wire::{Reader, Writer};
use crate::{Code, KTK_ERR_SIGNED, Out, VALUE, rand};

/// the plaintext a sealed body holds at most: the body cap less the salt and the tag
pub(crate) const PLAIN_CAP: usize = caps::ENTRY_BODY - SALT_LEN - TAG_LEN;
/// continuity plaintext: version, then the whole rollover
const CONTINUITY_LEN: usize = 1 + ROLLOVER_LEN;

pub(crate) fn keeper_entry(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, h, k) = keeper_in(&mut r)?;
    let floor = r.u32()?;
    let record = r.bytes()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let store = r.bytes()?;
    let etype = match r.u32()? {
        4 => types::REQUESTS,
        6 => types::CONTINUITY,
        7 => types::DISPUTE,
        _ => return Err(VALUE),
    };
    let pos = pos_of(&r.array()?)?;
    let prev: Id = r.array()?;
    let time = r.u64()?;
    let period = r.u32()?;
    let pt = Zeroizing::new(r.bytes()?.to_vec());
    let cert_term = r.bytes()?;
    let applied = r.bytes()?;
    r.end()?;
    // the certificate's term key and the applied rollover are a dispute's only
    if etype != types::DISPUTE && !(cert_term.is_empty() && applied.is_empty()) {
        return Err(VALUE);
    }
    crate::keeper::at_floor(floor, period)?;
    if pos.seq == 0 {
        return Err(Error::Position.into());
    }
    if pt.len() > PLAIN_CAP {
        return Err(Error::Cap.into());
    }
    let term = Keypair::from_seed(&seed);
    let (epoch, _) = k.newest()?;
    let s = Store::from_bytes(store, &cid)?;
    placed(&s, &term, h, pos, &prev, time, period, &epoch)?;
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    match etype {
        types::REQUESTS => requests(&cid, &pt, &bans)?,
        types::CONTINUITY => continuity(&cid, &pt)?,
        _ => dispute(&cid, &pt, &bans, cert_term, applied)?,
    }
    let er = Er { epoch, period };
    let root = k.tree.key_at(1, period)?;
    let log = EpochKeys::derive(&root, &cid, &er).log;
    let salt = rand::bytes::<16>()?;
    let prefix = Prefix {
        etype,
        flags: 0,
        cid,
        pos,
        prev,
        time,
        epoch,
        period,
        signer: term.kid(),
    };
    let e = entry::build_sealed(prefix, &log, &salt, &pt, &term);
    if *entry::open_body(&log, &e.header, &e.body)? != *pt {
        return Err(VALUE);
    }
    let mut w = Writer::default();
    w.bytes(&e.encode()).bytes(&e.id());
    Ok(w.done())
}

/// the position against the keeper's own store, which holds every entry it signed before publishing it
/// (AO-4): nothing of this term key's at pos or after it in the term (a second signature there forks the
/// chain), prev held one seq below, the term start at seq 0 naming this key, the epoch the keeper blob holds
/// the one in force after prev, and the period that of the time (the genesis clock period P; 0 with history
/// on) and not below prev's (5.6)
#[allow(clippy::too_many_arguments)]
fn placed(
    s: &Store,
    term: &Keypair,
    h: History,
    pos: Pos,
    prev: &Id,
    time: u64,
    period: u32,
    epoch: &Id,
) -> Result<(), Code> {
    let kid = term.kid();
    let held = || s.ids().flat_map(|id| s.copies(id).first());
    let same_term = |p: Pos| p.rotations == pos.rotations && p.term == pos.term;
    if held().any(|e| {
        let p = e.header.prefix;
        p.signer == kid && same_term(p.pos) && p.pos.seq >= pos.seq
    }) {
        return Err(Code(KTK_ERR_SIGNED));
    }
    let g = held()
        .find(|e| e.etype() == types::GENESIS)
        .ok_or(Code::from(Error::NotHeld))?;
    let g = Genesis::parse(&g.body)?;
    if g.history_on != (h == History::On) {
        return Err(VALUE);
    }
    let start = held()
        .find(|e| e.etype() == types::TERM_START && e.pos() == Pos { seq: 0, ..pos })
        .ok_or(Code::from(Error::NotHeld))?;
    if TermStart::parse(&start.body)?.term_key != term.public() {
        return Err(Error::Signer.into());
    }
    let p: &Entry = s.copies(prev).first().ok_or(Code::from(Error::Prev))?;
    let below = Pos {
        seq: pos.seq - 1,
        ..pos
    };
    if p.pos() != below {
        return Err(Error::Prev.into());
    }
    let after = if p.etype() == types::REKEY {
        p.id()
    } else {
        p.header.prefix.epoch
    };
    if &after != epoch {
        return Err(Error::Epoch.into());
    }
    if period != g.period_of(time) || period < p.header.prefix.period {
        return Err(Error::Period.into());
    }
    Ok(())
}

/// 7.2: 1 to 64 requests, each by the 7.1 rules for its action and for this cid, no request id twice. the
/// ban record is the one stored with the entry (ktk_keeper_apply's): a line whose last ban or lift here is a
/// ban is in it, one whose last is a lift is not
fn requests(cid: &[u8; 32], pt: &[u8], bans: &Bans) -> KtkResult<()> {
    let qs = request::parse_requests(pt)?;
    let mut ids = BTreeSet::new();
    let mut last = BTreeMap::new();
    for q in &qs {
        if &q.cid != cid {
            return Err(Error::Cid);
        }
        if !ids.insert(q.id) {
            return Err(Error::Value);
        }
        match &q.action {
            Action::Ban { heads, .. } => heads.iter().for_each(|x| {
                last.insert(*x, true);
            }),
            Action::LiftBan { heads } => heads.iter().for_each(|x| {
                last.insert(*x, false);
            }),
            _ => {}
        }
    }
    if last.iter().any(|(x, &banned)| bans.is_banned(x) != banned) {
        return Err(Error::Value);
    }
    Ok(())
}

/// 10.3: version 1 then a rollover for this cid whose three signatures verify. that RK opens old Mc's
/// commitment and old Mc is live are the door's checks (ktk_door_rollover_check)
fn continuity(cid: &[u8; 32], pt: &[u8]) -> KtkResult<()> {
    if pt.len() != CONTINUITY_LEN {
        return Err(if pt.len() > CONTINUITY_LEN {
            Error::Cap
        } else {
            Error::Truncated
        });
    }
    if pt[0] != 1 {
        return Err(Error::Version);
    }
    let door::Request::Rollover(q) = door::Request::parse(&pt[1..])? else {
        return Err(Error::Value);
    };
    if &q.cid != cid {
        return Err(Error::Cid);
    }
    q.verify()
}

/// 10.7, as ktk_keeper_dispute checks it (both claims, their keys at issue, the certificate under the key of
/// its term, claim A against the applied rollover), and its line frozen in the ban record given
fn dispute(cid: &[u8; 32], pt: &[u8], bans: &Bans, term: &[u8], applied: &[u8]) -> Result<(), Code> {
    let d = Dispute::parse(pt)?;
    let term: [u8; 32] = term.try_into().map_err(|_| crate::FRAMING)?;
    check_key(&term)?;
    d.verify(cid, &term, (!applied.is_empty()).then_some(applied))?;
    if !bans.is_frozen(&d.line) {
        return Err(VALUE);
    }
    Ok(())
}
