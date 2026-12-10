//! certificates issued again under the term key in force (10.4), for lines the resolved chain keeps: the
//! keeper's repair after a void seals one per kept line (10.6, Amendment 48), and a line from an older term
//! holds no certificate of this term until it is issued here

use std::collections::BTreeSet;

use ktk::Error;
use ktk::bans::Bans;
use ktk::certificate::{self, Certificate};
use ktk::entry::types;
use ktk::fork::{self, Store};
use ktk::label::kid;
use ktk::owner::Genesis;
use ktk::sig::{Keypair, PublicKey};
use ktk::term::TermStart;
use ktk::types::Role;
use zeroize::Zeroizing;

use crate::chain::PAGE;
use crate::door::text;
use crate::repair::{held, line_out};
use crate::wire::{Reader, Writer};
use crate::{Code, FRAMING, Out, VALUE};

pub(crate) fn keeper_certificates(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid: [u8; 32] = r.array()?;
    let store = r.bytes()?;
    let now = r.u64()?;
    let floor = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let issued = r.u64()?;
    let period = r.u32()?;
    let record = r.bytes()?;
    let shut = r.bytes()?;
    let items = r.list(PAGE)?;
    r.end()?;
    if !shut.len().is_multiple_of(32) {
        return Err(FRAMING);
    }
    crate::keeper::at_floor(floor, period)?;
    let shut_out: BTreeSet<&[u8]> = shut.chunks_exact(32).collect();
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    let named: BTreeSet<[u8; 32]> = bans.named().into_iter().collect();
    let s = Store::from_bytes(store, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if st.frozen || st.disputed {
        return Err(VALUE);
    }
    let start = held(&s, &st.term_start.ok_or(VALUE)?)?;
    let term = Keypair::from_seed(&seed);
    if st.term_key != Some(term.public()) {
        return Err(Error::Signer.into());
    }
    // the period of the issued time, as for the keeper's entries (5.6, Amendment 46), never below the head's
    let g = Genesis::parse(&held(&s, &st.genesis)?.body)?;
    if period != g.period_of(issued) || period < st.period {
        return Err(Error::Period.into());
    }
    // the term keys of the starts on the resolved path: a prior certificate verifies under one of them, so a
    // certificate of a voided or outranked start is refused
    let keys: Vec<(u32, PublicKey)> = st
        .path
        .iter()
        .filter_map(|id| s.copies(id).first())
        .filter(|e| e.etype() == types::TERM_START && e.pos().seq == 0)
        .filter_map(|e| TermStart::parse(&e.body).ok().map(|t| (e.pos().term, t.term_key)))
        .collect();
    let mut lives = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let mut x = Reader::new(it);
        let head: [u8; 32] = x.array()?;
        let prior: [u8; certificate::LEN] = x.array()?;
        let role = x.u8()?;
        let name = text::<64>(x.bytes()?)?;
        let avatar_seed: [u8; 16] = x.array()?;
        x.end()?;
        let c = Certificate::parse(&prior)?;
        if c.cid != cid {
            return Err(Error::Cid.into());
        }
        if Role::from_u8(role).is_none() || !lives.insert(c.mc) {
            return Err(VALUE);
        }
        // the live key is the prior certificate's Mc: a voided rollover's old key is shut out (Amendment 43)
        if line_out(&bans, &named, &shut_out, &head, &c.mc) {
            return Err(VALUE);
        }
        let (_, key) = keys
            .iter()
            .find(|(t, k)| *t == c.term && kid(k) == c.issuer)
            .ok_or(Code::from(Error::Signer))?;
        c.verify(key)?;
        // Mc and both commitments carried over: the line's rollover (10.3) and mentions (8.8) still open them
        let n = Certificate {
            cid,
            mc: c.mc,
            mention_commitment: c.mention_commitment,
            rollover_commitment: c.rollover_commitment,
            role,
            term: start.pos().term,
            issued,
            issuer: term.kid(),
            name,
            avatar_seed,
            sig: [0; 64],
        }
        .sign(&term)
        .encode();
        // a name a member would refuse is refused here
        Certificate::parse(&n)?;
        out.push(n);
    }
    let mut w = Writer::default();
    w.list(out.iter().map(|x| x.as_slice()));
    Ok(w.done())
}
