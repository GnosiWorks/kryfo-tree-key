//! the chain store: held objects in, the store blob and the state view out

use ktk::codec;
use ktk::entry::{self, Entry};
use ktk::fork::{self, Inserted, OnChain, State, Store};
use ktk::types::{Head, Pos};
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, Out};

/// objects one insert takes: one fetched page
pub(crate) const PAGE: usize = 1_024;

pub(crate) fn pos_of(b: &[u8; Pos::LEN]) -> Result<Pos, Code> {
    let mut r = codec::Reader::new(b);
    Ok(Pos::read(&mut r)?)
}

pub(crate) fn head_of(r: &mut Reader) -> Result<Head, Code> {
    let pos = pos_of(&r.array()?)?;
    Ok(Head { pos, id: r.array()? })
}

pub(crate) fn store_new(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    r.end()?;
    Ok(Zeroizing::new(Store::new(cid).to_bytes()))
}

fn status(x: Result<Inserted, ktk::Error>) -> [u8; 2] {
    match x {
        Ok(Inserted::New) => [0, 0],
        Ok(Inserted::Copy) => [1, 0],
        Ok(Inserted::Duplicate) => [2, 0],
        Err(e) => [3, e.code() as u8],
    }
}

pub(crate) fn store_insert(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let wires = r.list(PAGE)?;
    let evidence = r.list(PAGE)?;
    r.end()?;
    let mut s = Store::from_bytes(blob, &cid)?;
    let before = fork::resolve(&s, now);
    let mut results = Vec::with_capacity(2 * (wires.len() + evidence.len()));
    for w in &wires {
        let x = match &before {
            Some(st) => s.insert_checked(w, st),
            None => s.insert(w),
        };
        results.extend_from_slice(&status(x));
    }
    for b in &evidence {
        let x = match &before {
            Some(st) => s.insert_evidence_checked(b, st),
            None => s.insert_evidence(b),
        };
        results.extend_from_slice(&status(x));
    }
    let st = fork::resolve(&s, now);
    if let Some(st) = &st {
        // the next resolve gives this state again (compact's rule), so the view below stands for the blob
        s.compact(st);
    }
    let mut w = Writer::default();
    w.bytes(&s.to_bytes()).bytes(&results);
    w.bytes(&view(st.as_ref()));
    Ok(w.done())
}

/// an entry as (pos, id), 46 B; empty for none
fn opt_entry(b: &[u8]) -> Result<Option<Head>, Code> {
    if b.is_empty() {
        return Ok(None);
    }
    let mut r = codec::Reader::new(b);
    let h = Head::read(&mut r)?;
    r.finish()?;
    Ok(Some(h))
}

pub(crate) fn store_on_chain(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let items = r.list(PAGE)?;
    r.end()?;
    let heads = items
        .iter()
        .map(|b| opt_entry(b)?.ok_or(crate::FRAMING))
        .collect::<Result<Vec<Head>, Code>>()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now);
    let mut out = Vec::with_capacity(heads.len());
    for h in &heads {
        let x = match &st {
            Some(st) => st.on_chain(h.pos, &h.id)?,
            None => OnChain::Unresolved,
        };
        out.push(match x {
            OnChain::Unresolved => 0,
            OnChain::On => 1,
            OnChain::Settled => 2,
            OnChain::Off => 3,
        });
    }
    let mut w = Writer::default();
    w.bytes(&out);
    Ok(w.done())
}

pub(crate) fn door_again(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let applied = opt_entry(r.bytes()?)?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now);
    let again = ktk::door::take_again(st.as_ref(), applied)?;
    let mut w = Writer::default();
    w.u32(u32::from(again));
    Ok(w.done())
}

pub(crate) fn store_state(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    Ok(view(fork::resolve(&s, now).as_ref()))
}

fn view(st: Option<&State>) -> Out {
    let mut w = Writer::default();
    let Some(st) = st else {
        w.u32(0);
        return w.done();
    };
    let flags = u32::from(st.disputed) | u32::from(st.update_needed) << 1 | u32::from(st.frozen) << 2;
    let n = st.owners.newest;
    w.u32(1)
        .bytes(&st.genesis)
        .bytes(&st.head.pos.bytes())
        .bytes(&st.head.id)
        .opt(st.term_start.as_ref().map(|x| &x[..]))
        .opt(st.term_key.as_ref().map(|x| &x[..]))
        .opt(st.keeper_admin.as_ref().map(|x| &x[..]))
        .bytes(st.voters.as_flattened())
        .bytes(&st.epoch)
        .u32(st.period)
        .opt(st.settled.map(|h| h.pos.bytes()).as_ref().map(|x| &x[..]))
        .opt(st.settled.as_ref().map(|h| &h.id[..]))
        .opt(st.fork_at.map(u64::to_le_bytes).as_ref().map(|x| &x[..]))
        .u32(flags)
        .u32(st.held_ahead as u32)
        .bytes(st.wanted.as_flattened())
        .u32(u32::from(n))
        .opt(st.owners.keys.get(n as usize).map(|k| &k[..]))
        .list(st.evidence.iter().map(|e| e.as_slice()));
    w.done()
}

pub(crate) fn entry_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let log: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let signer = r.array()?;
    let wire = r.bytes()?;
    r.end()?;
    let e = Entry::parse(wire)?;
    // checked under the key the state names for it before anything is opened: every member holds the log key
    e.verify_sig(&signer)?;
    let body = if entry::is_sealed(e.etype()) {
        entry::open_body(&log, &e.header, &e.body)?
    } else {
        Zeroizing::new(e.body.clone())
    };
    let mut w = Writer::default();
    w.u32(u32::from(e.etype()))
        .bytes(&e.pos().bytes())
        .bytes(&e.id())
        .bytes(&body);
    Ok(w.done())
}
