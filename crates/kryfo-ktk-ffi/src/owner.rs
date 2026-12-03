//! the owner chain's keys and the owner transfer: body, the new owner's pin, the old owner's signature and
//! the successor's file check. ml-dsa keys are made by the caller; only their hashes come in

use ktk::caps;
use ktk::entry::Entry;
use ktk::owner::{self, Transfer};
use ktk::sig::Keypair;
use ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart};
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::wire::{Reader, Writer};
use crate::{Code, Out};

fn seed(r: &mut Reader) -> Result<Zeroizing<[u8; 32]>, Code> {
    Ok(Zeroizing::new(r.array()?))
}

fn pq(r: &mut Reader) -> Result<[[u8; 32]; 64], Code> {
    let v = r.arrays::<32>(64)?;
    v.try_into().map_err(|_| crate::FRAMING)
}

pub(crate) fn owner_key(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let s = seed(&mut r)?;
    let salt: [u8; 16] = r.array()?;
    let o0 = r.array()?;
    let k = r.u32()?;
    r.end()?;
    let sk = owner::owner_seed(&s, &salt, &o0, k);
    let q = owner::pq_seed(&sk);
    let mut w = Writer::default();
    w.bytes(&*sk).bytes(&Keypair::from_seed(&sk).public()).bytes(&*q);
    Ok(w.done())
}

pub(crate) fn owner_chain(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let s = seed(&mut r)?;
    let salt: [u8; 16] = r.array()?;
    let o0 = r.array()?;
    let p = pq(&mut r)?;
    r.end()?;
    let c = owner::seed_chain(&s, &salt, &o0, &p);
    Ok(Zeroizing::new(c.as_flattened().to_vec()))
}

fn count(r: &mut Reader) -> Result<u16, Code> {
    r.u16()
}

pub(crate) fn transfer_prepare(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let n = count(&mut r)?;
    let time = r.u64()?;
    let t = Transfer {
        revealed: r.array()?,
        pq: r.array()?,
        next: r.array()?,
        base: head_of(&mut r)?,
        predecessor: r.array()?,
        new_owner: r.array()?,
        new_head: r.array()?,
        new_salt: r.array()?,
    };
    r.end()?;
    let body = t.encode();
    // the parser's rules hold for what is handed out
    Transfer::parse(&body)?;
    let mut w = Writer::default();
    w.bytes(&body).bytes(&t.entry_id(&cid, n, time));
    Ok(w.done())
}

pub(crate) fn transfer_pin(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let n = count(&mut r)?;
    let ttime = r.u64()?;
    let t = Transfer::parse(r.bytes()?)?;
    let s = seed(&mut r)?;
    let sh = StartHeader {
        cid,
        rotations: n,
        term: r.u32()?,
        base: t.base.id,
        time: r.u64()?,
        epoch: r.array()?,
        period: r.u32()?,
    };
    let keeper_admin = r.array()?;
    let term_key = r.array()?;
    let relay_write_key = r.array()?;
    let silence_minutes = r.u16()?;
    let step_minutes = r.u16()?;
    let vote_wait_seconds = r.u16()?;
    let voters = r.arrays::<32>(caps::VOTERS)?;
    r.end()?;
    let tid = t.entry_id(&cid, n, ttime);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin,
        term_key,
        relay_write_key,
        owner: Some(OwnerFields {
            pinned_rotation: tid,
            silence_minutes,
            step_minutes,
            vote_wait_seconds,
            voters,
        }),
    };
    let pin = term::build_owner_start(&sh, &ts, &Keypair::from_seed(&s));
    owner::check_pin(&t, &tid, &cid, n, &pin)?;
    Ok(Zeroizing::new(pin.encode()))
}

pub(crate) fn transfer_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let n = count(&mut r)?;
    let time = r.u64()?;
    let t = Transfer::parse(r.bytes()?)?;
    let s = seed(&mut r)?;
    let pin = Entry::parse(r.bytes()?)?;
    r.end()?;
    let e = owner::build_transfer(&cid, n, &t, time, &s, pin)?;
    Ok(Zeroizing::new(e.encode()))
}

pub(crate) fn transfer_check_file(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let s = seed(&mut r)?;
    let p = pq(&mut r)?;
    let t = Transfer::parse(r.bytes()?)?;
    r.end()?;
    owner::check_successor_file(&s, &p, &t)?;
    Ok(Zeroizing::new(Vec::new()))
}
