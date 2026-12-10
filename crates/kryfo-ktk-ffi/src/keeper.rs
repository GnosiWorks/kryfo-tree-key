//! the keeper loop across the boundary. the floor and the ban record live in the app's database: a call
//! that changes them hands the new value back for the app to store in its ktk_out transaction, and a call
//! that signs takes the stored floor and signs only at that period. so a signature needs a prepare whose
//! floor the app stored first, and a crash between the two leaves a raised floor with nothing signed under
//! it. the library cannot see the disk: the floor passed back is the app's word that it was stored

use ktk::Error;
use ktk::bans::{self, Bans};
use ktk::dispute::Dispute;
use ktk::keeper::{self, Keeper, Tick};
use ktk::request::Request;
use ktk::sig::{Keypair, check_key};
use ktk::types::Er;
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::wire::{Reader, Writer};
use crate::{Code, KTK_ERR_JOINS_ONLY, KTK_ERR_UNSAVED, Out, VALUE};

/// what a call would write, handed back instead
#[derive(Default)]
struct Staged {
    floor: Option<u32>,
    record: Option<Vec<u8>>,
}

impl keeper::Store for Staged {
    fn save_floor(&mut self, floor: u32) -> ktk::Result<()> {
        self.floor = Some(floor);
        Ok(())
    }

    fn save_bans(&mut self, record: &[u8]) -> ktk::Result<()> {
        self.record = Some(record.to_vec());
        Ok(())
    }
}

/// the store of a signing call: nothing may be written there. a write means the period to sign at is above
/// the stored floor, so its prepare was not stored
#[derive(Default)]
struct Stored {
    unsaved: bool,
}

impl keeper::Store for Stored {
    fn save_floor(&mut self, _: u32) -> ktk::Result<()> {
        self.unsaved = true;
        Err(Error::NotHeld)
    }

    fn save_bans(&mut self, _: &[u8]) -> ktk::Result<()> {
        self.unsaved = true;
        Err(Error::NotHeld)
    }
}

/// cid, the ban record given and the keeper opened on it
type Opened<'a, S> = ([u8; 32], &'a [u8], Keeper<S>);

/// the state every keeper call opens: cid, floor and ban record (empty for none)
fn open<'a, S: keeper::Store>(r: &mut Reader<'a>, store: S) -> Result<Opened<'a, S>, Code> {
    let cid = r.array()?;
    let floor = r.u32()?;
    let record = r.bytes()?;
    Ok((cid, record, Keeper::open(cid, floor, record, store)?))
}

/// the floor the app stored is the period an entry is signed at (5.6): below it the entry is refused
/// (Period), above it the prepare was not stored
pub(crate) fn at_floor(floor: u32, period: u32) -> Result<(), Code> {
    match period.cmp(&floor) {
        core::cmp::Ordering::Less => Err(Error::Period.into()),
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Greater => Err(Code(KTK_ERR_UNSAVED)),
    }
}

fn named(w: &mut Writer, n: &[[u8; 32]]) {
    w.bytes(&n.concat());
}

pub(crate) fn keeper_due(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let floor = r.u32()?;
    let record = r.bytes()?;
    let t = Tick {
        now: r.u64()?,
        p: r.u16()?,
        in_force: flag(r.u32()?)?,
        own_head: flag(r.u32()?)?,
        since: r.u64()?,
        start_period: r.u32()?,
        heartbeat: r.opt_u64()?,
        daily: r.opt_u64()?,
        running: r.opt_u64()?,
        ban_since: r.opt_u64()?,
        removal_since: r.opt_u64()?,
        members: r.u32()?,
        ban_window: r.opt_u32()?.map(u16::try_from).transpose().map_err(|_| VALUE)?,
        batch: r.opt_u32()?,
        repair_period: 0,
    };
    // the repair period came later (5.6): an input without it reads as none
    let t = Tick {
        repair_period: if r.is_empty() { 0 } else { r.u32()? },
        ..t
    };
    r.end()?;
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    let n = bans.named();
    let d = keeper::plan(floor, !n.is_empty(), &t);
    let mut w = Writer::default();
    w.u32(u32::from(d.wait))
        .u32(d.period)
        .u64(d.time)
        .u32(u32::from(d.heartbeat))
        .opt(d.daily.map(u64::to_le_bytes).as_ref().map(|x| &x[..]))
        .opt(d.running.map(u64::to_le_bytes).as_ref().map(|x| &x[..]))
        .u32(u32::from(d.list))
        .u32(u32::from(d.rekey))
        .u64(d.wake);
    named(&mut w, &n);
    Ok(w.done())
}

fn flag(x: u32) -> Result<bool, Code> {
    match x {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(VALUE),
    }
}

pub(crate) fn keeper_prepare(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (_, _, mut k) = open(&mut r, Staged::default())?;
    let prev = k.floor();
    let period = r.u32()?;
    r.end()?;
    k.reserve(period)?;
    let mut w = Writer::default();
    w.u32(prev).u32(k.into_store().floor.unwrap_or(prev));
    Ok(w.done())
}

pub(crate) fn keeper_heartbeat(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (_, _, mut k) = open(&mut r, Stored::default())?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let head = head_of(&mut r)?;
    let er = Er {
        epoch: r.array()?,
        period: r.u32()?,
    };
    let time = r.u64()?;
    let kcv = r.array()?;
    r.end()?;
    let hb = k.sign_heartbeat(&Keypair::from_seed(&seed), head, er, time, kcv);
    // a write it tried gives the unsaved code whatever the core made of it
    if k.store().unsaved {
        return Err(Code(KTK_ERR_UNSAVED));
    }
    Ok(Zeroizing::new(hb?.encode()))
}

/// the record to store (the one given when nothing changed), then the lines still named
fn record_out(k: Keeper<Staged>, given: &[u8]) -> Out {
    let n = k.bans().named();
    let rec = k.into_store().record;
    let mut w = Writer::default();
    w.bytes(rec.as_deref().unwrap_or(given));
    named(&mut w, &n);
    w.done()
}

pub(crate) fn keeper_apply(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, given, mut k) = open(&mut r, Staged::default())?;
    let q = Request::parse(r.bytes()?)?;
    let signer = r.array()?;
    r.end()?;
    if q.cid != cid {
        return Err(Error::Cid.into());
    }
    check_key(&signer)?;
    q.verify(&signer)?;
    k.apply(&q.action)?;
    Ok(record_out(k, given))
}

pub(crate) fn keeper_rekeyed(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (_, given, mut k) = open(&mut r, Staged::default())?;
    let lines = r.arrays::<32>(ktk::caps::STATE_BLOB / 32)?;
    r.end()?;
    k.rekeyed(&lines)?;
    Ok(record_out(k, given))
}

pub(crate) fn keeper_door_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let record = r.bytes()?;
    let q = ktk::door::Request::parse(r.bytes()?)?;
    r.end()?;
    if q.cid() != &cid {
        return Err(Error::Cid.into());
    }
    // joins only: a rollover's ban is by its line head, which only door_rollover_check is given
    if !matches!(q, ktk::door::Request::Join(_)) {
        return Err(Code(KTK_ERR_JOINS_ONLY));
    }
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    bans::door_check(&q, &bans, |_| false)?;
    Ok(Out::default())
}

pub(crate) fn door_rollover_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let record = r.bytes()?;
    let q = ktk::door::Request::parse(r.bytes()?)?;
    let line = r.array()?;
    let live = r.array()?;
    let out = bans::LeafOut::from_code(r.u32()?)?;
    r.end()?;
    if q.cid() != &cid {
        return Err(Error::Cid.into());
    }
    let ktk::door::Request::Rollover(ro) = &q else {
        return Err(VALUE);
    };
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    bans::rollover_check(ro, &bans, &line, &live, out)?;
    Ok(Out::default())
}

/// the dispute and the key its certificate is checked under, verified as 10.7 says
fn dispute_in(r: &mut Reader, cid: &[u8; 32]) -> Result<Dispute, Code> {
    let d = Dispute::parse(r.bytes()?)?;
    let term = r.array()?;
    let applied = r.bytes()?;
    check_key(&term)?;
    d.verify(cid, &term, (!applied.is_empty()).then_some(applied))?;
    Ok(d)
}

pub(crate) fn keeper_dispute(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, given, mut k) = open(&mut r, Staged::default())?;
    let d = dispute_in(&mut r, &cid)?;
    r.end()?;
    k.freeze(&d.line)?;
    Ok(record_out(k, given))
}

pub(crate) fn dispute_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let d = dispute_in(&mut r, &cid)?;
    r.end()?;
    let mut w = Writer::default();
    w.u32(u32::from(d.kind))
        .bytes(&d.line)
        .bytes(&d.claimed)
        .bytes(&d.removed.concat());
    Ok(w.done())
}

pub(crate) fn keeper_signer_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let record = r.bytes()?;
    let line = r.array()?;
    r.end()?;
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    bans::signer_check(&bans, &line)?;
    Ok(Out::default())
}
