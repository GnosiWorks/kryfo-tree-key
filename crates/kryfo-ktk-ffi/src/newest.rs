//! the current descriptor, heartbeat or running digest among several a relay serves, by the caller's
//! corrected clock (5.6): relays keep one dated more than D ahead beside the newest

use ktk::Error;
use ktk::descriptor::Descriptor;
use ktk::fork::{self, Store};
use ktk::newest::{self, BeatSigners, DigestSigners, Pick};

use crate::chain::PAGE;
use crate::wire::{Reader, Writer};
use crate::{Code, Out};

fn parse_for(cid: &[u8; 32], b: &[u8]) -> Result<Descriptor, Code> {
    let d = Descriptor::parse(b)?;
    if &d.cid != cid {
        return Err(Error::Cid.into());
    }
    Ok(d)
}

fn index(w: &mut Writer, p: &Pick) {
    let i = p.index.map(|i| (i as u32).to_le_bytes());
    w.opt(i.as_ref().map(|x| &x[..]));
}

/// in: cid, offered descriptor, held descriptor (empty for none), now u64. out: newer u32, dispute count?
/// u32, held u32
pub(crate) fn descriptor_newer_at(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let offered = parse_for(&cid, r.bytes()?)?;
    let held = r.bytes()?;
    let now = r.u64()?;
    r.end()?;
    let held = if held.is_empty() {
        None
    } else {
        Some(parse_for(&cid, held)?)
    };
    let mut w = Writer::default();
    // more than D ahead: not judged, not taken, whatever is held
    if newest::descriptor_held(&offered, now) {
        w.u32(0).bytes(&[]).u32(1);
        return Ok(w.done());
    }
    let Some(held) = held else {
        w.u32(1).bytes(&[]).u32(0);
        return Ok(w.done());
    };
    if let Some(c) = offered.owner_dispute(&held) {
        w.u32(0).u32(u32::from(c)).u32(0);
        return Ok(w.done());
    }
    let newer = match newest::descriptor_newer_at(&offered, &held, now) {
        Ok(()) => 1,
        Err(Error::NotNewer) => 0,
        Err(e) => return Err(e.into()),
    };
    w.u32(newer).bytes(&[]).u32(0);
    Ok(w.done())
}

/// in: cid, kept descriptor (empty for none), now u64, list of offered descriptors. out: pick? u32, dispute
/// count? u32, held u32, bad u32
pub(crate) fn descriptor_current(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let kept = r.bytes()?;
    let now = r.u64()?;
    let offered = r.list(PAGE)?;
    r.end()?;
    let kept = if kept.is_empty() {
        None
    } else {
        Some(parse_for(&cid, kept)?)
    };
    let (p, dispute) = newest::current_descriptor(&cid, kept.as_ref(), &offered, now);
    let mut w = Writer::default();
    index(&mut w, &p);
    let c = dispute.map(|c| u32::from(c).to_le_bytes());
    w.opt(c.as_ref().map(|x| &x[..])).u32(p.held).u32(p.bad);
    Ok(w.done())
}

fn picked(p: &Pick, time: Option<u64>) -> Out {
    let mut w = Writer::default();
    index(&mut w, p);
    let t = time.map(u64::to_le_bytes);
    w.u32(u32::from(p.kept))
        .u32(p.held)
        .u32(p.bad)
        .opt(t.as_ref().map(|x| &x[..]));
    w.done()
}

fn kept_of(b: &[u8]) -> Option<&[u8]> {
    (!b.is_empty()).then_some(b)
}

/// in: cid, store blob, now u64, kept heartbeat (empty for none), list of offered heartbeats. out: pick?
/// u32, kept u32, held u32, bad u32, time? u64
pub(crate) fn heartbeat_newest(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let kept = r.bytes()?;
    let offered = r.list(PAGE)?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    let signers = BeatSigners::of(&s, &st)?;
    let (p, t) = newest::newest_heartbeat(&cid, &signers, kept_of(kept), &offered, now);
    Ok(picked(&p, t))
}

/// in: cid, store blob, now u64, kept running digest header (empty for none), list of offered headers.
/// out: pick? u32, kept u32, held u32, bad u32, window end? u64
pub(crate) fn digest_newest(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let kept = r.bytes()?;
    let offered = r.list(PAGE)?;
    r.end()?;
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    let signers = DigestSigners::of(&s, &st)?;
    let (p, t) = newest::newest_digest(&cid, &signers, kept_of(kept), &offered, now);
    Ok(picked(&p, t))
}
