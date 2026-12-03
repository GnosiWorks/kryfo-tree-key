//! the digest header (9.1) for a member deciding what to fetch. the keeper's digest build and the
//! member's catch-up through its wraps are in catchup.rs

use ktk::Error;
use ktk::digest::DigestHeader;

use crate::wire::{Reader, Writer};
use crate::{Code, Out};

/// in: cid, digest header (428 B), term key (of the start at the header's (rotations, term)). out: type u32
/// (1 daily, 2 running), rotations u32, term u32, start epoch, start period u32, end epoch, end period u32,
/// start time u64, end time u64, end head pos, end head id, parts root, list u32, depth u32, list length
/// u32, digest id
pub(crate) fn digest_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let d = DigestHeader::parse(r.bytes()?)?;
    let term_key = r.array()?;
    r.end()?;
    if d.cid != cid {
        return Err(Error::Cid.into());
    }
    d.verify(&term_key)?;
    let mut w = Writer::default();
    w.u32(u32::from(d.dtype))
        .u32(u32::from(d.rotations))
        .u32(d.term)
        .bytes(&d.start_er.epoch)
        .u32(d.start_er.period)
        .bytes(&d.end_er.epoch)
        .u32(d.end_er.period)
        .u64(d.start_time)
        .u64(d.end_time)
        .bytes(&d.end_head.pos.bytes())
        .bytes(&d.end_head.id)
        .bytes(&d.parts_root)
        .u32(u32::from(d.list))
        .u32(u32::from(d.depth))
        .u32(d.list_len)
        .bytes(&d.id());
    Ok(w.done())
}
