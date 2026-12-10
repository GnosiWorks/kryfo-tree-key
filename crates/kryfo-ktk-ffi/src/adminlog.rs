//! admin log pages (7.1a point 10): a bit 10 holder's page request sealed to the keeper through the door, and
//! the keeper's page sealed back to that try

use ktk::adminlog::{self, Entry, LogRequest, Page, Query};
use ktk::door::DoorContent;
use ktk::label;
use ktk::sig::Keypair;
use ktk::xwing::{PUBLIC_LEN, RAND_LEN};
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::door::{gate, gate_out};
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE, rand};

/// the most request ids a keeper passes as answered within W + D
const SEEN_CAP: usize = 1 << 20;
/// the most log entries one call reads
const LOG_CAP: usize = 1 << 20;

fn query_out(w: &mut Writer, q: &Query) {
    w.u64(q.cursor)
        .u32(u32::from(q.filter))
        .bytes(&q.key)
        .u64(q.from)
        .u64(q.to);
}

/// in: cid, door public key (1,216), day u32, gate kind u32, gate bytes, holder seed (32), time u64, cursor
/// u64, filter u32, filter key (32), from u64, to u64. out: door content, request (1,435), request hash,
/// request id, reply seed, reply secret, reply tag, door key id
pub(crate) fn log_request(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let public: [u8; PUBLIC_LEN] = r.array()?;
    let day = r.u32()?;
    let kind = r.u32()?;
    let g = gate(kind, r.bytes()?)?;
    let holder = Zeroizing::new(r.array::<32>()?);
    let time = r.u64()?;
    let query = Query {
        cursor: r.u64()?,
        filter: u8::try_from(r.u32()?).map_err(|_| VALUE)?,
        key: r.array()?,
        from: r.u64()?,
        to: r.u64()?,
    };
    r.end()?;
    let seed = rand::bytes::<32>()?;
    let secret = rand::bytes::<32>()?;
    let id = rand::bytes::<16>()?;
    let q = LogRequest::sign(
        &Keypair::from_seed(&holder),
        cid,
        &seed,
        *secret,
        *id,
        time,
        query,
    )?;
    let door_kid = label::kid(&public);
    let c = q.seal(&public, door_kid, day, g, &*rand::bytes::<RAND_LEN>()?)?;
    let mut w = Writer::default();
    w.bytes(&c.encode())
        .bytes(&q.encode())
        .bytes(&q.hash())
        .bytes(&q.id)
        .bytes(&*seed)
        .bytes(&*secret)
        .bytes(&q.reply_tag())
        .bytes(&door_kid);
    Ok(w.done())
}

/// in: cid, door seed, door content. out: request (1,435), request hash, holder kid, request id, time u64,
/// cursor u64, filter u32, filter key, from u64, to u64, day u32, reply tag, gate kind u32, gate bytes
pub(crate) fn log_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let s = Zeroizing::new(r.array::<32>()?);
    let c = DoorContent::parse(r.bytes()?)?;
    r.end()?;
    let q = LogRequest::open(&c, &s, &cid)?;
    let (gk, gb) = gate_out(&c.gate);
    let mut w = Writer::default();
    w.bytes(&q.encode())
        .bytes(&q.hash())
        .bytes(&q.holder)
        .bytes(&q.id)
        .u64(q.time);
    query_out(&mut w, &q.query);
    w.u32(c.day).bytes(&q.reply_tag()).u32(gk).bytes(&gb);
    Ok(w.done())
}

/// in: cid, term seed, holder key (32), request (1,435, from log_open), now u64, may read u32 (0 or 1), seen
/// request ids (16 B each), head pos (14), head id, log entries (a list, each as 7.1a point 10 c). out: verdict
/// u32, reason u32, sealed page (2,048), reply tag, count u32, next cursor u64
pub(crate) fn log_page(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let term = Zeroizing::new(r.array::<32>()?);
    let holder = r.array()?;
    let q = LogRequest::parse(r.bytes()?)?;
    let now = r.u64()?;
    let may_read = match r.u32()? {
        0 => false,
        1 => true,
        _ => return Err(VALUE),
    };
    let seen = r.arrays::<16>(SEEN_CAP)?;
    let head = head_of(&mut r)?;
    let log = r
        .list(LOG_CAP)?
        .into_iter()
        .map(Entry::parse)
        .collect::<Result<Vec<_>, _>>()?;
    r.end()?;
    // 7.1a point 10 b: the signature (no answer), time, a replay (no answer), permission, then the page
    q.check_cid(&cid)?;
    q.verify(&holder)?;
    let late = q.time_refusal(now);
    if late.is_none() && seen.contains(&q.id) {
        return Err(VALUE);
    }
    let (verdict, reason) = q.verdict(now, may_read);
    let (entries, next) = if verdict == adminlog::PAGE {
        adminlog::select(&log, &q.query)?
    } else {
        (Vec::new(), 0)
    };
    let p = Page::sign(
        &Keypair::from_seed(&term),
        &q,
        verdict,
        reason,
        head,
        now,
        next,
        entries,
    )?;
    let sealed = p.seal(&q, &*rand::bytes::<RAND_LEN>()?)?;
    let mut w = Writer::default();
    w.u32(u32::from(verdict))
        .u32(u32::from(reason))
        .bytes(&sealed)
        .bytes(&q.reply_tag())
        .u32(p.entries.len() as u32)
        .u64(next);
    Ok(w.done())
}

/// in: cid, reply seed, request (1,435, as sent), term key (32), sealed page. out: verdict u32, reason u32,
/// head pos (14), head id, time u64, next cursor u64, entries (a list, each as 7.1a point 10 c)
pub(crate) fn log_page_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid: [u8; 32] = r.array()?;
    let seed = Zeroizing::new(r.array::<32>()?);
    let q = LogRequest::parse(r.bytes()?)?;
    let term = r.array()?;
    let sealed = r.bytes()?;
    r.end()?;
    q.check_cid(&cid)?;
    let p = Page::open(&seed, &q, sealed, &term)?;
    let es: Vec<Vec<u8>> = p.entries.iter().map(Entry::encode).collect();
    let mut w = Writer::default();
    w.u32(u32::from(p.verdict))
        .u32(u32::from(p.reason))
        .bytes(&p.head.pos.bytes())
        .bytes(&p.head.id)
        .u64(p.time)
        .u64(p.next)
        .list(es.iter().map(Vec::as_slice));
    Ok(w.done())
}
