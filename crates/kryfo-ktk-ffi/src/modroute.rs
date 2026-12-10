//! the moderator route (7.1a): a moderator's request sealed to the keeper through the door, and the keeper's
//! answer sealed back to that try

use ktk::door::DoorContent;
use ktk::label;
use ktk::modroute::{ModAnswer, ModRequest};
use ktk::request::Request;
use ktk::sig::Keypair;
use ktk::xwing::{PUBLIC_LEN, RAND_LEN};
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::door::{gate, gate_out};
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE, rand};

fn u8_of(x: u32) -> Result<u8, Code> {
    u8::try_from(x).map_err(|_| VALUE)
}

/// in: cid, door public key (1,216), day u32, gate kind u32, gate bytes, request (7.1, signed by the actor).
/// out: door content, request hash, reply seed, reply secret, reply tag, door key id
pub(crate) fn mod_request(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let public: [u8; PUBLIC_LEN] = r.array()?;
    let day = r.u32()?;
    let kind = r.u32()?;
    let g = gate(kind, r.bytes()?)?;
    let req = Request::parse(r.bytes()?)?;
    r.end()?;
    let seed = rand::bytes::<32>()?;
    let secret = rand::bytes::<32>()?;
    let q = ModRequest::new(cid, &seed, *secret, req)?;
    let door_kid = label::kid(&public);
    let c = q.seal(&public, door_kid, day, g, &*rand::bytes::<RAND_LEN>()?)?;
    let mut w = Writer::default();
    w.bytes(&c.encode())
        .bytes(&q.hash())
        .bytes(&*seed)
        .bytes(&*secret)
        .bytes(&q.reply_tag())
        .bytes(&door_kid);
    Ok(w.done())
}

/// in: cid, door seed, door content. out: plaintext (without padding), request hash, request, signer kid,
/// request id, action u32, day u32, reply tag, gate kind u32, gate bytes
pub(crate) fn mod_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let s = Zeroizing::new(r.array::<32>()?);
    let c = DoorContent::parse(r.bytes()?)?;
    r.end()?;
    let q = ModRequest::open(&c, &s, &cid)?;
    let (gk, gb) = gate_out(&c.gate);
    let mut w = Writer::default();
    w.bytes(&q.encode())
        .bytes(&q.hash())
        .bytes(&q.request.encode())
        .bytes(&q.request.signer)
        .bytes(&q.request.id)
        .u32(u32::from(q.request.action.code()))
        .u32(c.day)
        .bytes(&q.reply_tag())
        .u32(gk)
        .bytes(&gb);
    Ok(w.done())
}

/// in: cid, term seed, actor key (32), plaintext (from mod_open), verdict u32, reason u32, head pos (14),
/// head id, time u64. out: sealed answer (2,048), reply tag
pub(crate) fn mod_answer(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let term = Zeroizing::new(r.array::<32>()?);
    let actor = r.array()?;
    let q = ModRequest::parse(r.bytes()?)?;
    let verdict = u8_of(r.u32()?)?;
    let reason = u8_of(r.u32()?)?;
    let head = head_of(&mut r)?;
    let time = r.u64()?;
    r.end()?;
    let a = ModAnswer::sign(
        &Keypair::from_seed(&term),
        &cid,
        &q,
        &actor,
        verdict,
        reason,
        head,
        time,
    )?;
    let sealed = a.seal(&q, &*rand::bytes::<RAND_LEN>()?)?;
    let mut w = Writer::default();
    w.bytes(&sealed).bytes(&q.reply_tag());
    Ok(w.done())
}

/// in: cid, reply seed, reply secret, request (7.1, as sent), term key (32), sealed answer. out: verdict u32,
/// reason u32, head pos (14), head id, time u64, request id, request hash
pub(crate) fn mod_answer_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let seed = Zeroizing::new(r.array::<32>()?);
    let secret = r.array()?;
    let req = Request::parse(r.bytes()?)?;
    let term = r.array()?;
    let sealed = r.bytes()?;
    r.end()?;
    let q = ModRequest::new(cid, &seed, secret, req)?;
    let a = ModAnswer::open(&seed, &q, sealed, &term)?;
    let mut w = Writer::default();
    w.u32(u32::from(a.verdict))
        .u32(u32::from(a.reason))
        .bytes(&a.head.pos.bytes())
        .bytes(&a.head.id)
        .u64(a.time)
        .bytes(&a.request_id)
        .bytes(&a.request_hash);
    Ok(w.done())
}
