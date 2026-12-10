//! the door answer's reply tag through the c abi: v72 and v85 tags read back, a join's and a rollover's tag from
//! the secret their request carries, the refusals

use ktk::door::Request;
use serde_json::Value;

use crate::tests::{Ext, ffi, fields, join_request, load};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn tag_in(cid: &[u8], secret: &[u8]) -> Vec<u8> {
    Writer::default().bytes(cid).bytes(secret).done().to_vec()
}

fn tag(cid: &[u8], secret: &[u8]) -> Vec<u8> {
    let f = fields(&ffi(ktk_reply_tag, &tag_in(cid, secret)).unwrap());
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].len(), 16);
    f[0].clone()
}

/// the moderator tries of v72, byte for byte
#[test]
fn v72_tags() {
    let v = load("modroute/modroute.json");
    let v = &v["V72_moderator_requests"]["value"];
    let cid = hx(&v["inputs"]["cid"]);
    let rs = v["requests"].as_array().unwrap();
    assert!(!rs.is_empty());
    for r in rs {
        assert_eq!(tag(&cid, &hx(&r["reply secret"])), hx(&r["reply tag"]));
    }
}

/// the log tries of v85, byte for byte
#[test]
fn v85_tags() {
    let v = load("adminlog/adminlog.json");
    let v = &v["V85_log_page_requests"]["value"];
    let cid = hx(&v["inputs"]["cid"]);
    let rs = v["requests"].as_array().unwrap();
    assert!(!rs.is_empty());
    for r in rs {
        assert_eq!(tag(&cid, &hx(&r["reply secret"])), hx(&r["reply tag"]));
    }
}

/// a join: the secret ktk_join_request hands out is the one its request carries, and the tag is the core's
#[test]
fn join_tag() {
    let cid = [0x42; 32];
    let inp = Writer::default()
        .bytes(&cid)
        .bytes(&[1; 32])
        .bytes(&[3; 32])
        .bytes(b"Aster")
        .bytes(&[5; 16])
        .u64(1_790_000_000)
        .bytes(b"")
        .done();
    let f = fields(&ffi(ktk_join_request, &inp).unwrap());
    let secret: [u8; 32] = f[5].clone().try_into().unwrap();
    let Request::Join(q) = Request::parse(&f[0]).unwrap() else {
        panic!("a join request");
    };
    assert_eq!(*q.reply_secret, secret);
    let t = tag(&cid, &secret);
    assert_eq!(t, ktk::modroute::reply_tag(&cid, &secret));
    // another cid, another tag; another secret, another tag
    assert_ne!(t, tag(&[0x43; 32], &secret));
    let mut s2 = secret;
    s2[31] ^= 1;
    assert_ne!(t, tag(&cid, &s2));
    // the shared join helper's request carries its own secret
    let j = join_request(&cid);
    let Request::Join(q) = Request::parse(&j.request).unwrap() else {
        panic!("a join request");
    };
    assert_eq!(
        tag(&cid, &*q.reply_secret),
        ktk::modroute::reply_tag(&cid, &q.reply_secret)
    );
}

/// a rollover: the secret ktk_rollover_request hands out is the one its request carries
#[test]
fn rollover_tag() {
    let w = crate::tests_repair2::world(0, false);
    let inp = Writer::default()
        .bytes(&w.cid)
        .bytes(&crate::tests_repair2::mc_seed(1))
        .bytes(&[0xA1; 32])
        .bytes(&[0x33; 32])
        .bytes(&ktk::types::Pos::new(0, 2, 1).bytes())
        .bytes(&w.start2)
        .u64(w.now)
        .done();
    let q = fields(&ffi(ktk_rollover_request, &inp).unwrap());
    let secret: [u8; 32] = q.last().unwrap().clone().try_into().unwrap();
    let Request::Rollover(r) = Request::parse(&q[0]).unwrap() else {
        panic!("a rollover request");
    };
    assert_eq!(*r.reply_secret, secret);
    assert_eq!(tag(&w.cid, &secret), ktk::modroute::reply_tag(&w.cid, &secret));
}

#[test]
fn refusals() {
    let cid = [7u8; 32];
    let s = [9u8; 32];
    assert_eq!(ffi(ktk_reply_tag, &tag_in(&cid[..31], &s)), Err(KTK_ERR_FRAMING));
    assert_eq!(ffi(ktk_reply_tag, &tag_in(&cid, &s[..31])), Err(KTK_ERR_FRAMING));
    assert_eq!(
        ffi(ktk_reply_tag, &tag_in(&cid, &[9u8; 33])),
        Err(KTK_ERR_FRAMING)
    );
    let mut long = tag_in(&cid, &s);
    long.extend_from_slice(&Writer::default().bytes(&[1]).done());
    assert_eq!(ffi(ktk_reply_tag, &long), Err(KTK_ERR_FRAMING));
    assert_eq!(ffi(ktk_reply_tag, &[]), Err(KTK_ERR_FRAMING));
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    vec![(
        "reply_tag",
        ktk_reply_tag as Ext,
        tag_in(&[0x42; 32], &[0x50; 32]),
    )]
}
