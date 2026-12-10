//! V79 (vectors/dispute/dispute.json): two fully valid disputes (10.7) with real keys, kind 1 and kind 2, read
//! and checked by the core; the claims and the X-Wing keys rebuilt from the published seeds

use kryfo_ktk::Error;
use kryfo_ktk::dispute::{Dispute, KIND_LIVE, KIND_RETIRED};
use kryfo_ktk::door::{self, Request, Rollover};
use kryfo_ktk::entry::{self, Entry};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::types::Pos;
use kryfo_ktk::xwing;
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

struct V79 {
    v: Value,
    cid: [u8; 32],
    tk1: PublicKey,
    log: [u8; 32],
}

fn v79() -> V79 {
    let v = load("dispute/dispute.json");
    let two = load("vectors-0.2.json");
    let three = load("vectors-0.3.json");
    let cid = a32(&three["inputs_from_0.2"]["value"]["cid"]);
    let tk1 = a32(&two["keys"]["value"]["term key 1"]);
    let i = &v["V79_inputs"]["value"];
    assert_eq!(a32(&i["cid"]), cid);
    assert_eq!(a32(&i["term key 1"]), tk1);
    assert_eq!(
        a32(&i["prev (V30 continuity at (0, 1, 5))"]).to_vec(),
        hx(&three["V30_continuity"]["value"]["entry id"])
    );
    let log = a32(&two["key_schedule_E1"]["value"]["log"]);
    V79 { v, cid, tk1, log }
}

fn kp(v: &V79, name: &str) -> Keypair {
    Keypair::from_seed(&a32(&v.v["V79_inputs"]["value"]["ed25519 seeds"][name]))
}

/// the sealed entry opened under LK of E1: position, term key signature, id, plaintext
fn opened(v: &V79, e: &Value, seq: u64, etype: u8) -> (Entry, Vec<u8>) {
    let w = Entry::parse(&hx(&e["wire"])).unwrap();
    assert_eq!(w.encode(), hx(&e["wire"]));
    assert_eq!(w.pos(), Pos::new(0, 1, seq));
    assert_eq!(w.etype(), etype);
    w.verify_sig(&v.tk1).unwrap();
    assert_eq!(w.id().to_vec(), hx(&e["entry id"]));
    let pt = entry::open_body(&v.log, &w.header, &w.body).unwrap().to_vec();
    assert_eq!(pt, hx(&e["plaintext"]));
    (w, pt)
}

fn rollover(b: &[u8]) -> Rollover {
    match Request::parse(b).unwrap() {
        Request::Rollover(q) => q,
        Request::Join(_) => panic!("a join"),
    }
}

/// a claim signed again by the core from the seeds gives the same bytes (ed25519 is deterministic)
fn resigned(v: &V79, b: &[u8], old: &str, rk: &str, new: &str) {
    let q = rollover(b);
    let (old, rk, new) = (kp(v, old), kp(v, rk), kp(v, new));
    assert_eq!(q.old_mc, old.public());
    assert_eq!(q.rk, rk.public());
    assert_eq!(q.new_mc, new.public());
    let again = Rollover {
        sigs: [[0; 64]; 3],
        ..q
    }
    .sign(&old, &rk, &new);
    assert_eq!(again.encode().to_vec(), b);
}

#[test]
fn v79_xwing_keys_from_the_seeds() {
    let v = v79();
    let i = &v.v["V79_inputs"]["value"];
    let seeds = i["x-wing seeds"].as_object().unwrap();
    assert_eq!(seeds.len(), 5);
    for (n, s) in seeds {
        let pk = xwing::public_key(&a32(s)).unwrap();
        assert_eq!(pk.to_vec(), hx(&i["x-wing public keys"][n]), "{n}");
        xwing::check_public(&pk).unwrap();
    }
    for (n, s) in i["ed25519 seeds"].as_object().unwrap() {
        let k = Keypair::from_seed(&a32(s));
        assert_eq!(k.public().to_vec(), hx(&i["ed25519 public keys"][n]), "{n}");
    }
}

#[test]
fn v79_kind_1_dispute_verifies() {
    let v = v79();
    let c = &v.v["V79_kind1"]["value"];
    let (e, pt) = opened(&v, c, 100, 0x07);
    assert_eq!(
        e.header.prefix.prev.to_vec(),
        hx(&v.v["V79_inputs"]["value"]["prev (V30 continuity at (0, 1, 5))"])
    );
    let d = Dispute::parse(&pt).unwrap();
    assert_eq!(d.encode(), pt);
    assert_eq!(pt.len(), 3_837);
    assert_eq!(e.encode().len(), c["wire length"].as_u64().unwrap() as usize);
    assert_eq!(d.kind, KIND_LIVE);
    assert_eq!(d.line, kp(&v, "k1 mc").public());
    assert_eq!(d.claimed, d.line);
    assert_eq!(d.continuity, [0; 32]);
    assert_eq!(d.removed, vec![d.claimed]);
    assert_eq!(d.claims[0], hx(&c["claim A"]));
    assert_eq!(d.claims[1], hx(&c["claim B"]));
    assert_eq!(d.certificate.encode().to_vec(), hx(&c["certificate"]));
    resigned(&v, &d.claims[0], "k1 mc", "k1 rk", "k1 new a");
    resigned(&v, &d.claims[1], "k1 mc", "k1 rk", "k1 new b");
    d.verify(&v.cid, &v.tk1, None).unwrap();
    // a kind 1 dispute takes no applied rollover
    assert_eq!(
        d.verify(&v.cid, &v.tk1, Some(&d.claims[0])).err(),
        Some(Error::Value)
    );
}

#[test]
fn v79_kind_2_dispute_verifies_with_the_continuity_entry() {
    let v = v79();
    let c = &v.v["V79_kind2"]["value"];
    let (c1, p1) = opened(&v, &c["continuity C1"], 101, 0x06);
    let (c2, p2) = opened(&v, &c["continuity C2"], 102, 0x06);
    let (e, pt) = opened(&v, c, 103, 0x07);
    assert_eq!(c2.header.prefix.prev, c1.id());
    assert_eq!(e.header.prefix.prev, c2.id());
    assert_eq!((p1[0], p2[0]), (1, 1));

    let d = Dispute::parse(&pt).unwrap();
    assert_eq!(d.encode(), pt);
    assert_eq!(d.kind, KIND_RETIRED);
    // the line: head -> claimed key (C1), claimed key -> its live key (C2, claim A)
    let r0 = rollover(&p1[1..]);
    resigned(&v, &p1[1..], "k2 head", "k2 rk0", "k2 mc");
    assert_eq!(d.line, r0.old_mc);
    assert_eq!(d.claimed, r0.new_mc);
    assert_ne!(d.line, d.claimed);
    assert_eq!(d.certificate.mc, d.claimed);
    assert_eq!(d.certificate.rollover_commitment, r0.new_rollover_commitment);
    assert_eq!(d.continuity, c2.id());
    let applied = &p2[1..];
    assert_eq!(d.claims[0], applied);
    let a = rollover(applied);
    assert_eq!(a.old_mc, d.claimed);
    assert_eq!(d.removed, vec![a.new_mc]);
    assert_eq!(d.claims[1], hx(&c["claim B"]));
    resigned(&v, &d.claims[0], "k2 mc", "k2 rk1", "k2 new a");
    resigned(&v, &d.claims[1], "k2 mc", "k2 rk1", "k2 new b");

    d.verify(&v.cid, &v.tk1, Some(applied)).unwrap();
    assert_eq!(d.verify(&v.cid, &v.tk1, None).err(), Some(Error::NotHeld));
    assert_eq!(
        d.verify(&v.cid, &v.tk1, Some(&d.claims[1])).err(),
        Some(Error::Value)
    );
    // the claims pass the door's own rollover check too
    for q in &d.claims {
        rollover(q).verify().unwrap();
        door::Request::parse(q).unwrap();
    }
}
