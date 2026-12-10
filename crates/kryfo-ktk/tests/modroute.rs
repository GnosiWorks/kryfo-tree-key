//! the moderator route (7.1a) against V72 to V74: type 3 door requests and sealed answers byte-equal to the
//! spec-text model (seals by Go's crypto/hpke and the OpenSSL path), and the refusals with their codes.

use kryfo_ktk::Error;
use kryfo_ktk::door::{DoorContent, Gate, Request as DoorRequest};
use kryfo_ktk::label::kid;
use kryfo_ktk::modroute::{self, DoorItem, ModAnswer, ModRequest, SEALED_LEN};
use kryfo_ktk::request::Request;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::types::{Head, Pos};
use kryfo_ktk::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN};
use serde_json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).expect("vector file")).expect("json")
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().expect("length")
}

fn err(name: &str) -> Error {
    match name {
        "Cap" => Error::Cap,
        "Value" => Error::Value,
        "Trailing" => Error::Trailing,
        "Signer" => Error::Signer,
        "Signature" => Error::Signature,
        "Padding" => Error::Padding,
        x => panic!("no such error {x}"),
    }
}

fn head(b: &[u8]) -> Head {
    let mut r = kryfo_ktk::codec::Reader::new(b);
    let h = Head {
        pos: Pos::read(&mut r).unwrap(),
        id: r.array().unwrap(),
    };
    r.finish().unwrap();
    h
}

struct V {
    cid: [u8; 32],
    door_seed: [u8; 32],
    door_pk: [u8; PUBLIC_LEN],
    door_kid: [u8; 8],
    day: u32,
    moderator: Keypair,
    term: Keypair,
    f: Value,
}

fn v() -> V {
    let f = load("modroute/modroute.json");
    let i = &f["V72_moderator_requests"]["value"]["inputs"];
    let door_seed = a::<32>(&i["door seed (V18)"]);
    let moderator = Keypair::from_seed(&a::<32>(&i["moderator seed"]));
    assert_eq!(moderator.public().to_vec(), hx(&i["moderator key"]));
    let term = Keypair::from_seed(&a::<32>(&i["term key 1 seed (V5)"]));
    assert_eq!(term.public().to_vec(), hx(&i["term key 1"]));
    V {
        cid: a::<32>(&i["cid"]),
        door_pk: xwing::public_key(&door_seed).unwrap(),
        door_seed,
        door_kid: a::<8>(&i["door key id"]),
        day: i["day"].as_u64().unwrap() as u32,
        moderator,
        term,
        f,
    }
}

fn gate(v: &V) -> Gate {
    let g = hx(&v.f["V72_moderator_requests"]["value"]["inputs"]["gate bytes"]);
    assert_eq!(g[0], 1);
    Gate::Work {
        nonce: g[1..17].try_into().unwrap(),
        difficulty: g[17],
    }
}

/// a V72 try as the moderator's device rebuilds it: request, reply seed and secret
fn try_of(v: &V, name: &str) -> (ModRequest, [u8; 32], Value) {
    let r = v.f["V72_moderator_requests"]["value"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone();
    let seed = a::<32>(&r["reply seed"]);
    let req = Request::parse(&hx(&r["request"])).unwrap();
    let q = ModRequest::new(v.cid, &seed, a::<32>(&r["reply secret"]), req).unwrap();
    (q, seed, r)
}

#[test]
fn v72_moderator_requests() {
    let v = v();
    for name in ["timeout", "ban"] {
        let (q, _, r) = try_of(&v, name);
        assert_eq!(
            q.request.encode().len() as u64,
            r["request length"].as_u64().unwrap()
        );
        assert_eq!(q.reply_key.to_vec(), hx(&r["reply key"]));
        assert_eq!(*q.encode(), hx(&r["plaintext"]));
        assert_eq!(q.hash().to_vec(), hx(&r["request hash"]));
        assert_eq!(q.reply_tag().to_vec(), hx(&r["reply tag"]));
        let c = q
            .seal(
                &v.door_pk,
                v.door_kid,
                v.day,
                gate(&v),
                &a::<RAND_LEN>(&r["randomness"]),
            )
            .unwrap();
        let raw = c.encode();
        assert_eq!(raw, hx(&r["door content"]));
        assert_eq!(c.enc.to_vec(), hx(&r["enc"]));
        // the keeper opens it back to the request and checks it under the moderator's key
        let back = ModRequest::open(&DoorContent::parse(&raw).unwrap(), &v.door_seed, &v.cid).unwrap();
        assert_eq!(*back.encode(), *q.encode());
        back.check(&v.cid, &v.moderator.public()).unwrap();
        assert_eq!(back.request.signer, kid(&v.moderator.public()));
        assert_eq!(
            back.check(&v.cid, &Keypair::from_seed(&[9; 32]).public()).err(),
            Some(Error::Signer)
        );
        match modroute::open_door(&c, &v.door_seed, &v.cid).unwrap() {
            DoorItem::Moderator(m) => assert_eq!(m.hash(), q.hash()),
            _ => panic!("type 3 read as something else"),
        }
        // a join's reader still refuses type 3 as before (ktk_door_open gives 10)
        assert_eq!(c.open(&v.door_seed, &v.cid).err(), Some(Error::RefusedType));
        assert_eq!(ModRequest::open(&c, &[1; 32], &v.cid).err(), Some(Error::Aead));
        assert_eq!(
            ModRequest::open(&c, &v.door_seed, &[7; 32]).err(),
            Some(Error::Aead)
        );
    }
    // the largest the route carries: a ban of 19, 788 B in a 2,072 B plaintext
    let (q, _, _) = try_of(&v, "ban");
    assert_eq!(q.request.encode().len(), 788);
    assert_eq!(q.encode().len(), 2_072);
}

#[test]
fn v73_moderator_answers() {
    let v = v();
    let (q, seed, _) = try_of(&v, "timeout");
    let f = &v.f["V73_moderator_answers"]["value"];
    for an in f["answers"].as_array().unwrap() {
        let h = head(&hx(&an["head"]));
        let ans = ModAnswer::sign(
            &v.term,
            &v.cid,
            &q,
            &v.moderator.public(),
            an["verdict"].as_u64().unwrap() as u8,
            an["reason"].as_u64().unwrap() as u8,
            h,
            an["time"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(ans.encode(), hx(&an["answer"]));
        assert_eq!(ans.encode().len(), 209);
        let sealed = ans.seal(&q, &a::<RAND_LEN>(&an["randomness"])).unwrap();
        assert_eq!(sealed, hx(&an["sealed answer"]));
        assert_eq!(sealed.len(), SEALED_LEN);
        let back = ModAnswer::open(&seed, &q, &sealed, &v.term.public()).unwrap();
        assert_eq!(back, ans);
        assert_eq!(ModAnswer::parse(&ans.encode()).unwrap(), ans);
        // another try's seed, another try's request, another term key
        let (other, other_seed, _) = try_of(&v, "ban");
        assert!(ModAnswer::open(&other_seed, &q, &sealed, &v.term.public()).is_err());
        assert!(ModAnswer::open(&seed, &other, &sealed, &v.term.public()).is_err());
        assert_eq!(
            ModAnswer::open(&seed, &q, &sealed, &Keypair::from_seed(&[3; 32]).public()).err(),
            Some(Error::Signer)
        );
        // an answer for one request is not sealed to another's key
        assert_eq!(ans.seal(&other, &[0; RAND_LEN]).err(), Some(Error::Value));
    }
}

#[test]
fn v74_moderator_route_refusals() {
    let v = v();
    let f = &v.f["V74_moderator_route_refusals"]["value"];
    for c in f["requests"].as_array().unwrap() {
        let pt = hx(&c["plaintext"]);
        assert_eq!(
            ModRequest::parse(&pt).err(),
            Some(err(c["error"].as_str().unwrap())),
            "{}",
            c["case"]
        );
    }
    let (q, seed, _) = try_of(&v, "timeout");
    let info = xwing::join_packet_info(&v.cid, &q.hash());
    for c in f["answers"].as_array().unwrap() {
        let (enc, ct) =
            xwing::seal(&q.reply_key, &info, &hx(&c["padded answer"]), &[0x33; RAND_LEN]).unwrap();
        let mut s = enc.to_vec();
        s.extend_from_slice(&ct);
        assert_eq!(s.len(), SEALED_LEN);
        s.resize(c["sealed length"].as_u64().unwrap() as usize, 0);
        assert_eq!(
            ModAnswer::open(&seed, &q, &s, &v.term.public()).err(),
            Some(err(c["error"].as_str().unwrap())),
            "{}",
            c["case"]
        );
    }
}

#[test]
fn the_keeper_answers_only_what_the_actor_signed() {
    let v = v();
    let (q, _, _) = try_of(&v, "timeout");
    let h = Head::default();
    let other = Keypair::from_seed(&[5; 32]).public();
    assert_eq!(
        ModAnswer::sign(&v.term, &v.cid, &q, &other, 1, 0, h, 1).err(),
        Some(Error::Signer)
    );
    assert_eq!(
        ModAnswer::sign(&v.term, &[1; 32], &q, &v.moderator.public(), 1, 0, h, 1).err(),
        Some(Error::Cid)
    );
    // a signature that does not verify: one bit of the request flipped after signing
    let mut bad = q.clone();
    bad.request.time ^= 1;
    assert_eq!(
        ModAnswer::sign(&v.term, &v.cid, &bad, &v.moderator.public(), 2, 1, h, 1).err(),
        Some(Error::Signature)
    );
    for (verdict, reason) in [(0, 0), (3, 0), (1, 1), (2, 0), (2, 6)] {
        assert_eq!(
            ModAnswer::sign(&v.term, &v.cid, &q, &v.moderator.public(), verdict, reason, h, 1).err(),
            Some(Error::Value)
        );
    }
    for reason in 1..=5 {
        assert!(ModAnswer::sign(&v.term, &v.cid, &q, &v.moderator.public(), 2, reason, h, 1).is_ok());
    }
}

#[test]
fn a_try_refuses_what_the_route_cannot_carry() {
    let v = v();
    let (q, seed, _) = try_of(&v, "timeout");
    // another cid
    let mut r = q.request.clone();
    r.cid = [8; 32];
    assert_eq!(ModRequest::new(v.cid, &seed, [0; 32], r).err(), Some(Error::Cid));
    // a leave (178 B) is under the floor
    let leave = Request::sign(
        &v.moderator,
        v.cid,
        Head::default(),
        1,
        [0; 16],
        kryfo_ktk::request::Action::Leave,
    );
    assert_eq!(leave.encode().len(), 178);
    assert_eq!(
        ModRequest::new(v.cid, &seed, [0; 32], leave).err(),
        Some(Error::Value)
    );
    // a ban of 20 is one over
    let heads: Vec<[u8; 32]> = (0..20u8).map(|i| [i; 32]).collect();
    let ban = Request::sign(
        &v.moderator,
        v.cid,
        Head::default(),
        1,
        [0; 16],
        kryfo_ktk::request::Action::Ban {
            delete_all: false,
            heads: heads.clone(),
        },
    );
    assert_eq!(
        ModRequest::new(v.cid, &seed, [0; 32], ban).err(),
        Some(Error::Cap)
    );
    let ban19 = Request::sign(
        &v.moderator,
        v.cid,
        Head::default(),
        1,
        [0; 16],
        kryfo_ktk::request::Action::Ban {
            delete_all: false,
            heads: heads[..19].to_vec(),
        },
    );
    let q19 = ModRequest::new(v.cid, &seed, [0; 32], ban19).unwrap();
    // with a token gate the room is exactly the plaintext cap
    let tok = Gate::Token(Box::new([0x70; 354]));
    assert!(
        q19.seal(&v.door_pk, v.door_kid, v.day, tok, &[1; RAND_LEN])
            .is_ok()
    );
    // padding, version, the reply key
    let mut pt = q.encode().to_vec();
    pt.push(0);
    assert_eq!(ModRequest::parse(&pt).err(), Some(Error::Trailing));
    assert!(ModRequest::parse_padded(&pt).is_ok());
    pt.push(1);
    assert_eq!(ModRequest::parse_padded(&pt).err(), Some(Error::Padding));
    let mut pt = q.encode().to_vec();
    pt[0] = 2;
    assert_eq!(ModRequest::parse(&pt).err(), Some(Error::Version));
    let mut pt = q.encode().to_vec();
    pt[1] = 1;
    assert_eq!(ModRequest::parse(&pt).err(), Some(Error::Value));
    let mut pt = q.encode().to_vec();
    pt[66 + PUBLIC_LEN - 32..66 + PUBLIC_LEN].copy_from_slice(&[0; 32]);
    assert_eq!(ModRequest::parse(&pt).err(), Some(Error::KeyAtIssue));
    let pt = q.encode();
    assert_eq!(
        ModRequest::parse(&pt[..pt.len() - 1]).err(),
        Some(Error::Truncated)
    );
    // the answer seal is enc then ciphertext, 2,048 B
    assert_eq!(ENC_LEN, 1_120);
}

/// the keeper opens joins and moderator requests through one call
#[test]
fn open_door_routes_joins_and_rollovers_as_before() {
    let f = load("door/door.json");
    let v = &f["V21b_door_requests"]["value"];
    let cid = a::<32>(&v["inputs"]["cid"]);
    let seed = a::<32>(&v["inputs"]["door seed (V18)"]);
    for s in v["seals"].as_array().unwrap() {
        let c = DoorContent::parse(&hx(&s["door content"])).unwrap();
        match modroute::open_door(&c, &seed, &cid).unwrap() {
            DoorItem::Door(DoorRequest::Join(j)) => {
                assert_eq!(DoorRequest::Join(j).hash().to_vec(), hx(&s["request hash"]))
            }
            _ => panic!("a join read as something else"),
        }
        assert_eq!(ModRequest::open(&c, &seed, &cid).err(), Some(Error::Value));
    }
}
