//! admin channel cards through the c abi: v65 byte for byte, the grant that carries the hash, the refusals

use ktk::request::{Action, Request};
use ktk::sig::Keypair;
use serde_json::Value;

use crate::tests::{Ext, ffi, fields, load};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

fn v65() -> Value {
    load("card/card.json")
}

fn bundle_most() -> Vec<u8> {
    (0..8192u32).map(|i| (i * 7) as u8).collect()
}

fn sign_in(cid: &[u8], seed: &[u8], seat: u32, channel: &[u8], made: u64, bundle: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(cid)
        .bytes(seed)
        .u32(seat)
        .bytes(channel)
        .u64(made)
        .bytes(bundle)
        .done()
        .to_vec()
}

fn check_in(cid: &[u8], role: &[u8], grant: &[u8], card: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(cid)
        .bytes(role)
        .bytes(grant)
        .bytes(card)
        .done()
        .to_vec()
}

fn sign(inp: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(ktk_card_sign, inp).map(|o| fields(&o))
}

fn check(inp: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(ktk_card_check, inp).map(|o| fields(&o))
}

/// a v65 card: seed, seat, channel key, made, bundle, card, hash
type V65Card = ([u8; 32], u32, Vec<u8>, u64, Vec<u8>, Vec<u8>, Vec<u8>);

/// the two v65 cards, both admin seats of A
fn cards() -> Vec<V65Card> {
    let v = v65();
    let s = a32(&hx(&v["inputs"]["admin seed A"]));
    let cs = v["cards"].as_array().unwrap();
    assert_eq!(cs.len(), 2);
    cs.iter()
        .map(|c| {
            let bundle = c.get("bundle").map(hx).unwrap_or_else(bundle_most);
            (
                s,
                c["seat"].as_u64().unwrap() as u32,
                hx(&c["channel key"]),
                c["made"].as_u64().unwrap(),
                bundle,
                hx(&c["card"]),
                hx(&c["hash"]),
            )
        })
        .collect()
}

#[test]
fn the_v65_cards_come_out_byte_for_byte() {
    let cid = hx(&v65()["inputs"]["cid"]);
    for (seed, seat, ch, made, bundle, card, hash) in cards() {
        let f = sign(&sign_in(&cid, &seed, seat, &ch, made, &bundle)).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0], card);
        assert_eq!(f[1], hash);
        // same input, same bytes
        assert_eq!(
            sign(&sign_in(&cid, &seed, seat, &ch, made, &bundle)).unwrap()[0],
            card
        );
    }
}

#[test]
fn a_card_checks_against_its_grant() {
    let cid = hx(&v65()["inputs"]["cid"]);
    for (seed, seat, ch, made, bundle, card, hash) in cards() {
        let role = Keypair::from_seed(&seed).public();
        assert_eq!(seat, 1);
        let f = check(&check_in(&cid, &role, &hash, &card)).unwrap();
        assert_eq!(f.len(), 5);
        assert_eq!(f[0], seat.to_le_bytes());
        assert_eq!(f[1], ch);
        assert_eq!(f[2], made.to_le_bytes());
        assert_eq!(f[3], bundle);
        assert_eq!(f[4], hash);
    }
}

#[test]
fn the_v65_grant_carries_the_admin_card() {
    let v = v65();
    let cid = hx(&v["inputs"]["cid"]);
    let o0 = Keypair::from_seed(&a32(&hx(&v["inputs"]["O_0 seed"])));
    let q = Request::parse(&hx(&v["grant"]["request"])).unwrap();
    q.verify(&o0.public()).unwrap();
    let Action::Grant { target, card, .. } = q.action else {
        panic!("not a grant")
    };
    let full = hx(&v["cards"][0]["card"]);
    assert_eq!(card[..], hx(&v["cards"][0]["hash"])[..]);
    assert!(check(&check_in(&cid, &target, &card, &full)).is_ok());
    // the largest card of the same key is not this grant's
    let big = hx(&v["cards"][1]["card"]);
    assert_eq!(
        check(&check_in(&cid, &target, &card, &big)),
        Err(KTK_ERR_COMMITMENT)
    );
}

#[test]
fn a_grant_signed_here_carries_a_card_signed_here() {
    let cid = [0x31; 32];
    let admin = [0x52; 32];
    let owner = [0x53; 32];
    let ch = hx(&v65()["inputs"]["channel key 1"]);
    let f = sign(&sign_in(&cid, &admin, 1, &ch, 7, b"card")).unwrap();
    let target = Keypair::from_seed(&admin).public();
    let grant = Action::Grant {
        target,
        role: ktk::types::Role::KeeperAdmin,
        card: a32(&f[1]),
    };
    let inp = Writer::default()
        .bytes(&cid)
        .bytes(&owner)
        .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
        .bytes(&[0x22; 32])
        .u64(1_790_000_000)
        .u32(1)
        .bytes(&grant.encode())
        .done();
    let req = fields(&ffi(ktk_request_sign, &inp).unwrap())[0].clone();
    let q = Request::parse(&req).unwrap();
    let Action::Grant { target: t, card, .. } = q.action else {
        panic!("not a grant")
    };
    let out = check(&check_in(&cid, &t, &card, &f[0])).unwrap();
    assert_eq!(out[4], f[1]);
    // a second card for the same key and channel is not the one the grant carries
    let g = sign(&sign_in(&cid, &admin, 1, &ch, 8, b"card")).unwrap();
    assert_eq!(check(&check_in(&cid, &t, &card, &g[0])), Err(KTK_ERR_COMMITMENT));
}

#[test]
fn the_v65_refusals_give_their_codes() {
    let v = v65();
    let rs = v["refusals"].as_array().unwrap();
    assert_eq!(rs.len(), 20);
    for r in rs {
        let inp = check_in(
            &hx(&r["cid"]),
            &hx(&r["role key"]),
            &hx(&r["grant hash"]),
            &hx(&r["card"]),
        );
        let want = r["code"].as_i64().unwrap() as i32;
        assert_eq!(check(&inp), Err(want), "{}", r["name"]);
    }
}

#[test]
fn small_order_channel_keys_are_refused() {
    let v = v65();
    let cid = hx(&v["inputs"]["cid"]);
    let ks = v["small order channel keys"].as_array().unwrap();
    assert_eq!(ks.len(), 14);
    for k in ks {
        let inp = sign_in(&cid, &[0x52; 32], 1, &hx(k), 1, b"card");
        assert_eq!(sign(&inp), Err(KTK_ERR_KEY_AT_ISSUE), "{k}");
    }
    // p - 2 is canonical and not of small order
    let mut p2 = [0xffu8; 32];
    p2[0] = 0xeb;
    p2[31] = 0x7f;
    assert!(sign(&sign_in(&cid, &[0x52; 32], 1, &p2, 1, b"card")).is_ok());
}

#[test]
fn card_sign_refuses_what_check_would() {
    let cid = [0x31; 32];
    let ch = hx(&v65()["inputs"]["channel key 1"]);
    let s = |seat: u32, bundle: &[u8]| sign(&sign_in(&cid, &[0x52; 32], seat, &ch, 1, bundle));
    assert_eq!(s(0, b"card"), Err(KTK_ERR_VALUE));
    // no seat for moderators (amendment 38): 2 is refused like 3
    assert_eq!(s(2, b"card"), Err(KTK_ERR_VALUE));
    assert_eq!(s(3, b"card"), Err(KTK_ERR_VALUE));
    assert_eq!(s(1 << 8 | 1, b"card"), Err(KTK_ERR_VALUE));
    assert_eq!(s(1, b""), Err(KTK_ERR_VALUE));
    assert_eq!(s(1, &[0; 8193]), Err(KTK_ERR_CAP));
    assert!(s(1, &[0; 8192]).is_ok());
    // framing: a missing field, a short key, a field left over
    let mut w = Writer::default();
    w.bytes(&cid).bytes(&[0x52; 32]).u32(1).bytes(&ch).u64(1);
    assert_eq!(sign(&w.done()), Err(KTK_ERR_FRAMING));
    assert_eq!(
        sign(&sign_in(&cid, &[0x52; 31], 1, &ch, 1, b"c")),
        Err(KTK_ERR_FRAMING)
    );
    let mut x = sign_in(&cid, &[0x52; 32], 1, &ch, 1, b"c");
    x.extend_from_slice(&Writer::default().bytes(b"").done());
    assert_eq!(sign(&x), Err(KTK_ERR_FRAMING));
    let f = s(1, b"card").unwrap();
    let mut y = check_in(&cid, &[0; 32], &f[1], &f[0]);
    y.extend_from_slice(&Writer::default().bytes(b"").done());
    assert_eq!(check(&y), Err(KTK_ERR_FRAMING));
}

#[test]
fn a_seat_2_card_is_refused_at_its_seat() {
    // changed after signing or signed so, with a zero grant or the card's own hash: 6 before any key work
    let v = v65();
    let cid = hx(&v["inputs"]["cid"]);
    let mut c = hx(&v["cards"][0]["card"]);
    c[1] = 2;
    let a = hx(&v["cards"][0]["role key"]);
    assert_eq!(check(&check_in(&cid, &a, &[0; 32], &c)), Err(KTK_ERR_VALUE));
    let h = hx(&v["cards"][0]["hash"]);
    assert_eq!(check(&check_in(&cid, &a, &h, &c)), Err(KTK_ERR_VALUE));
    let r = v["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"].as_str().unwrap().starts_with("seat kind 2"))
        .unwrap();
    let signed = hx(&r["card"]);
    assert_eq!(signed[1], 2);
    assert_eq!(check(&check_in(&cid, &a, &[0; 32], &signed)), Err(KTK_ERR_VALUE));
}

#[test]
fn an_admin_key_at_issue_is_refused() {
    // a small-order role key in the card, given as the grant's target: 15, before any signature work
    let v = v65();
    let full = hx(&v["cards"][0]["card"]);
    let mut c = full.clone();
    c[34..66].copy_from_slice(&[0; 32]);
    let inp = check_in(
        &hx(&v["inputs"]["cid"]),
        &[0; 32],
        &hx(&v["cards"][0]["hash"]),
        &c,
    );
    assert_eq!(check(&inp), Err(KTK_ERR_KEY_AT_ISSUE));
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let v = v65();
    let cid = hx(&v["inputs"]["cid"]);
    let c = &v["cards"][0];
    vec![
        (
            "card_sign",
            ktk_card_sign as Ext,
            sign_in(
                &cid,
                &hx(&v["inputs"]["admin seed A"]),
                1,
                &hx(&c["channel key"]),
                c["made"].as_u64().unwrap(),
                &hx(&c["bundle"]),
            ),
        ),
        (
            "card_check",
            ktk_card_check,
            check_in(&cid, &hx(&c["role key"]), &hx(&c["hash"]), &hx(&c["card"])),
        ),
    ]
}
