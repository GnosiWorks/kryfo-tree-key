//! the moderator route through the c abi: a try sealed and opened, answered and the answer opened, v72 and
//! v73 read back, the refusals

use ktk::request::{Action, Request};
use ktk::sig::Keypair;
use ktk::types::Head;
use serde_json::Value;

use crate::tests::{Ext, ffi, fields, load};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn vf() -> Value {
    load("modroute/modroute.json")
}

fn inputs() -> Value {
    vf()["V72_moderator_requests"]["value"]["inputs"].clone()
}

fn gate() -> Vec<u8> {
    hx(&inputs()["gate bytes"])[1..].to_vec()
}

fn door_pk() -> Vec<u8> {
    let s: [u8; 32] = hx(&inputs()["door seed (V18)"]).try_into().unwrap();
    ktk::xwing::public_key(&s).unwrap().to_vec()
}

fn moderator() -> Keypair {
    Keypair::from_seed(&hx(&inputs()["moderator seed"]).try_into().unwrap())
}

fn timeout() -> Request {
    let cid: [u8; 32] = hx(&inputs()["cid"]).try_into().unwrap();
    Request::sign(
        &moderator(),
        cid,
        Head::default(),
        1_795_000_800,
        [0x42; 16],
        Action::Timeout {
            target: Keypair::from_seed(&[0xd1; 32]).public(),
            end: 1_795_004_400,
        },
    )
}

fn request_in(req: &[u8]) -> Vec<u8> {
    let i = inputs();
    Writer::default()
        .bytes(&hx(&i["cid"]))
        .bytes(&door_pk())
        .u32(i["day"].as_u64().unwrap() as u32)
        .u32(1)
        .bytes(&gate())
        .bytes(req)
        .done()
        .to_vec()
}

fn open_in(content: &[u8]) -> Vec<u8> {
    let i = inputs();
    Writer::default()
        .bytes(&hx(&i["cid"]))
        .bytes(&hx(&i["door seed (V18)"]))
        .bytes(content)
        .done()
        .to_vec()
}

fn answer_in(actor: &[u8], plain: &[u8], verdict: u32, reason: u32) -> Vec<u8> {
    let i = inputs();
    Writer::default()
        .bytes(&hx(&i["cid"]))
        .bytes(&hx(&i["term key 1 seed (V5)"]))
        .bytes(actor)
        .bytes(plain)
        .u32(verdict)
        .u32(reason)
        .bytes(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2])
        .bytes(&[0xa9; 32])
        .u64(1_795_000_900)
        .done()
        .to_vec()
}

fn answer_open_in(seed: &[u8], secret: &[u8], req: &[u8], term: &[u8], sealed: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(&hx(&inputs()["cid"]))
        .bytes(seed)
        .bytes(secret)
        .bytes(req)
        .bytes(term)
        .bytes(sealed)
        .done()
        .to_vec()
}

fn f(e: Ext, inp: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(e, inp).map(|o| fields(&o))
}

#[test]
fn a_try_goes_to_the_keeper_and_its_answer_comes_back() {
    let i = inputs();
    let req = timeout().encode();
    let t = f(ktk_mod_request, &request_in(&req)).unwrap();
    assert_eq!(t.len(), 6);
    let (content, hash, seed, secret, tag, kid) = (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
    assert_eq!(content.len(), 3_584);
    assert_eq!(kid, &hx(&i["door key id"]));
    // a join's reader gives 10: the keeper then asks the moderator route
    assert_eq!(ffi(ktk_door_open, &open_in(content)), Err(KTK_ERR_REFUSED_TYPE));
    let o = f(ktk_mod_open, &open_in(content)).unwrap();
    assert_eq!(o.len(), 10);
    assert_eq!(&o[1], hash);
    assert_eq!(o[2], req);
    assert_eq!(o[3], ktk::label::kid(&moderator().public()).to_vec());
    assert_eq!(o[4], vec![0x42; 16]);
    assert_eq!(o[5], 5u32.to_le_bytes().to_vec());
    assert_eq!(o[6], (i["day"].as_u64().unwrap() as u32).to_le_bytes().to_vec());
    assert_eq!(&o[7], tag);
    assert_eq!(o[8], 1u32.to_le_bytes().to_vec());
    assert_eq!(o[9], gate());
    // two tries share no key and no tag
    let t2 = f(ktk_mod_request, &request_in(&req)).unwrap();
    assert_ne!(t2[2], *seed);
    assert_ne!(t2[4], *tag);
    let term = Keypair::from_seed(&hx(&i["term key 1 seed (V5)"]).try_into().unwrap()).public();
    for (verdict, reason) in [(1u32, 0u32), (2, 3)] {
        let a = f(
            ktk_mod_answer,
            &answer_in(&moderator().public(), &o[0], verdict, reason),
        )
        .unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].len(), 2_048);
        assert_eq!(&a[1], tag);
        let back = f(
            ktk_mod_answer_open,
            &answer_open_in(seed, secret, &req, &term, &a[0]),
        )
        .unwrap();
        assert_eq!(back.len(), 7);
        assert_eq!(back[0], verdict.to_le_bytes().to_vec());
        assert_eq!(back[1], reason.to_le_bytes().to_vec());
        assert_eq!(back[2], vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(back[3], vec![0xa9; 32]);
        assert_eq!(back[4], 1_795_000_900u64.to_le_bytes().to_vec());
        assert_eq!(back[5], vec![0x42; 16]);
        assert_eq!(&back[6], hash);
        // the other try's seed and secret do not open it
        assert!(
            ffi(
                ktk_mod_answer_open,
                &answer_open_in(&t2[2], &t2[3], &req, &term, &a[0])
            )
            .is_err()
        );
        assert_eq!(
            ffi(
                ktk_mod_answer_open,
                &answer_open_in(seed, secret, &req, &[0xd7; 32], &a[0])
            ),
            Err(KTK_ERR_SIGNER)
        );
        assert_eq!(
            ffi(
                ktk_mod_answer_open,
                &answer_open_in(seed, secret, &req, &term, &a[0][..2_047])
            ),
            Err(KTK_ERR_PADDING)
        );
    }
    // no answer for bytes the actor did not sign, none out of rule
    let other = Keypair::from_seed(&[4; 32]).public();
    assert_eq!(
        ffi(ktk_mod_answer, &answer_in(&other, &o[0], 1, 0)),
        Err(KTK_ERR_SIGNER)
    );
    assert_eq!(
        ffi(ktk_mod_answer, &answer_in(&moderator().public(), &o[0], 3, 0)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_mod_answer, &answer_in(&moderator().public(), &o[0], 2, 6)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_mod_answer, &answer_in(&moderator().public(), &o[0], 257, 0)),
        Err(KTK_ERR_VALUE)
    );
}

#[test]
fn v72_contents_open_and_v73_answers_read_back() {
    let v = vf();
    let i = inputs();
    let term = hx(&i["term key 1"]);
    for r in v["V72_moderator_requests"]["value"]["requests"]
        .as_array()
        .unwrap()
    {
        let o = f(ktk_mod_open, &open_in(&hx(&r["door content"]))).unwrap();
        assert_eq!(o[0], hx(&r["plaintext"]));
        assert_eq!(o[1], hx(&r["request hash"]));
        assert_eq!(o[2], hx(&r["request"]));
        assert_eq!(o[7], hx(&r["reply tag"]));
    }
    let r = &v["V72_moderator_requests"]["value"]["requests"][0];
    assert_eq!(r["name"], "timeout");
    for a in v["V73_moderator_answers"]["value"]["answers"].as_array().unwrap() {
        let back = f(
            ktk_mod_answer_open,
            &answer_open_in(
                &hx(&r["reply seed"]),
                &hx(&r["reply secret"]),
                &hx(&r["request"]),
                &term,
                &hx(&a["sealed answer"]),
            ),
        )
        .unwrap();
        let ans = hx(&a["answer"]);
        assert_eq!(
            back[0],
            (a["verdict"].as_u64().unwrap() as u32).to_le_bytes().to_vec()
        );
        assert_eq!(
            back[1],
            (a["reason"].as_u64().unwrap() as u32).to_le_bytes().to_vec()
        );
        assert_eq!([back[2].clone(), back[3].clone()].concat(), ans[83..129].to_vec());
        assert_eq!(back[5], ans[65..81].to_vec());
        assert_eq!(back[6], hx(&r["request hash"]));
    }
}

#[test]
fn the_route_refuses_what_it_cannot_carry() {
    let cid: [u8; 32] = hx(&inputs()["cid"]).try_into().unwrap();
    let heads: Vec<[u8; 32]> = (0..20u8).map(|i| [i; 32]).collect();
    let ban = |n: usize| {
        Request::sign(
            &moderator(),
            cid,
            Head::default(),
            1,
            [0; 16],
            Action::Ban {
                delete_all: true,
                heads: heads[..n].to_vec(),
            },
        )
        .encode()
    };
    assert!(ffi(ktk_mod_request, &request_in(&ban(19))).is_ok());
    assert_eq!(ffi(ktk_mod_request, &request_in(&ban(20))), Err(KTK_ERR_CAP));
    let leave = Request::sign(&moderator(), cid, Head::default(), 1, [0; 16], Action::Leave).encode();
    assert_eq!(ffi(ktk_mod_request, &request_in(&leave)), Err(KTK_ERR_VALUE));
    let other = Request::sign(&moderator(), [3; 32], Head::default(), 1, [0; 16], Action::Leave).encode();
    assert_eq!(ffi(ktk_mod_request, &request_in(&other)), Err(KTK_ERR_CID));
    // a join content is no moderator request
    let d = load("door/door.json");
    let c = hx(&d["V21b_door_requests"]["value"]["seals"][0]["door content"]);
    assert_eq!(ffi(ktk_mod_open, &open_in(&c)), Err(KTK_ERR_VALUE));
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let v = vf();
    let i = inputs();
    let r = &v["V72_moderator_requests"]["value"]["requests"][0];
    let a = &v["V73_moderator_answers"]["value"]["answers"][0];
    vec![
        (
            "mod_request",
            ktk_mod_request as Ext,
            request_in(&hx(&r["request"])),
        ),
        ("mod_open", ktk_mod_open, open_in(&hx(&r["door content"]))),
        (
            "mod_answer",
            ktk_mod_answer,
            answer_in(&hx(&i["moderator key"]), &hx(&r["plaintext"]), 2, 1),
        ),
        (
            "mod_answer_open",
            ktk_mod_answer_open,
            answer_open_in(
                &hx(&r["reply seed"]),
                &hx(&r["reply secret"]),
                &hx(&r["request"]),
                &hx(&i["term key 1"]),
                &hx(&a["sealed answer"]),
            ),
        ),
    ]
}
