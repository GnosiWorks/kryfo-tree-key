//! admin log pages through the c abi: a try sealed and opened, a page built from a log and opened, v85 and v86
//! read back, the keeper's checks and the refusals

use ktk::adminlog::Entry;
use ktk::sig::Keypair;
use serde_json::Value;

use crate::tests::{Ext, ffi, fields, load};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn vf() -> Value {
    load("adminlog/adminlog.json")
}

fn inputs() -> Value {
    vf()["V85_log_page_requests"]["value"]["inputs"].clone()
}

fn req(name: &str) -> Value {
    vf()["V85_log_page_requests"]["value"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone()
}

fn gate() -> Vec<u8> {
    hx(&inputs()["gate bytes"])[1..].to_vec()
}

fn door_pk() -> Vec<u8> {
    let s: [u8; 32] = hx(&inputs()["door seed (V18)"]).try_into().unwrap();
    ktk::xwing::public_key(&s).unwrap().to_vec()
}

fn holder() -> Keypair {
    Keypair::from_seed(&hx(&inputs()["holder seed"]).try_into().unwrap())
}

const T: u64 = 1_795_000_800;

/// a try: time, cursor, filter, filter key, from, to
fn request_in(time: u64, cursor: u64, filter: u32, key: &[u8], from: u64, to: u64) -> Vec<u8> {
    let i = inputs();
    Writer::default()
        .bytes(&hx(&i["cid"]))
        .bytes(&door_pk())
        .u32(i["day"].as_u64().unwrap() as u32)
        .u32(1)
        .bytes(&gate())
        .bytes(&hx(&i["holder seed"]))
        .u64(time)
        .u64(cursor)
        .u32(filter)
        .bytes(key)
        .u64(from)
        .u64(to)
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

fn page_in(holder: &[u8], request: &[u8], now: u64, may: u32, seen: &[u8], log: &[Vec<u8>]) -> Vec<u8> {
    let i = inputs();
    Writer::default()
        .bytes(&hx(&i["cid"]))
        .bytes(&hx(&i["term key 1 seed (V5)"]))
        .bytes(holder)
        .bytes(request)
        .u64(now)
        .u32(may)
        .bytes(seen)
        .bytes(&hx(&i["head (the V5 requests entry)"])[..14])
        .bytes(&hx(&i["head (the V5 requests entry)"])[14..])
        .list(log.iter().map(Vec::as_slice))
        .done()
        .to_vec()
}

fn page_open_in(seed: &[u8], request: &[u8], term: &[u8], sealed: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(&hx(&inputs()["cid"]))
        .bytes(seed)
        .bytes(request)
        .bytes(term)
        .bytes(sealed)
        .done()
        .to_vec()
}

fn f(e: Ext, inp: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(e, inp).map(|o| fields(&o))
}

fn le32(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}

fn le64(x: u64) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}

fn entry(seq: u64, time: u64, kind: u8, subject: [u8; 32]) -> Vec<u8> {
    Entry {
        seq,
        time,
        request_id: [seq as u8; 16],
        kind,
        actor: [7; 8],
        subject,
        value: 0,
        text: Vec::new(),
        reason: Vec::new(),
    }
    .encode()
}

/// the 12 entries of a small log, seq 1 to 12, about two members
fn log() -> Vec<Vec<u8>> {
    (1..=12u64)
        .map(|s| entry(s, T - 1000 + s, 5, [if s % 2 == 0 { 0xaa } else { 0xbb }; 32]))
        .collect()
}

#[test]
fn a_try_goes_to_the_keeper_and_its_page_comes_back() {
    let i = inputs();
    let t = f(ktk_log_request, &request_in(T, 0, 0, &[0; 32], 0, 0)).unwrap();
    assert_eq!(t.len(), 8);
    let (content, request, hash, id, seed, _secret, tag, kid) =
        (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5], &t[6], &t[7]);
    assert_eq!((content.len(), request.len()), (3_584, 1_435));
    assert_eq!(kid, &hx(&i["door key id"]));
    // a join's reader gives 10, the moderator reader 6: the keeper then asks the log reader
    assert_eq!(ffi(ktk_door_open, &open_in(content)), Err(KTK_ERR_REFUSED_TYPE));
    assert_eq!(ffi(ktk_mod_open, &open_in(content)), Err(KTK_ERR_VALUE));
    let o = f(ktk_log_open, &open_in(content)).unwrap();
    assert_eq!(o.len(), 14);
    assert_eq!(&o[0], request);
    assert_eq!(&o[1], hash);
    assert_eq!(o[2], ktk::label::kid(&holder().public()).to_vec());
    assert_eq!(&o[3], id);
    assert_eq!(o[4], le64(T));
    assert_eq!((o[5].clone(), o[6].clone()), (le64(0), le32(0)));
    assert_eq!(o[10], le32(i["day"].as_u64().unwrap() as u32));
    assert_eq!(&o[11], tag);
    assert_eq!((o[12].clone(), o[13].clone()), (le32(1), gate()));
    // the keeper's page: the 8 newest of 12, next cursor 4
    let hp = holder().public();
    let p = f(ktk_log_page, &page_in(&hp, request, T + 5, 1, &[], &log())).unwrap();
    assert_eq!(p.len(), 6);
    assert_eq!((p[0].clone(), p[1].clone()), (le32(1), le32(0)));
    assert_eq!(p[2].len(), 2_048);
    assert_eq!(&p[3], tag);
    assert_eq!((p[4].clone(), p[5].clone()), (le32(8), le64(4)));
    let term = hx(&i["term key 1"]);
    let b = f(ktk_log_page_open, &page_open_in(seed, request, &term, &p[2])).unwrap();
    assert_eq!(b.len(), 7);
    assert_eq!((b[0].clone(), b[1].clone()), (le32(1), le32(0)));
    let head = hx(&i["head (the V5 requests entry)"]);
    assert_eq!([b[2].clone(), b[3].clone()].concat(), head);
    assert_eq!((b[4].clone(), b[5].clone()), (le64(T + 5), le64(4)));
    let got = fields(&b[6]);
    let want: Vec<Vec<u8>> = log().into_iter().rev().take(8).collect();
    assert_eq!(got, want);
    // the next page from cursor 4, about one member, with bounds
    let t2 = f(ktk_log_request, &request_in(T, 4, 1, &[0xaa; 32], T - 998, T)).unwrap();
    let p2 = f(ktk_log_page, &page_in(&hp, &t2[1], T, 1, &[], &log())).unwrap();
    assert_eq!((p2[4].clone(), p2[5].clone()), (le32(2), le64(0)));
    let b2 = f(ktk_log_page_open, &page_open_in(&t2[4], &t2[1], &term, &p2[2])).unwrap();
    assert_eq!(fields(&b2[6]), vec![log()[3].clone(), log()[1].clone()]);
    // two tries share no key, secret, id or tag
    let u = f(ktk_log_request, &request_in(T, 0, 0, &[0; 32], 0, 0)).unwrap();
    for k in 3..7 {
        assert_ne!(t[k], u[k]);
    }
}

#[test]
fn the_keeper_checks_in_order() {
    let hp = holder().public();
    let t = f(ktk_log_request, &request_in(T, 0, 0, &[0; 32], 0, 0)).unwrap();
    let (request, id) = (&t[1], &t[3]);
    let verdict = |now: u64, may: u32, seen: &[u8]| {
        f(ktk_log_page, &page_in(&hp, request, now, may, seen, &log()))
            .map(|p| (p[0].clone(), p[1].clone(), p[4].clone()))
    };
    let refused = |r: u32| Ok((le32(2), le32(r), le32(0)));
    // another key or a bent signature: no answer
    let other = Keypair::from_seed(&[0xe1; 32]).public();
    assert_eq!(
        ffi(ktk_log_page, &page_in(&other, request, T, 1, &[], &[])),
        Err(KTK_ERR_SIGNER)
    );
    let mut bent = request.clone();
    bent[1_434] ^= 1;
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, &bent, T, 1, &[], &[])),
        Err(KTK_ERR_SIGNATURE)
    );
    // time: 3 h ahead is fine, more is reason 4; an hour old is fine, more is reason 5
    assert_eq!(verdict(T - 3 * 3600, 1, &[]).unwrap().0, le32(1));
    assert_eq!(verdict(T - 3 * 3600 - 1, 1, &[]), refused(4));
    assert_eq!(verdict(T + 3600, 1, &[]).unwrap().0, le32(1));
    assert_eq!(verdict(T + 3601, 1, &[]), refused(5));
    // a seen id: no answer, unless the time refuses it first
    let seen = [[9u8; 16].to_vec(), id.clone()].concat();
    assert_eq!(verdict(T, 1, &seen), Err(KTK_ERR_VALUE));
    assert_eq!(verdict(T + 3601, 1, &seen), refused(5));
    assert_eq!(verdict(T, 1, &[9; 16]).unwrap().0, le32(1));
    // no bit 10: reason 1, after time
    assert_eq!(verdict(T, 0, &[]), refused(1));
    assert_eq!(verdict(T + 3601, 0, &[]), refused(5));
    assert_eq!(verdict(T, 2, &[]), Err(KTK_ERR_VALUE));
    // a refused page opens to nothing
    let p = f(ktk_log_page, &page_in(&hp, request, T, 0, &[], &log())).unwrap();
    let b = f(
        ktk_log_page_open,
        &page_open_in(&t[4], request, &hx(&inputs()["term key 1"]), &p[2]),
    )
    .unwrap();
    assert_eq!(
        (b[0].clone(), b[1].clone(), b[6].clone()),
        (le32(2), le32(1), vec![])
    );
    // the log: a seq twice is 8, an entry with a reason 6 (no reasons yet), a bad entry its code
    let mut twice = log();
    twice.push(log()[0].clone());
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, request, T, 1, &[], &twice)),
        Err(KTK_ERR_ORDER)
    );
    let mut why = log()[0].clone();
    *why.last_mut().unwrap() = 4;
    why.extend_from_slice(b"spam");
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, request, T, 1, &[], &[why])),
        Err(KTK_ERR_VALUE)
    );
    let mut kind0 = log()[0].clone();
    kind0[32] = 0;
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, request, T, 1, &[], &[kind0])),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, request, T, 1, &[1; 15], &[])),
        Err(KTK_ERR_FRAMING)
    );
}

#[test]
fn v85_contents_open_and_v86_pages_read_back() {
    let v = vf();
    let i = inputs();
    for name in ["all", "about"] {
        let r = req(name);
        let o = f(ktk_log_open, &open_in(&hx(&r["door content"]))).unwrap();
        assert_eq!(o[0], hx(&r["request"]));
        assert_eq!(o[1], hx(&r["request hash"]));
        assert_eq!(o[2], hx(&i["holder kid"]));
        assert_eq!(o[3], hx(&r["request id"]));
        assert_eq!(o[5], le64(r["cursor"].as_u64().unwrap()));
        assert_eq!(o[7], hx(&r["fkey"]));
        assert_eq!(o[11], hx(&r["reply tag"]));
    }
    let term = hx(&i["term key 1"]);
    for p in v["V86_admin_log_pages"]["value"]["pages"].as_array().unwrap() {
        let r = req(p["request"].as_str().unwrap());
        let b = f(
            ktk_log_page_open,
            &page_open_in(
                &hx(&r["reply seed"]),
                &hx(&r["request"]),
                &term,
                &hx(&p["sealed page"]),
            ),
        )
        .unwrap();
        assert_eq!(b[0], le32(p["verdict"].as_u64().unwrap() as u32));
        assert_eq!(b[1], le32(p["reason"].as_u64().unwrap() as u32));
        assert_eq!(b[4], le64(p["time"].as_u64().unwrap()));
        assert_eq!(b[5], le64(p["next cursor"].as_u64().unwrap()));
        let want: Vec<Vec<u8>> = p["entries"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(fields(&b[6]), want);
        // another term key or another request's seed
        assert_eq!(
            ffi(
                ktk_log_page_open,
                &page_open_in(
                    &hx(&r["reply seed"]),
                    &hx(&r["request"]),
                    &Keypair::from_seed(&[3; 32]).public(),
                    &hx(&p["sealed page"]),
                ),
            ),
            Err(KTK_ERR_SIGNER)
        );
        let mut short = hx(&p["sealed page"]);
        short.pop();
        assert_eq!(
            ffi(
                ktk_log_page_open,
                &page_open_in(&hx(&r["reply seed"]), &hx(&r["request"]), &term, &short),
            ),
            Err(KTK_ERR_PADDING)
        );
    }
}

#[test]
fn the_holder_side_refuses_what_is_out_of_rule() {
    // a filter or bound out of rule never leaves the holder
    assert_eq!(
        ffi(ktk_log_request, &request_in(T, 0, 3, &[1; 32], 0, 0)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_log_request, &request_in(T, 0, 0, &[1; 32], 0, 0)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_log_request, &request_in(T, 0, 1, &[0; 32], 0, 0)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_log_request, &request_in(T, 0, 0, &[0; 32], 5, 4)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_log_request, &request_in(T, 0, 256, &[0; 32], 0, 0)),
        Err(KTK_ERR_VALUE)
    );
    // a join content and a moderator content are no log requests
    let d = load("door/door.json");
    let c = hx(&d["V21b_door_requests"]["value"]["seals"][0]["door content"]);
    assert_eq!(ffi(ktk_log_open, &open_in(&c)), Err(KTK_ERR_VALUE));
    let m = load("modroute/modroute.json");
    let c = hx(&m["V72_moderator_requests"]["value"]["requests"][0]["door content"]);
    assert_eq!(ffi(ktk_log_open, &open_in(&c)), Err(KTK_ERR_VALUE));
    // the request field takes exactly 1,435 B
    let r = hx(&req("all")["request"]);
    let hp = holder().public();
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, &r[..1_434], T, 1, &[], &[])),
        Err(KTK_ERR_TRUNCATED)
    );
    let long = [r.clone(), vec![0]].concat();
    assert_eq!(
        ffi(ktk_log_page, &page_in(&hp, &long, T, 1, &[], &[])),
        Err(KTK_ERR_TRAILING)
    );
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let v = vf();
    let i = inputs();
    let r = req("about");
    let p = &v["V86_admin_log_pages"]["value"]["pages"][2];
    let hp = holder().public();
    let entries: Vec<Vec<u8>> = p["entries"].as_array().unwrap().iter().map(hx).collect();
    vec![
        (
            "log_request",
            ktk_log_request as Ext,
            request_in(T, 40, 1, &hx(&i["about key"]), T - 86_400, T - 3_600),
        ),
        ("log_open", ktk_log_open, open_in(&hx(&r["door content"]))),
        (
            "log_page",
            ktk_log_page,
            page_in(&hp, &hx(&r["request"]), T + 60, 1, &[1; 16], &entries),
        ),
        (
            "log_page_open",
            ktk_log_page_open,
            page_open_in(
                &hx(&r["reply seed"]),
                &hx(&r["request"]),
                &hx(&i["term key 1"]),
                &hx(&p["sealed page"]),
            ),
        ),
    ]
}
