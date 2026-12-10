//! V85 to V87 (vectors/adminlog/adminlog.json): admin log pages over the moderator route (7.1a point 10). the
//! library makes the requests, door contents, pages and seals again byte for byte from the model's seeds and
//! randomness, opens them back, and refuses every V87 case with the model's error
mod common;

use common::*;
use kryfo_ktk::adminlog::{self, Entry, LogRequest, Page, Query};
use kryfo_ktk::codec::Reader;
use kryfo_ktk::door::DoorContent;
use kryfo_ktk::label::{h, kid, lbl};
use kryfo_ktk::modroute::{self, DoorItem, ModRequest};
use kryfo_ktk::sig::{self, Keypair};
use kryfo_ktk::types::Head;
use kryfo_ktk::xwing;
use kryfo_ktk::{Error, Result};
use serde_json::Value;

const CONTENT: usize = 3584;
const SEALED: usize = 2048;

fn file() -> Value {
    load("adminlog/adminlog.json")
}

fn inputs(f: &Value) -> &Value {
    &f["V85_log_page_requests"]["value"]["inputs"]
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

/// the V85 request by name, made again by the library
fn request(f: &Value, name: &str) -> (Value, LogRequest) {
    let inp = inputs(f);
    let r = f["V85_log_page_requests"]["value"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone();
    let q = LogRequest::sign(
        &Keypair::from_seed(&a32(&inp["holder seed"])),
        a32(&inp["cid"]),
        &a32(&r["reply seed"]),
        a32(&r["reply secret"]),
        hx(&r["request id"]).try_into().unwrap(),
        n(&r["time"]),
        Query {
            cursor: n(&r["cursor"]),
            filter: n(&r["filt"]) as u8,
            key: a32(&r["fkey"]),
            from: n(&r["frm"]),
            to: n(&r["to"]),
        },
    )
    .unwrap();
    (r, q)
}

fn err_name<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => "taken".into(),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn v85_requests_by_the_library() {
    let f = file();
    let inp = inputs(&f);
    let cid = a32(&inp["cid"]);
    let door_seed = a32(&inp["door seed (V18)"]);
    let door_pk = xwing::public_key(&door_seed).unwrap();
    assert_eq!(h(&[&door_pk]).to_vec(), hx(&inp["door public key sha-256"]));
    let holder = a32(&inp["holder key"]);
    assert_eq!(kid(&holder).to_vec(), hx(&inp["holder kid"]));
    for name in ["all", "about"] {
        let (r, q) = request(&f, name);
        let req = hx(&r["request"]);
        assert_eq!(*q.encode(), req, "{name}");
        assert_eq!(q.hash().to_vec(), hx(&r["request hash"]), "{name}");
        assert_eq!(q.reply_tag().to_vec(), hx(&r["reply tag"]), "{name}");
        let mut hl = lbl("door request");
        hl.extend_from_slice(&req);
        assert_eq!(h(&[&hl]).to_vec(), hx(&r["request hash"]));
        // the label keeps it from verifying as anything else
        let sg: [u8; 64] = req[1371..].try_into().unwrap();
        assert_eq!(
            sig::verify(&holder, "request", &req[..1371], &sg),
            Err(Error::Signature)
        );
        // the door content again from the same gate and randomness
        let c = hx(&r["door content"]);
        assert_eq!(c.len(), CONTENT);
        let dc = DoorContent::parse(&c).unwrap();
        let mine = q
            .seal(
                &door_pk,
                hx(&inp["door key id"]).try_into().unwrap(),
                n(&inp["day"]) as u32,
                dc.gate.clone(),
                &hx(&r["randomness"]).try_into().unwrap(),
            )
            .unwrap();
        assert_eq!(mine.encode(), c, "{name}");
        // the keeper opens it, routes it as type 4 and checks the holder's signature
        let back = LogRequest::open(&dc, &door_seed, &cid).unwrap();
        assert_eq!(*back.encode(), req);
        back.verify(&holder).unwrap();
        assert_eq!(LogRequest::parse(&req).unwrap().hash(), q.hash());
        match modroute::open_door(&dc, &door_seed, &cid).unwrap() {
            DoorItem::Log(l) => assert_eq!(l.hash(), q.hash()),
            _ => panic!("type 4 read as something else"),
        }
        assert_eq!(back.check_cid(&[0x99; 32]), Err(Error::Cid));
        // the moderator reader still refuses type 4 (V74), the join reader with RefusedType
        assert_eq!(ModRequest::open(&dc, &door_seed, &cid).err(), Some(Error::Value));
        assert_eq!(
            dc.open(&door_seed, &cid).err(),
            Some(Error::RefusedType),
            "{name}"
        );
    }
}

fn head(f: &Value) -> Head {
    let b = hx(&inputs(f)["head (the V5 requests entry)"]);
    let mut r = Reader::new(&b);
    let hd = Head::read(&mut r).unwrap();
    r.finish().unwrap();
    hd
}

#[test]
fn v86_pages_by_the_library() {
    let f = file();
    let v = &f["V86_admin_log_pages"]["value"];
    let term = Keypair::from_seed(&a32(&inputs(&f)["term key 1 seed (V5)"]));
    assert_eq!(term.public(), a32(&inputs(&f)["term key 1"]));
    for p in v["pages"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap();
        let (r, q) = request(&f, p["request"].as_str().unwrap());
        let entries: Vec<Entry> = p["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Entry::parse(&hx(e)).unwrap())
            .collect();
        assert!(entries.iter().all(|e| e.reason.is_empty()), "{name}");
        let page = Page::sign(
            &term,
            &q,
            n(&p["verdict"]) as u8,
            n(&p["reason"]) as u8,
            head(&f),
            n(&p["time"]),
            n(&p["next cursor"]),
            entries.clone(),
        )
        .unwrap();
        assert_eq!(page.encode(), hx(&p["page"]), "{name}");
        let info = xwing::join_packet_info(&q.cid, &q.hash());
        assert_eq!(info, hx(&p["join packet info"]));
        let s = page.seal(&q, &hx(&p["randomness"]).try_into().unwrap()).unwrap();
        assert_eq!(s.len(), SEALED);
        assert_eq!(s, hx(&p["sealed page"]), "{name}");
        let back = Page::open(&a32(&r["reply seed"]), &q, &s, &term.public()).unwrap();
        assert_eq!(back, page, "{name}");
        // the label keeps it from verifying as a moderator answer
        let a = hx(&p["page"]);
        let sg: [u8; 64] = a[a.len() - 64..].try_into().unwrap();
        assert_eq!(
            sig::verify(&term.public(), "moderator answer", &a[..a.len() - 64], &sg),
            Err(Error::Signature)
        );
        // the keeper's pick out of a log holding these entries and others that do not fit or match
        if page.verdict == adminlog::PAGE && page.next == 0 {
            let mut log = entries.clone();
            log.push(Entry {
                seq: q.query.cursor + 1,
                ..entries[0].clone()
            });
            assert_eq!(adminlog::select(&log, &q.query).unwrap(), (entries, 0));
        }
    }
}

#[test]
fn v87_refusals_by_the_library() {
    let f = file();
    let v = &f["V87_log_route_refusals"]["value"];
    let term = a32(&inputs(&f)["term key 1"]);
    let mut seen = 0;
    for c in v["requests"].as_array().unwrap() {
        let pt = hx(&c["plaintext"]);
        let holder = a32(&c["holder key"]);
        let got = err_name(LogRequest::parse_padded(&pt).and_then(|q| q.verify(&holder)));
        assert_eq!(got, c["error"].as_str().unwrap(), "{}", c["case"]);
        seen += 1;
    }
    assert_eq!(seen, 12);
    seen = 0;
    for c in v["pages"].as_array().unwrap() {
        let (r, q) = request(&f, c["request"].as_str().unwrap());
        let padded = hx(&c["padded page"]);
        let info = xwing::join_packet_info(&q.cid, &q.hash());
        let (enc, ct) = xwing::seal(&q.reply_key, &info, &padded, &[0x5a; 64]).unwrap();
        let mut s = [enc.to_vec(), ct].concat();
        s.resize(n(&c["sealed length"]) as usize, 0);
        let got = err_name(Page::open(&a32(&r["reply seed"]), &q, &s, &term));
        assert_eq!(got, c["error"].as_str().unwrap(), "{}", c["case"]);
        seen += 1;
    }
    assert_eq!(seen, 22);
}

#[test]
fn keeper_checks() {
    let f = file();
    let (_, q) = request(&f, "all");
    let t = q.time;
    assert_eq!(q.verdict(t, true), (adminlog::PAGE, 0));
    assert_eq!(q.verdict(t + 3600, true), (adminlog::PAGE, 0));
    assert_eq!(q.verdict(t + 3601, true), (adminlog::REFUSED, adminlog::TOO_OLD));
    assert_eq!(q.verdict(t - 3 * 3600, true), (adminlog::PAGE, 0));
    assert_eq!(
        q.verdict(t - 3 * 3600 - 1, true),
        (adminlog::REFUSED, adminlog::NOT_VALID)
    );
    assert_eq!(q.verdict(t, false), (adminlog::REFUSED, adminlog::NO_PERMISSION));
    // time comes before permission
    assert_eq!(q.verdict(t + 7200, false), (adminlog::REFUSED, adminlog::TOO_OLD));
    let mut late = q.clone();
    late.time = u64::MAX;
    assert_eq!(late.verdict(0, true), (adminlog::REFUSED, adminlog::NOT_VALID));
    assert_eq!(late.verdict(u64::MAX, true), (adminlog::PAGE, 0));
    // another key under the holder's kid, or another kid
    assert_eq!(
        q.verify(&Keypair::from_seed(&[0xe1; 32]).public()),
        Err(Error::Signer)
    );
}

#[test]
fn the_pick_fills_a_page() {
    let f = file();
    let (_, q) = request(&f, "all");
    let e = |s: u64, text: usize| Entry {
        seq: s,
        time: 1_795_000_000 + s,
        request_id: [s as u8; 16],
        kind: if text > 0 { 3 } else { 4 },
        actor: [7; 8],
        subject: [9; 32],
        value: 0,
        text: vec![b'a'; text],
        reason: Vec::new(),
    };
    // 9 plain entries: 8 newest, the cursor at the 9th
    let log: Vec<Entry> = (1..=9).map(|s| e(s, 0)).collect();
    let (got, next) = adminlog::select(&log, &q.query).unwrap();
    assert_eq!(got.len(), 8);
    assert_eq!((got[0].seq, got[7].seq, next), (9, 2, 1));
    // 147 B entries: four fit in 692 B (588), the fifth does not
    let log: Vec<Entry> = (1..=6).map(|s| e(s, 64)).collect();
    let (got, next) = adminlog::select(&log, &q.query).unwrap();
    assert_eq!((got.len(), next), (4, 2));
    // a seq twice
    assert_eq!(
        adminlog::select(&[e(3, 0), e(3, 0)], &q.query).err(),
        Some(Error::Order)
    );
    // a page that would carry a reason is not signed until a reason path is decided
    let mut r = e(5, 0);
    r.reason = b"spam".to_vec();
    let term = Keypair::from_seed(&[3; 32]);
    assert_eq!(
        Page::sign(&term, &q, 1, 0, head(&f), 1, 0, vec![r]).err(),
        Some(Error::Value)
    );
    // refused carries nothing; reasons 2 and 3 are not the log's
    assert_eq!(
        Page::sign(&term, &q, 2, 1, head(&f), 1, 0, vec![e(5, 0)]).err(),
        Some(Error::Value)
    );
    for reason in [2, 3, 6] {
        assert_eq!(
            Page::sign(&term, &q, 2, reason, head(&f), 1, 0, vec![]).err(),
            Some(Error::Value)
        );
    }
    let ok = Page::sign(&term, &q, 2, 5, head(&f), 1, 0, vec![]).unwrap();
    assert_eq!(ok.encode().len(), adminlog::PAGE_FIXED);
}
