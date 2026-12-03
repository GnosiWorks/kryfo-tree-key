#![allow(dead_code)]
use super::*;
use kryfo_ktk::entry::{self, Entry, Header, Prefix, Trailer, types};
use kryfo_ktk::label::h;
use kryfo_ktk::owner::{self, Genesis};
use kryfo_ktk::request::{self, Action, Request};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart, Vote};
use kryfo_ktk::types::{Head, Pos};

pub struct Keys {
    pub o0: Keypair,
    pub tk1: Keypair,
    pub tk2: Keypair,
    pub adm: Vec<Keypair>,
}

pub fn keys(v: &V) -> Keys {
    let k = v.two("keys");
    Keys {
        o0: Keypair::from_seed(&a32(&k["O_0 seed"])),
        tk1: Keypair::from_seed(&a32(&k["term key 1 seed"])),
        tk2: Keypair::from_seed(&a32(&k["term key 2 seed"])),
        adm: k["admin seeds K,A,B,C"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| Keypair::from_seed(&a32(s)))
            .collect(),
    }
}

pub fn genesis(v: &V) -> (Genesis, Entry) {
    let g = Genesis::parse(&hx(&v.two("genesis")["body"])).unwrap();
    let e = owner::build_genesis(&g, &keys(v).o0);
    (g, e)
}

pub fn owner_start_fields(v: &V) -> TermStart {
    let k = keys(v);
    let (_, ge) = genesis(v);
    TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: k.tk1.public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: ge.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    }
}

pub fn owner_start(v: &V) -> Entry {
    let (g, ge) = genesis(v);
    let h = StartHeader {
        cid: g.cid(),
        rotations: 0,
        term: 1,
        base: ge.id(),
        time: T1_TIME,
        epoch: [0u8; 32],
        period: 0,
    };
    term::build_owner_start(&h, &owner_start_fields(v), &keys(v).o0)
}

pub struct Chain {
    pub genesis: Entry,
    pub owner_start: Entry,
    pub rekey: Entry,
    pub requests: Entry,
    pub requests_b: Entry,
    pub quorum: Entry,
    pub later: Vec<Entry>,
}

pub fn rekey(v: &V) -> Entry {
    let r = v.two("rekey");
    Entry::parse(&wire_of(&hx(&r["header"]), &hx(&r["body"]), &hx(&r["signature"]))).unwrap()
}

pub fn log_key(v: &V) -> [u8; 32] {
    a32(&v.two("key_schedule_E1")["log"])
}

pub fn ban_request(v: &V) -> Request {
    let k = keys(v);
    let (g, _) = genesis(v);
    let os = owner_start(v);
    Request::sign(
        &k.adm[1],
        g.cid(),
        Head {
            pos: Pos::new(0, 1, 0),
            id: os.id(),
        },
        REQ_TIME,
        seq(0x10),
        Action::Ban {
            delete_all: false,
            heads: vec![h(&[b"line head of some member"])],
        },
    )
}

pub fn requests_entry(v: &V, time: u64, salt: [u8; 16]) -> Entry {
    let (g, _) = genesis(v);
    let e1 = rekey(v).id();
    let pt = request::encode_requests(&[ban_request(v)]);
    let p = Prefix {
        etype: types::REQUESTS,
        flags: 0,
        cid: g.cid(),
        pos: Pos::new(0, 1, 2),
        prev: e1,
        time,
        epoch: e1,
        period: 0,
        signer: keys(v).tk1.kid(),
    };
    entry::build_sealed(p, &log_key(v), &salt, &pt, &keys(v).tk1)
}

pub fn quorum(v: &V) -> (Entry, Vec<u8>, [u8; 64], [u8; 64]) {
    let k = keys(v);
    let (g, _) = genesis(v);
    let rq = requests_entry(v, REQ_TIME + 5, seq(0x31));
    let fields = term::vote_fields(
        &g.cid(),
        0,
        2,
        &k.adm[1].public(),
        &k.tk2.public(),
        &rq.id(),
        Reason::Silence,
    );
    let vb = Vote::sign(&k.adm[2], fields.clone());
    let vc = Vote::sign(&k.adm[3], fields.clone());
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: k.adm[1].public(),
        term_key: k.tk2.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid: g.cid(),
        rotations: 0,
        term: 2,
        base: rq.id(),
        time: REQ_TIME + 7 * 3600,
        epoch: rekey(v).id(),
        period: 0,
    };
    let tr = Trailer {
        votes: vec![(1, vb.sig), (2, vc.sig)],
        ..Default::default()
    };
    (
        term::build_quorum_start(&h, &ts, &k.adm[1], tr),
        fields,
        vb.sig,
        vc.sig,
    )
}

pub fn sealed_from(v: &V, x: &serde_json::Value) -> Entry {
    let header = Header::parse(&hx(&x["header"])).unwrap();
    let body = hx(&x["body (salt || ct)"]);
    let salt: [u8; 16] = body[..16].try_into().unwrap();
    let e = entry::build_sealed(
        header.prefix,
        &log_key(v),
        &salt,
        &hx(&x["plaintext"]),
        &keys(v).tk1,
    );
    assert_eq!(e.body, body);
    assert_eq!(e.header.encode().to_vec(), hx(&x["header"]));
    assert_eq!(e.id().to_vec(), hx(&x["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&x["signature"]));
    if let Some(w) = x.get("wire") {
        assert_eq!(e.encode(), hx(w));
        assert_eq!(e.encode().len() as u64, x["wire length"].as_u64().unwrap());
    }
    assert_eq!(
        entry::open_body(&log_key(v), &e.header, &e.body)
            .unwrap()
            .to_vec(),
        hx(&x["plaintext"])
    );
    if let Some(k) = x.get("entry key") {
        assert_eq!(
            entry::entry_key(&log_key(v), &salt, &header.prefix.cid, header.prefix.pos).to_vec(),
            hx(k)
        );
    }
    e
}

pub fn chain(v: &V) -> Chain {
    let mut later = vec![sealed_from(v, v.three("V25_checkpoint"))];
    later.push(sealed_from(v, v.three("V27_dispute")));
    later.push(sealed_from(v, v.three("V30_continuity")));
    later.push(sealed_from(v, &v.five("V36_lift_ban")["requests entry"]));
    later.push(sealed_from(v, &v.five("V36_lift_ban")["checkpoint"]));
    Chain {
        genesis: genesis(v).1,
        owner_start: owner_start(v),
        rekey: rekey(v),
        requests: requests_entry(v, REQ_TIME + 5, seq(0x31)),
        requests_b: {
            let mut s: [u8; 16] = seq(0x31);
            s.reverse();
            requests_entry(v, REQ_TIME + 6, s)
        },
        quorum: quorum(v).0,
        later,
    }
}
