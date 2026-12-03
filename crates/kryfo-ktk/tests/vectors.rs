//! the vectors gate: every chain-side vector reproduces byte for byte.
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::certificate::Certificate;
use kryfo_ktk::codec::size_class;
use kryfo_ktk::descriptor::{Descriptor, DoorKey};
use kryfo_ktk::entry::{self, Entry};
use kryfo_ktk::evidence::{self, Evidence, Kind};
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::heartbeat::Heartbeat;
use kryfo_ktk::label::{h, kid, lbl};
use kryfo_ktk::notice::{NoticeKey, PeriodCorrection};
use kryfo_ktk::owner::{self, CommunityType, Genesis, Rotation, Transfer};
use kryfo_ktk::request::{self, Action, Request};
use kryfo_ktk::sets::{SetKind, set_root};
use kryfo_ktk::sig::{self, Keypair};
use kryfo_ktk::term::{self, LostReport, Reason, TermStart, Vote};
use kryfo_ktk::types::{Er, Head, Pos};

fn v1_labels_and_kid(v: &V) {
    assert_eq!(hex::encode(lbl("entry")), "6b746b2f3120656e74727900");
    let k = keys(v);
    assert_eq!(k.o0.public(), a32(&v.two("keys")["O_0"]));
    assert_eq!(kid(&k.o0.public()).to_vec(), hx(&v.two("keys")["kid(O_0)"]));
    assert_eq!(k.tk1.public(), a32(&v.two("keys")["term key 1"]));
    assert_eq!(k.tk2.public(), a32(&v.two("keys")["term key 2"]));
    let admins: Vec<[u8; 32]> = v.two("keys")["admin keys K,A,B,C"]
        .as_array()
        .unwrap()
        .iter()
        .map(a32)
        .collect();
    assert_eq!(k.adm.iter().map(|a| a.public()).collect::<Vec<_>>(), admins);
}

fn v2_owner_chain(v: &V) {
    let oc = v.two("owner_chain");
    let s = a32(&oc["S"]);
    let salt: [u8; 16] = hx(&oc["genesis salt"]).try_into().unwrap();
    let o0 = a32(&oc["O_0"]);
    let ml = load("mldsa/mldsa-cross.json");
    let rows = ml["keys"].as_array().unwrap();
    let mut keys_k = [[0u8; 32]; 64];
    let mut pq = [[0u8; 32]; 64];
    for k in 1..=64u32 {
        let sk = owner::owner_seed(&s, &salt, &o0, k);
        let q = owner::pq_seed(&sk);
        let row = &rows[k as usize - 1];
        assert_eq!(row["k"].as_u64().unwrap(), k as u64);
        assert_eq!(q.to_vec(), hx(&row["q_k"]));
        let pk = hx(&row["pk"]);
        assert_eq!(pk.len(), 1952);
        keys_k[k as usize - 1] = Keypair::from_seed(&sk).public();
        pq[k as usize - 1] = owner::pq_hash(&pk);
        if [1, 2, 64].contains(&k) {
            assert_eq!(sk.to_vec(), hx(&oc[format!("s_{k}").as_str()]));
            assert_eq!(
                keys_k[k as usize - 1].to_vec(),
                hx(&oc[format!("O_{k}").as_str()])
            );
            assert_eq!(q.to_vec(), hx(&oc[format!("q_{k}").as_str()]));
            assert_eq!(pq[k as usize - 1].to_vec(), hx(&oc[format!("r_{k}").as_str()]));
        }
    }
    let c = owner::chain_heads(&keys_k, &pq);
    assert_eq!(c[63].to_vec(), hx(&oc["c_64"]));
    assert_eq!(c[1].to_vec(), hx(&oc["c_2"]));
    assert_eq!(c[0].to_vec(), hx(&oc["c_1"]));
    assert_eq!(c[64], [0u8; 32]);
    // another O_0 gives another chain
    let other = v.two("owner_chain_other_O0");
    let s1b = owner::owner_seed(&s, &salt, &a32(&other["O_0"]), 1);
    assert_eq!(s1b.to_vec(), hx(&other["s_1"]));
    assert_eq!(Keypair::from_seed(&s1b).public().to_vec(), hx(&other["O_1"]));

    // rotation 1: void position (1, 2), predecessor = the genesis
    let (g, ge) = genesis(v);
    let rot = Rotation {
        owner_key: keys_k[0],
        pq: pq[0],
        next: c[1],
        void_term: 1,
        void_seq: 2,
        predecessor: ge.id(),
    };
    let r1 = v.two("owner_rotation_1");
    assert_eq!(rot.encode(), hx(&r1["body"]));
    let s1 = owner::owner_seed(&s, &salt, &o0, 1);
    let e = owner::build_rotation(&g.cid(), 1, &rot, 1_795_500_000, &s1);
    assert_eq!(e.header.encode().to_vec(), hx(&r1["header"]));
    assert_eq!(e.id().to_vec(), hx(&r1["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&r1["signature"]));
    assert_eq!(e.encode(), hx(&r1["wire"]));
    assert_eq!(e.encode().len(), 375);
    let parsed = Entry::parse(&hx(&r1["wire"])).unwrap();
    assert_eq!(
        owner::check_rotation(&parsed, &g.cid(), &g.chain_head, &ge.id()).unwrap(),
        rot
    );
    // a wrong predecessor or commitment is refused
    assert!(owner::check_rotation(&parsed, &g.cid(), &c[1], &ge.id()).is_err());
    assert!(owner::check_rotation(&parsed, &g.cid(), &g.chain_head, &[7u8; 32]).is_err());
}

fn v5_genesis(v: &V) {
    let gv = v.two("genesis");
    let (g, e) = genesis(v);
    assert_eq!(g.encode(), hx(&gv["body"]));
    assert_eq!(g.cid().to_vec(), hx(&gv["cid"]));
    assert_eq!(e.header.encode().to_vec(), hx(&gv["header"]));
    assert_eq!(e.id().to_vec(), hx(&gv["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&gv["signature"]));
    assert_eq!(e.encode().len(), 350);
    assert_eq!(g.community_type, CommunityType::PrivateTree);
    assert!(g.history_on);
    assert_eq!(
        owner::check_genesis(&Entry::parse(&e.encode()).unwrap()).unwrap(),
        g
    );
}

fn v6_v7_owner_start(v: &V) {
    let os = v.two("owner_term_start");
    let e = owner_start(v);
    assert_eq!(e.body, hx(&os["body"]));
    assert_eq!(e.header.encode().to_vec(), hx(&os["header"]));
    assert_eq!(e.id().to_vec(), hx(&os["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&os["signature"]));
    assert_eq!(e.encode(), hx(&os["wire"]));
    assert_eq!(e.encode().len(), 468);
    assert_eq!(TermStart::parse(&e.body).unwrap(), owner_start_fields(v));
    // V7: a second valid signature (another nonce) is the same entry
    let two = v.two("same_entry_two_signatures");
    assert_eq!(e.sig.to_vec(), hx(&two["signature 1"]));
    let mut e2 = e.clone();
    e2.sig = a64(&two["signature 2"]);
    assert_ne!(e2.sig, e.sig);
    assert!(e2.verify_sig(&keys(v).o0.public()).is_ok());
    assert!(e.same_entry(&e2));
    assert_eq!(e2.id().to_vec(), hx(&two["entry id (both)"]));
}

fn v8_rekey_envelope(v: &V) {
    let r = rekey(v);
    assert_eq!(r.id().to_vec(), hx(&v.two("rekey")["epoch id E1 = entry id"]));
    assert!(r.verify_sig(&keys(v).tk1.public()).is_ok());
    assert_eq!(r.pos(), Pos::new(0, 1, 1));
    assert_eq!(r.header.prefix.prev, owner_start(v).id());
}

fn v10_request_and_requests_entry(v: &V) {
    let req = ban_request(v);
    assert_eq!(req.encode(), hx(&v.two("request_ban")["bytes"]));
    assert_eq!(req.encode().len(), 212);
    assert_eq!(Request::parse(&req.encode()).unwrap(), req);
    assert!(req.verify(&keys(v).adm[1].public()).is_ok());
    let rq = v.two("requests_entry");
    let e = requests_entry(v, REQ_TIME + 5, seq(0x31));
    assert_eq!(
        request::encode_requests(core::slice::from_ref(&req)),
        hx(&rq["plaintext"])
    );
    let salt: [u8; 16] = seq(0x31);
    assert_eq!(
        entry::entry_key(&log_key(v), &salt, &e.header.prefix.cid, e.pos()).to_vec(),
        hx(&rq["entry key"])
    );
    assert_eq!(e.body, hx(&rq["body (salt || ct)"]));
    assert_eq!(e.header.encode().to_vec(), hx(&rq["header"]));
    assert_eq!(e.id().to_vec(), hx(&rq["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&rq["signature"]));
    let pt = entry::open_body(&log_key(v), &e.header, &e.body).unwrap();
    assert_eq!(request::parse_requests(&pt).unwrap(), vec![req]);
}

fn v11_quorum_start(v: &V) {
    let q = v.two("quorum_term_start");
    let (e, fields, vb, vc) = quorum(v);
    let mut vm = lbl("vote");
    vm.extend_from_slice(&fields);
    assert_eq!(vm, hx(&q["vote message"]));
    assert_eq!(vb.to_vec(), hx(&q["vote B"]));
    assert_eq!(vc.to_vec(), hx(&q["vote C"]));
    assert_eq!(e.body, hx(&q["body"]));
    assert_eq!(e.header.encode().to_vec(), hx(&q["header"]));
    assert_eq!(e.id().to_vec(), hx(&q["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&q["candidate signature"]));
    assert_eq!(e.trailer.encode(), hx(&q["trailer"]));
    assert_eq!(e.encode(), hx(&q["wire"]));
    assert_eq!(e.encode().len(), 467);
    assert_eq!(Entry::parse(&e.encode()).unwrap(), e);
}

fn v12_votes_and_evidence(v: &V) {
    let k = keys(v);
    let (g, _) = genesis(v);
    let (_, fields, vb, _) = quorum(v);
    let fv = v.two("fork_evidence_votes");
    let v1 = Vote::sign(&k.adm[2], fields);
    assert_eq!(v1.sig, vb);
    assert_eq!(v1.encode(), hx(&fv["vote 1"]));
    assert_eq!(v1.encode().len(), 208);
    let rq = requests_entry(v, REQ_TIME + 5, seq(0x31));
    let f2 = term::vote_fields(
        &g.cid(),
        0,
        2,
        &k.adm[3].public(),
        &k.tk2.public(),
        &rq.id(),
        Reason::Silence,
    );
    let v2 = Vote::sign(&k.adm[2], f2);
    assert_eq!(v2.encode(), hx(&fv["vote 2"]));
    let ev2 = evidence::encode(Kind::Votes, &g.cid(), &v1.encode(), &v2.encode());
    assert_eq!(ev2, hx(&fv["bytes"]));
    assert_eq!(ev2.len(), 458);
    let p = Evidence::parse(&ev2).unwrap();
    assert!(p.check_votes(&k.adm[2].public()).is_ok());
    assert!(p.check_votes(&k.adm[3].public()).is_err());

    // two entries at (0, 1, 2) under term key 1
    let c = chain(v);
    let item = |e: &Entry| {
        let mut x = e.header.encode().to_vec();
        x.extend_from_slice(&e.sig);
        x
    };
    let ev1 = evidence::encode(Kind::Entries, &g.cid(), &item(&c.requests), &item(&c.requests_b));
    assert_eq!(ev1, hx(&v.two("fork_evidence_entries")["bytes"]));
    assert_eq!(ev1.len(), 508);
    let p = Evidence::parse(&ev1).unwrap();
    assert!(p.check_entries(&k.tk1.public()).is_ok());
    assert!(p.check_entries(&k.tk2.public()).is_err());
    // the same header twice is not evidence
    let same = Evidence::parse(&evidence::encode(
        Kind::Entries,
        &g.cid(),
        &item(&c.requests),
        &item(&c.requests),
    ))
    .unwrap();
    assert!(same.check_entries(&k.tk1.public()).is_err());
}

fn v13_heartbeat_and_certificate(v: &V) {
    let k = keys(v);
    let (g, _) = genesis(v);
    let rq = requests_entry(v, REQ_TIME + 5, seq(0x31));
    let kcv: [u8; 16] = hx(&v.two("rekey")["KCV"]).try_into().unwrap();
    let hb = Heartbeat::sign(
        &k.tk1,
        g.cid(),
        Head {
            pos: Pos::new(0, 1, 2),
            id: rq.id(),
        },
        Er {
            epoch: rekey(v).id(),
            period: 0,
        },
        REQ_TIME + 3600,
        kcv,
        &mut 0,
    )
    .unwrap();
    assert_eq!(hb.encode(), hx(&v.two("heartbeat")["bytes"]));
    assert_eq!(hb.encode().len(), 211);
    assert_eq!(Heartbeat::parse(&hb.encode()).unwrap(), hb);
    assert!(hb.verify(&k.tk1.public()).is_ok());
    assert!(hb.verify(&k.tk2.public()).is_err());

    let mut name = [0u8; 64];
    name[..3].copy_from_slice(b"Ada");
    let mut ro = lbl("rollover");
    ro.extend_from_slice(&seq::<32>(0x70));
    let cert = Certificate {
        cid: g.cid(),
        mc: k.adm[0].public(),
        mention_commitment: h(&[b"mention key"]),
        rollover_commitment: h(&[&ro]),
        role: 5,
        term: 1,
        issued: T1_TIME,
        issuer: [0u8; 8],
        name,
        avatar_seed: seq(0x90),
        sig: [0u8; 64],
    }
    .sign(&k.tk1);
    assert_eq!(cert.encode(), hx(&v.two("certificate")["bytes"]));
    assert_eq!(cert.encode().len(), 294);
    assert_eq!(Certificate::parse(&cert.encode()).unwrap(), cert);
    assert!(cert.verify(&k.tk1.public()).is_ok());
}

fn v13_post_key(v: &V) {
    let pk = v.two("post_key");
    let (g, _) = genesis(v);
    let ck = a32(&v.two("key_schedule_E1")["content"]);
    let mut er = rekey(v).id().to_vec();
    er.extend_from_slice(&0u32.to_be_bytes());
    let k = kryfo_ktk::label::hkdf(
        &ck,
        &[],
        "post",
        &[&g.cid(), &hx(&pk["stream id"]), &er, &hx(&pk["post id"])],
    );
    assert_eq!(k.to_vec(), hx(&pk["K_post"]));
    assert_eq!(
        kryfo_ktk::label::hmac(&k, &[&lbl("commit")]).to_vec(),
        hx(&pk["commitment"])
    );
    let rq = requests_entry(v, REQ_TIME + 5, seq(0x31));
    assert_eq!(
        rq.id()[..16].to_vec(),
        hx(&pk["head prefix (first 16 B of the head entry id)"])
    );
}

fn v14_ed25519_edges(v: &V) {
    assert_eq!(
        v.two("ed25519_L"),
        "0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"
    );
    for e in v.two("ed25519_small_order_canonical").as_array().unwrap() {
        assert!(sig::check_key(&a32(e)).is_err());
    }
    for e in v.two("ed25519_small_order_noncanonical").as_array().unwrap() {
        assert!(sig::check_key(&a32(e)).is_err());
    }
    let sl = v.two("ed25519_S_plus_L");
    assert!(sig::verify_raw(&a32(&sl["pub"]), &hx(&sl["msg"]), &a64(&sl["sig"])).is_err());
    // the same message under the plain signature verifies
    let os = owner_start(v);
    assert!(sig::verify_raw(&a32(&sl["pub"]), &hx(&sl["msg"]), &os.sig).is_ok());
    let mixed = v.two("ed25519_mixed_order_A");
    let pubk = a32(&mixed["pub"]);
    assert!(sig::check_key(&pubk).is_ok(), "mixed order passes steps 1 and 2");
    for (_, case) in mixed["cases"].as_object().unwrap() {
        let want = case["rule"][0].as_bool().unwrap();
        assert_eq!(
            sig::verify_raw(&pubk, &hx(&case["msg"]), &a64(&case["sig"])).is_ok(),
            want
        );
    }
    assert!(sig::check_key(&a32(&v.two("ed25519_small_order_A_refused")["pub"])).is_err());
    let r = a32(&v.two("ed25519_noncanonical_R_example")["R"]);
    let mut bad = os.sig;
    bad[..32].copy_from_slice(&r);
    assert!(sig::verify(&keys(v).o0.public(), "entry sig", &os.header.encode(), &bad).is_err());
}

fn v15_cctv_and_speccheck(_v: &V) {
    let d = load("ed25519/ed-inputs.json");
    let mut accepted = 0;
    for c in d["vectors"].as_array().unwrap() {
        let key: [u8; 32] = a32(&c["key"]);
        let sg: [u8; 64] = a64(&c["sig"]);
        let ok = sig::verify_raw(&key, &hx(&c["msg"]), &sg).is_ok();
        assert_eq!(ok, c["rule_2_1"].as_bool().unwrap(), "{}", c["id"]);
        accepted += ok as usize;
    }
    assert_eq!(d["vectors"].as_array().unwrap().len(), 929);
    assert_eq!(accepted, 45);
    for k in d["keys"].as_array().unwrap() {
        assert!(sig::check_key(&a32(&k["key"])).is_err(), "{}", k["id"]);
    }
}

/// a descriptor that carries rotation 1 while its owner start is at count 0 (Amendment 16): rebuilt byte for
/// byte; a rotation whose void position voids that start makes it refused, and a descriptor from the retired
/// key with no rotation is not newer (11.2). The void also reaches an owner-signed lost report in a quorum
/// start, never the keeper admin's; a start at a newer count is newer at a lower term; a start at a count
/// above the rotations carried is refused
fn v43_descriptor_window(v: &V) {
    let x = v.eight("V43_descriptor_window");
    let bytes = hx(&x["descriptor"]);
    let d = Descriptor::parse(&bytes).unwrap();
    assert_eq!(d.rotations.len(), 1);
    assert_eq!(d.starts[0].pos().rotations, 0);
    let mut again = d.clone();
    assert_eq!(again.sign(&keys(v).tk1), bytes);
    assert_eq!(h(&[&bytes]).to_vec(), hx(&x["sha-256"]));
    assert_eq!(
        Descriptor::parse(&hx(&x["refused"])).map(|_| ()),
        Err(error_named(x["error"].as_str().unwrap()))
    );
    let older = Descriptor::parse(&hx(&x["not newer"])).unwrap();
    assert_eq!(older.is_newer_than(&d), Err(Error::NotNewer));
    assert_eq!(d.is_newer_than(&older), Ok(()));
    assert_eq!(
        Descriptor::parse(&hx(&x["report voided"])).map(|_| ()),
        Err(error_named(x["report voided error"].as_str().unwrap()))
    );
    let admin = Descriptor::parse(&hx(&x["admin report"])).unwrap();
    assert_eq!(admin.starts.len(), 2);
    let c0 = Descriptor::parse(&hx(&x["count 0 start"])).unwrap();
    let c1 = Descriptor::parse(&hx(&x["count 1 start"])).unwrap();
    assert!(c1.starts[0].pos().term < c0.starts[0].pos().term);
    assert_eq!(c1.is_newer_than(&c0), Ok(()));
    assert_eq!(c0.is_newer_than(&c1), Err(Error::NotNewer));
    assert_eq!(
        Descriptor::parse(&hx(&x["count above"])).map(|_| ()),
        Err(error_named(x["count above error"].as_str().unwrap()))
    );
}

/// O_1 of the V2 chain, from S
fn o1_seed(v: &V) -> [u8; 32] {
    let oc = v.two("owner_chain");
    *owner::owner_seed(
        &a32(&oc["S"]),
        &hx(&oc["genesis salt"]).try_into().unwrap(),
        &a32(&oc["O_0"]),
        1,
    )
}

/// the V44 new owner: O'_0, and the new chain heads c'_1 to c'_65 from S', the new salt and the listed r'_j
/// O'_0, S', the new salt, r'_1 to r'_64 and c'_1 to c'_65
type NewChain = (Keypair, [u8; 32], [u8; 16], [[u8; 32]; 64], Vec<[u8; 32]>);

fn v44_new_chain(v: &V) -> NewChain {
    let x = v.nine("V44_owner_transfer");
    let inp = &x["inputs"];
    let o0 = Keypair::from_seed(&a32(&inp["O'_0 seed"]));
    let s = a32(&inp["S'"]);
    let salt: [u8; 16] = hx(&inp["new salt"]).try_into().unwrap();
    let mut pq = [[0u8; 32]; 64];
    let r = x["new chain"]["r'"].as_array().unwrap();
    assert_eq!(r.len(), 64);
    for (j, y) in r.iter().enumerate() {
        pq[j] = a32(y);
    }
    let c = owner::seed_chain(&s, &salt, &o0.public(), &pq);
    (o0, s, salt, pq, c)
}

/// the V44 transfer with its pin, built here from the inputs
fn v44_transfer(v: &V) -> Entry {
    let x = v.nine("V44_owner_transfer");
    let inp = &x["inputs"];
    let (o0, _, salt, _, c) = v44_new_chain(v);
    let oc = v.two("owner_chain");
    let (g, ge) = genesis(v);
    let os = owner_start(v);
    let t = Transfer {
        revealed: a32(&oc["O_1"]),
        pq: a32(&oc["r_1"]),
        next: a32(&oc["c_2"]),
        base: Head {
            pos: Pos::new(0, 1, 0),
            id: os.id(),
        },
        predecessor: ge.id(),
        new_owner: o0.public(),
        new_head: c[0],
        new_salt: salt,
    };
    let time = inp["transfer time"].as_u64().unwrap();
    let tid = t.entry_id(&g.cid(), 1, time);
    let k = keys(v);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&a32(&inp["pin term key seed"])).public(),
        relay_write_key: seq(0xE0),
        owner: Some(term::OwnerFields {
            pinned_rotation: tid,
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let sh = term::StartHeader {
        cid: g.cid(),
        rotations: 1,
        term: 2,
        base: os.id(),
        time: inp["pin time"].as_u64().unwrap(),
        epoch: [0u8; 32],
        period: 0,
    };
    let pin = term::build_owner_start(&sh, &ts, &o0);
    owner::build_transfer(&g.cid(), 1, &t, time, &o1_seed(v), pin).unwrap()
}

fn v44_owner_transfer(v: &V) {
    let x = v.nine("V44_owner_transfer");
    let nc = &x["new chain"];
    let (o0, s, salt, pq, c) = v44_new_chain(v);
    assert_eq!(o0.public().to_vec(), hx(&nc["O'_0"]));
    assert_eq!(c[0].to_vec(), hx(&nc["c'_1"]));
    assert_eq!(c[1].to_vec(), hx(&nc["c'_2"]));
    assert_eq!(c[63].to_vec(), hx(&nc["c'_64"]));
    let s1 = owner::owner_seed(&s, &salt, &o0.public(), 1);
    assert_eq!(s1.to_vec(), hx(&nc["s'_1"]));
    assert_eq!(Keypair::from_seed(&s1).public().to_vec(), hx(&nc["O'_1"]));
    assert_eq!(owner::pq_seed(&s1).to_vec(), hx(&nc["q'_1"]));
    let e = v44_transfer(v);
    let xt = &x["transfer"];
    let pin = e.trailer.pin.as_ref().unwrap();
    assert_eq!(pin.encode(), hx(&x["pin"]["wire"]));
    assert_eq!(pin.id().to_vec(), hx(&x["pin"]["entry id"]));
    assert_eq!(e.body, hx(&xt["body"]));
    assert_eq!(e.header.encode().to_vec(), hx(&xt["header"]));
    assert_eq!(e.id().to_vec(), hx(&xt["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&xt["signature"]));
    assert_eq!(e.trailer.encode(), hx(&xt["trailer"]));
    assert_eq!(e.encode(), hx(&xt["wire"]));
    assert_eq!(
        (e.encode().len() - e.trailer.encode().len()) as u64,
        xt["wire length, empty trailer"].as_u64().unwrap()
    );
    let t = Transfer::parse(&e.body).unwrap();
    owner::check_successor_file(&s, &pq, &t).unwrap();
    let vp: Vec<u64> = xt["void position"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect();
    let void = t.void_pos().unwrap();
    assert_eq!(vec![void.rotations as u64, void.term as u64, void.seq], vp);
    // on the chain: the pin is the start in force, then rotation 2 reveals O'_1 on the transfer
    let (g, ge) = genesis(v);
    let mut st = Store::new(g.cid());
    for w in [ge.encode(), owner_start(v).encode(), e.encode()] {
        st.insert(&w).unwrap();
    }
    let now = x["inputs"]["rotation 2 time"].as_u64().unwrap() + 86_400;
    let state = resolve(&st, now).unwrap();
    assert_eq!(state.term_start, Some(pin.id()));
    assert_eq!(state.owners.voids[1], Some(void));
    let rot = Rotation {
        owner_key: Keypair::from_seed(&s1).public(),
        pq: pq[0],
        next: c[1],
        void_term: 3,
        void_seq: 0,
        predecessor: e.id(),
    };
    let r2 = owner::build_rotation(
        &g.cid(),
        2,
        &rot,
        x["inputs"]["rotation 2 time"].as_u64().unwrap(),
        &s1,
    );
    assert_eq!(r2.encode(), hx(&x["rotation 2"]["wire"]));
    assert_eq!(r2.id().to_vec(), hx(&x["rotation 2"]["entry id"]));
    st.insert(&r2.encode()).unwrap();
    let state = resolve(&st, now).unwrap();
    assert_eq!(state.owners.newest, 2);
    assert_eq!(state.owners.keys[2], rot.owner_key);
    assert_eq!(state.term_start, Some(pin.id()));
}

fn v45_transfer_refusals(v: &V) {
    let x = v.nine("V45_transfer_refusals");
    let oc = v.two("owner_chain");
    let (g, ge) = genesis(v);
    let o0 = keys(v).o0.public();
    let cases = x["transfers"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        let got = Entry::parse(&hx(&c["wire"])).and_then(|e| {
            owner::check_transfer_pinned(&e, &g.cid(), &a32(&oc["c_1"]), &ge.id(), &o0).map(|_| ())
        });
        assert_eq!(
            got,
            Err(error_named(c["error"].as_str().unwrap())),
            "{}",
            c["case"]
        );
    }
    let xt = v44_transfer(v);
    let (_, _, _, _, c) = v44_new_chain(v);
    let r = Entry::parse(&hx(&x["old chain rotation 2 on the transfer"])).unwrap();
    assert_eq!(
        owner::check_rotation(&r, &g.cid(), &c[0], &xt.id()).map(|_| ()),
        Err(error_named(x["old chain rotation error"].as_str().unwrap()))
    );
    let os = Entry::parse(&hx(&x["owner start at count 1 by O_1"])).unwrap();
    let tid = xt.id();
    let named = |i: &kryfo_ktk::types::Id| *i == tid;
    let ctx = term::OwnerContext {
        cid: &g.cid(),
        owner_key: &Transfer::parse(&xt.body).unwrap().new_owner,
        base_term: None,
        pinned_ok: &named,
    };
    assert_eq!(
        term::check_owner_start(&os, &ctx).map(|_| ()),
        Err(error_named(x["owner start error"].as_str().unwrap()))
    );
    // the 0.6 refusals that took tag 4 and kind 3 as unknown: still refused, now for what tag 4 and kind 3 are.
    // Their bytes are rebuilt from V11 and V12, so every byte is compared
    let q = v.two("quorum_term_start");
    let mut tag4 = hx(&q["wire"]);
    let at = tag4.len() - hx(&q["trailer"]).len();
    assert_eq!(tag4[at], 2);
    tag4[at] = 4;
    assert_eq!(hx(&x["old 0.6 tag 4"]), tag4);
    let mut kind3 = hx(&v.two("fork_evidence_entries")["bytes"]);
    assert_eq!(kind3[1], 1);
    kind3[1] = 3;
    assert_eq!(hx(&x["old 0.6 kind 3"]), kind3);
    assert_eq!(
        Entry::parse(&hx(&x["old 0.6 tag 4"])).map(|_| ()),
        Err(error_named(x["old 0.6 tag 4 error"].as_str().unwrap()))
    );
    assert_eq!(
        Evidence::parse(&hx(&x["old 0.6 kind 3"])).and_then(|e| e.owner_steps().map(|_| ())),
        Err(error_named(x["old 0.6 kind 3 error"].as_str().unwrap()))
    );
    // kind 3 may carry a transfer without its pin, still one step per id and no other trailer
    let k3 = x["kind 3"].as_array().unwrap();
    assert_eq!(k3.len(), 2);
    for r in k3 {
        assert_eq!(
            Evidence::parse(&hx(&r["evidence"])).and_then(|e| e.owner_steps().map(|_| ())),
            Err(error_named(r["error"].as_str().unwrap())),
            "{}",
            r["case"]
        );
    }
    let mut bare = xt.clone();
    bare.trailer = entry::Trailer::default();
    let cid = g.cid();
    let one = evidence::encode(Kind::OwnerSteps, &cid, &xt.encode(), &bare.encode());
    assert_eq!(hx(&k3[0]["evidence"]), one);
    let mut cosig = bare.clone();
    cosig.trailer.cosig = Some((seq(0x20), seq(0x28)));
    let r1 = hx(&v.two("owner_rotation_1")["wire"]);
    assert_eq!(
        hx(&k3[1]["evidence"]),
        evidence::encode(Kind::OwnerSteps, &cid, &cosig.encode(), &r1)
    );
}

fn v47_descriptor_transfer(v: &V) {
    let x = v.nine("V47_descriptor_transfer");
    let bytes = hx(&x["descriptor"]);
    let d = Descriptor::parse(&bytes).unwrap();
    let xt = v44_transfer(v);
    let mut bare = xt.clone();
    bare.trailer = entry::Trailer::default();
    assert_eq!(d.rotations, vec![bare]);
    assert_eq!(&d.starts[0], xt.trailer.pin.as_deref().unwrap());
    let tk = Keypair::from_seed(&a32(&v.nine("V44_owner_transfer")["inputs"]["pin term key seed"]));
    let mut again = d.clone();
    assert_eq!(again.sign(&tk), bytes);
    assert_eq!(h(&[&bytes]).to_vec(), hx(&x["sha-256"]));
    for k in ["refused, start at count 0", "refused, pin prev"] {
        assert_eq!(
            Descriptor::parse(&hx(&x[k])).map(|_| ()),
            Err(error_named(x[format!("{k} error")].as_str().unwrap())),
            "{k}"
        );
    }
    let old = Descriptor::parse(&hx(&x["old line"])).unwrap();
    assert_eq!(old.is_newer_than(&d), Err(Error::NotNewer));
    assert_eq!(d.is_newer_than(&old), Err(Error::NotNewer));
    let n = x["dispute count"].as_u64().unwrap();
    assert_eq!(d.owner_dispute(&old).map(u64::from), Some(n));
    assert_eq!(old.owner_dispute(&d).map(u64::from), Some(n));
    let mixed = hx(&x["mixed"]);
    let m = Descriptor::parse(&mixed).unwrap();
    assert_eq!(m.rotations.len(), 2);
    assert_eq!(m.rotations[0].etype(), entry::types::ROTATION);
    assert_eq!(m.rotations[1].etype(), entry::types::TRANSFER);
    assert_eq!(m.starts[0].pos().rotations, 2);
    assert_eq!(h(&[&mixed]).to_vec(), hx(&x["mixed sha-256"]));
}

fn v48_evidence_kind3(v: &V) {
    let x = v.nine("V48_evidence_kind3");
    let oc = v.two("owner_chain");
    let (g, ge) = genesis(v);
    let o0 = keys(v).o0.public();
    let xt = v44_transfer(v).encode();
    let r1 = hx(&v.two("owner_rotation_1")["wire"]);
    let mut bare = v44_transfer(v);
    bare.trailer = entry::Trailer::default();
    let bare = bare.encode();
    for (k, other) in [("two transfers", None), ("transfer and rotation", Some(&r1))] {
        let b = hx(&x[k]);
        assert_eq!(b.len() as u64, x[format!("{k} length")].as_u64().unwrap());
        let ev = Evidence::parse(&b).unwrap();
        assert_eq!(ev.kind, Kind::OwnerSteps);
        ev.check_owner_steps(&a32(&oc["c_1"]), &[ge.id()], &o0).unwrap();
        let (a, bb) = ev.owner_steps().unwrap();
        assert!(a.id() < bb.id());
        assert!(a.encode() == xt || bb.encode() == xt);
        if let Some(o) = other {
            assert!(a.encode() == *o || bb.encode() == *o);
            assert_eq!(evidence::encode(Kind::OwnerSteps, &g.cid(), &ev.a, &ev.b), b);
        }
        let mut s = Store::new(g.cid());
        s.insert(&ge.encode()).unwrap();
        s.insert(&owner_start(v).encode()).unwrap();
        s.insert_evidence(&b).unwrap();
        let st = resolve(&s, 1_796_000_000).unwrap();
        assert!(st.frozen);
        assert_eq!(st.term_start, None);
    }
    assert_eq!(
        Evidence::parse(&hx(&x["not evidence"])).and_then(|e| e.owner_steps().map(|_| ())),
        Err(error_named(x["not evidence error"].as_str().unwrap()))
    );
    // without the pin: evidence all the same, and it freezes the store it goes into
    let two = Evidence::parse(&hx(&x["two transfers"])).unwrap();
    let (ta, tb) = two.owner_steps().unwrap();
    let mut y = if ta.encode() == xt { tb } else { ta };
    y.trailer = entry::Trailer::default();
    for (k, want) in [
        (
            "transfer without its pin and rotation",
            (bare.clone(), r1.clone()),
        ),
        ("two transfers, one without its pin", (xt.clone(), y.encode())),
    ] {
        let b = hx(&x[k]);
        assert_eq!(b.len() as u64, x[format!("{k} length")].as_u64().unwrap());
        let ev = Evidence::parse(&b).unwrap();
        ev.check_owner_steps(&a32(&oc["c_1"]), &[ge.id()], &o0).unwrap();
        let (a, bb) = ev.owner_steps().unwrap();
        assert!(a.id() < bb.id());
        let mut got = [a.encode(), bb.encode()];
        let mut w = [want.0, want.1];
        got.sort();
        w.sort();
        assert_eq!(got, w, "{k}");
        assert_eq!(evidence::encode(Kind::OwnerSteps, &g.cid(), &ev.a, &ev.b), b);
        let mut s = Store::new(g.cid());
        s.insert(&ge.encode()).unwrap();
        s.insert(&owner_start(v).encode()).unwrap();
        s.insert_evidence(&b).unwrap();
        let st = resolve(&s, 1_796_000_000).unwrap();
        assert!(st.frozen, "{k}");
        assert_eq!(st.evidence, vec![b], "{k}");
    }
}

fn v49_join_after_transfer(v: &V) {
    let x = v.nine("V49_join_after_transfer");
    let d = Descriptor::parse(&hx(&v.nine("V47_descriptor_transfer")["descriptor"])).unwrap();
    let req = |k: &str| Request::parse(&hx(&x[k])).unwrap();
    d.check_owner_request(&req("O_0 request below the void")).unwrap();
    d.check_owner_request(&req("O'_0 request at count 1")).unwrap();
    for k in [
        "O_0 request at the void",
        "request by the key the transfer reveals",
    ] {
        assert_eq!(
            d.check_owner_request(&req(k)),
            Err(error_named(x[format!("{k} error")].as_str().unwrap())),
            "{k}"
        );
    }
}

fn v16_padding_classes(v: &V) {
    for (n, want) in v.two("padding").as_object().unwrap() {
        let n: usize = n.parse().unwrap();
        assert_eq!(size_class(n).map(|x| x as u64), want.as_u64(), "{n}");
    }
}

fn v23a_descriptor(v: &V) {
    let dv = v.four("V23a_descriptor");
    let bytes = hx(&dv["descriptor"]);
    let parsed = Descriptor::parse(&bytes).unwrap();
    let pk = parsed.door_keys[0].public.clone();
    assert_eq!(
        h(&[&pk]).to_vec(),
        hx(&v.four("inputs")["x-wing public key (V18), sha-256"])
    );
    let k = keys(v);
    let (g, _) = genesis(v);
    let day = v.four("inputs")["day"].as_u64().unwrap() as u32;
    let mut ra = [0u8; 64];
    ra[..32].copy_from_slice(&seq::<32>(0x31));
    ra[32..].copy_from_slice(&seq::<32>(0x51));
    let mut d = Descriptor {
        cid: g.cid(),
        seq: 1,
        genesis: genesis(v).1,
        rotations: vec![],
        starts: vec![owner_start(v)],
        door_keys: [
            DoorKey::sign(&k.tk1, &g.cid(), day - 1, pk.clone()),
            DoorKey::sign(&k.tk1, &g.cid(), day, pk.clone()),
            DoorKey::sign(&k.tk1, &g.cid(), day + 1, pk.clone()),
        ],
        profile: kryfo_ktk::descriptor::Profile {
            read_auth: ra,
            member_count: 230,
            pow_alone: 20,
            pow_with_token: 8,
            door_rate: 60,
            min_protocol: 1,
            entitlement: vec![],
        },
        sig: [0u8; 64],
    };
    let out = d.sign(&k.tk1);
    assert_eq!(out, bytes);
    assert_eq!(out.len() as u64, dv["length (padded)"].as_u64().unwrap());
    assert_eq!(h(&[&out]).to_vec(), hx(&dv["sha-256"]));
    assert_eq!(parsed, d);
    // a flipped padding byte, a wrong size and a bad door key day are refused
    let mut bad = bytes.clone();
    bad[bytes.len() - 100] = 1;
    assert!(Descriptor::parse(&bad).is_err());
    assert!(Descriptor::parse(&bytes[..bytes.len() - 1]).is_err());
    // a newer descriptor needs a higher (rotations, term, sequence)
    let mut d2 = d.clone();
    d2.seq = 2;
    d2.sign(&k.tk1);
    assert!(d2.is_newer_than(&d).is_ok());
    assert!(d.is_newer_than(&d2).is_err());
}

fn refs(x: &[Vec<u8>]) -> Vec<&[u8]> {
    x.iter().map(|b| b.as_slice()).collect()
}

fn v24_set_roots(v: &V) {
    let s = v.three("V24_set_roots");
    let items = |k: &str| s[k].as_array().unwrap().iter().map(hx).collect::<Vec<_>>();
    assert_eq!(
        set_root(SetKind::Roles, &refs(&items("role items (sorted)"))).to_vec(),
        hx(&s["roles root"])
    );
    assert_eq!(
        set_root(SetKind::Settings, &refs(&items("setting items (sorted)"))).to_vec(),
        hx(&s["settings hash"])
    );
    assert_eq!(
        set_root(SetKind::Bans, &refs(&items("ban items"))).to_vec(),
        hx(&s["ban set root"])
    );
    assert_eq!(
        set_root(SetKind::Removed, &refs(&items("removed items (sorted)"))).to_vec(),
        hx(&s["removed set root"])
    );
    assert_eq!(
        set_root(SetKind::Timeouts, &[]).to_vec(),
        hx(&s["empty set root (kind 5)"])
    );
    assert_eq!(
        set_root(SetKind::Bans, &[]).to_vec(),
        hx(&v.five("V36_lift_ban")["empty ban set root (kind 3)"])
    );
}

fn v25_v27_v30_v36_sealed_entries(v: &V) {
    let c = chain(v);
    assert_eq!(c.later.len(), 5);
    for (e, k) in c.later.iter().zip([3u64, 4, 5, 6, 7]) {
        assert_eq!(e.pos(), Pos::new(0, 1, k));
        assert!(e.verify_sig(&keys(v).tk1.public()).is_ok());
    }
}

fn resign(r: &Request, signer: &Keypair) -> Request {
    Request::sign(signer, r.cid, r.made_at, r.time, r.id, r.action.clone())
}

fn v26_v36_requests(v: &V) {
    let a = &keys(v).adm[1];
    let s = v.three("V26_setting_requests");
    for (k, len) in [
        ("name", Some(246)),
        ("unset anti-spam level (value length 0)", None),
        ("room slot 0", Some(272)),
    ] {
        let b = hx(&s[k]);
        let r = Request::parse(&b).unwrap();
        assert!(r.verify(&a.public()).is_ok());
        assert_eq!(resign(&r, a).encode(), b);
        if let Some(n) = len {
            assert_eq!(b.len(), n);
        }
        assert!(matches!(r.action, Action::Setting { .. }));
    }
    let l = v.five("V36_lift_ban");
    let lift = Request::parse(&hx(&l["lift request"])).unwrap();
    assert_eq!(lift.encode().len(), 211);
    assert_eq!(resign(&lift, a).encode(), hx(&l["lift request"]));
    assert!(
        matches!(&lift.action, Action::LiftBan { heads } if heads == &vec![h(&[b"line head of some member"])])
    );
    let end = Request::parse(&hx(&l["timeout early end request"])).unwrap();
    assert_eq!(end.encode().len(), 218);
    assert!(matches!(end.action, Action::Timeout { end: t, .. } if t < end.time));
    assert_eq!(resign(&end, a).encode(), hx(&l["timeout early end request"]));
    let pt = hx(&l["requests entry"]["plaintext"]);
    assert_eq!(
        request::encode_requests(&request::parse_requests(&pt).unwrap()),
        pt
    );
}

fn v33_notice_key(v: &V) {
    let n = v.four("V33_notice_key");
    let b = hx(&n["certificate"]);
    let nk = NoticeKey::parse(&b).unwrap();
    assert_eq!(nk.key.to_vec(), hx(&n["notice key"]));
    assert!(nk.verify(&keys(v).o0.public()).is_ok());
    let again = NoticeKey {
        sig: [0u8; 64],
        signer: [0u8; 8],
        ..nk.clone()
    }
    .sign(&keys(v).o0);
    assert_eq!(again.encode(), b);
    assert_eq!(b.len(), 159);
    assert_eq!(h(&[&b]).to_vec(), hx(&n["certificate sha-256"]));
}

fn v34_period_correction(v: &V) {
    let p = v.four("V34_period_correction");
    let b = hx(&p["object"]);
    let pc = PeriodCorrection::parse(&b, 900).unwrap();
    assert_eq!(pc.cid.to_vec(), hx(&p["cid (V28, history off)"]));
    assert_eq!(pc.new_floor as u64, p["new period floor"].as_u64().unwrap());
    assert!(pc.verify(&keys(v).o0.public()).is_ok());
    let again = PeriodCorrection {
        sig: [0u8; 64],
        signer: [0u8; 8],
        ..pc.clone()
    }
    .sign(&keys(v).o0);
    assert_eq!(again.encode(), b);
    assert_eq!(b.len(), 128);
    // the history-off genesis of V28 hashes to that cid
    let gb = hx(&v.three("V28_missed_epoch_list")["history-off genesis body"]);
    let g = Genesis::parse(&gb).unwrap();
    assert_eq!(g.period, 900);
    assert_eq!(
        g.cid().to_vec(),
        hx(&v.three("V28_missed_epoch_list")["cid (history off)"])
    );
}

fn v37_grow_envelope(v: &V) {
    let gv = v.five("V37_grow");
    let e = Entry::parse(&hx(&gv["wire"])).unwrap();
    assert_eq!(e.id().to_vec(), hx(&gv["epoch id E2 = entry id"]));
    assert!(e.verify_sig(&keys(v).tk1.public()).is_ok());
    assert_eq!(e.pos(), Pos::new(0, 1, 8));
    assert_eq!(e.header.prefix.prev, chain(v).later[4].id());
    assert_eq!(e.header.encode().to_vec(), hx(&gv["header"]));
    assert_eq!(e.body, hx(&gv["body"]));
    assert_eq!(e.sig.to_vec(), hx(&gv["signature"]));
    assert_eq!(e.encode().len() as u64, gv["wire length"].as_u64().unwrap());
    assert_eq!(e.header.prefix.prev.to_vec(), hx(&gv["prev (V36 checkpoint)"]));
}

fn chain_sizes(v: &V) {
    let s = v.two("sizes");
    let c = chain(v);
    assert_eq!(
        s["entry overhead (header 169, signature 64, trailer length 2)"],
        entry::OVERHEAD
    );
    assert_eq!(s["genesis entry"], c.genesis.encode().len());
    assert_eq!(s["owner start, 3 voters"], c.owner_start.encode().len());
    assert_eq!(s["quorum start, 2 votes"], c.quorum.encode().len());
    assert_eq!(s["standalone vote"], term::VOTE_LEN);
    assert_eq!(s["keeper lost report"], term::LOST_REPORT_LEN);
    assert_eq!(s["request fixed part (no action body)"], request::FIXED_LEN);
    assert_eq!(s["heartbeat"], kryfo_ktk::heartbeat::LEN);
    assert_eq!(s["certificate"], kryfo_ktk::certificate::LEN);
    let lost = term::LostReport::sign(&keys(v).o0, genesis(v).0.cid(), 0, 1, T1_TIME);
    assert_eq!(lost.encode().len(), term::LOST_REPORT_LEN);
    assert_eq!(term::LostReport::parse(&lost.encode()).unwrap(), lost);
}

fn inputs_agree_across_files(v: &V) {
    let (g, ge) = genesis(v);
    let c = chain(v);
    let i3 = v.three("inputs_from_0.2");
    assert_eq!(i3["cid"], hex::encode(g.cid()));
    assert_eq!(i3["genesis entry id"], hex::encode(ge.id()));
    assert_eq!(i3["owner start entry id"], hex::encode(c.owner_start.id()));
    assert_eq!(i3["epoch id E1"], hex::encode(c.rekey.id()));
    assert_eq!(i3["requests entry id (V10)"], hex::encode(c.requests.id()));
    let i4 = v.four("inputs");
    assert_eq!(i4["cid"], hex::encode(g.cid()));
    assert_eq!(i4["epoch id E1"], hex::encode(c.rekey.id()));
    let i5 = v.five("inputs");
    assert_eq!(i5["checkpoint V25 entry id"], hex::encode(c.later[0].id()));
    assert_eq!(
        i5["continuity V30 entry id (0, 1, 5)"],
        hex::encode(c.later[2].id())
    );
    assert_eq!(
        i5["line head (V10 ban)"],
        hex::encode(h(&[b"line head of some member"]))
    );
}

fn error_named(n: &str) -> Error {
    match n {
        "Version" => Error::Version,
        "Reserved" => Error::Reserved,
        "Trailing" => Error::Trailing,
        "Body" => Error::Body,
        "Tag" => Error::Tag,
        "Order" => Error::Order,
        "Votes" => Error::Votes,
        "Value" => Error::Value,
        "KeyAtIssue" => Error::KeyAtIssue,
        "Text" => Error::Text,
        "Padding" => Error::Padding,
        "Trigger" => Error::Trigger,
        "TermStart" => Error::TermStart,
        "Position" => Error::Position,
        "Commitment" => Error::Commitment,
        "Signer" => Error::Signer,
        "Trailer" => Error::Trailer,
        "Predecessor" => Error::Predecessor,
        "Evidence" => Error::Evidence,
        "Truncated" => Error::Truncated,
        _ => panic!("no error named {n}"),
    }
}

fn parse_as(object: &str, b: &[u8]) -> Result<(), Error> {
    match object {
        "entry" => Entry::parse(b).map(|_| ()),
        "genesis body" => Genesis::parse(b).map(|_| ()),
        "term start body" => TermStart::parse(b).map(|_| ()),
        "certificate" => Certificate::parse(b).map(|_| ()),
        "request" => Request::parse(b).map(|_| ()),
        "vote" => Vote::parse(b).map(|_| ()),
        "lost report" => LostReport::parse(b).map(|_| ()),
        "evidence" => Evidence::parse(b).map(|_| ()),
        "descriptor" => Descriptor::parse(b).map(|_| ()),
        _ => panic!("no parser for {object}"),
    }
}

/// one rule broken per vector: the valid bytes parse, the changed bytes are refused with that rule's code
fn refusals_noncanonical(v: &V) {
    let r = v.six("refusals_noncanonical").as_array().unwrap();
    assert!(r.len() >= 20);
    for x in r {
        let object = x["object"].as_str().unwrap();
        let rule = x["rule"].as_str().unwrap();
        assert_eq!(parse_as(object, &hx(&x["valid"])), Ok(()), "{object}: {rule}");
        assert_eq!(
            parse_as(object, &hx(&x["refused"])),
            Err(error_named(x["error"].as_str().unwrap())),
            "{object}: {rule}"
        );
    }
}

/// the quorum start of term 2 on the V10 requests entry, candidate A, votes by A, B and C
fn trigger_start(v: &V, reason: Reason, trigger: entry::Trigger, x: &serde_json::Value) -> Entry {
    let k = keys(v);
    let c = chain(v);
    let cid = genesis(v).0.cid();
    let fields = term::vote_fields(
        &cid,
        0,
        2,
        &k.adm[1].public(),
        &k.tk2.public(),
        &c.requests.id(),
        reason,
    );
    let mut vm = lbl("vote");
    vm.extend_from_slice(&fields);
    assert_eq!(vm, hx(&x["vote message"]));
    let votes: Vec<(u8, [u8; 64])> = (0..3)
        .map(|i| (i as u8, Vote::sign(&k.adm[i + 1], fields.clone()).sig))
        .collect();
    for (got, want) in votes
        .iter()
        .zip(x["votes (index, signature)"].as_array().unwrap())
    {
        assert_eq!(got.0 as u64, want[0].as_u64().unwrap());
        assert_eq!(got.1.to_vec(), hx(&want[1]));
    }
    let ts = TermStart {
        reason,
        keeper_admin: k.adm[1].public(),
        term_key: k.tk2.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = term::StartHeader {
        cid,
        rotations: 0,
        term: 2,
        base: c.requests.id(),
        time: REQ_TIME + 7 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    let e = term::build_quorum_start(
        &h,
        &ts,
        &k.adm[1],
        entry::Trailer {
            votes,
            trigger: Some(trigger),
            ..Default::default()
        },
    );
    assert_eq!(e.body, hx(&x["body"]));
    assert_eq!(e.header.encode().to_vec(), hx(&x["header"]));
    assert_eq!(e.id().to_vec(), hx(&x["entry id"]));
    assert_eq!(e.sig.to_vec(), hx(&x["candidate signature"]));
    assert_eq!(e.trailer.encode(), hx(&x["trailer"]));
    assert_eq!(e.encode(), hx(&x["wire"]));
    assert_eq!(e.encode().len() as u64, x["wire length"].as_u64().unwrap());
    assert_eq!(Entry::parse(&e.encode()).unwrap(), e);
    // and the held set takes it: term 2 with term key 2
    let mut s = Store::new(cid);
    for w in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &e] {
        s.insert(&w.encode()).unwrap();
    }
    let st = resolve(&s, 1_796_000_000).unwrap();
    assert_eq!(st.head.id, e.id());
    assert_eq!(st.term_key, Some(k.tk2.public()));
    e
}

/// trailer tag 3: the hand-off and both keeper lost reports, byte for byte
fn v38_trailer_tag3(v: &V) {
    let k = keys(v);
    let c = chain(v);
    let cid = genesis(v).0.cid();
    let v38 = v.six("V38_trailer_tag3");
    let x = &v38["hand-off"];
    let m = term::hand_off_fields(&cid, 0, 1, &c.requests.id(), &k.adm[1].public(), &k.tk2.public());
    let mut lm = lbl("hand-off");
    lm.extend_from_slice(&m);
    assert_eq!(lm, hx(&x["hand-off message"]));
    let sig = k.tk1.sign("hand-off", &m);
    assert_eq!(sig.to_vec(), hx(&x["hand-off signature"]));
    let e = trigger_start(v, Reason::HandOff, entry::Trigger::HandOff { sig }, x);
    assert_eq!(e.encode().len(), 600);
    for (name, signer) in [
        ("keeper lost, O_0", &k.o0),
        ("keeper lost, the lost keeper's admin key", &k.adm[0]),
    ] {
        let x = &v38[name];
        assert_eq!(signer.public().to_vec(), hx(&x["report signer"]));
        let time = x["report time"].as_u64().unwrap();
        let l = LostReport::sign(signer, cid, 0, 1, time);
        assert_eq!(l.encode(), hx(&x["lost report"]));
        assert_eq!(LostReport::parse(&l.encode()).unwrap(), l);
        // in the trailer the report is kind 2, then its bytes 39 to 118: time, signer kid, signature
        let t = entry::Trigger::LostReport {
            signer: l.signer,
            time: l.time,
            sig: l.sig,
        };
        let e = trigger_start(v, Reason::KeeperLost, t, x);
        let mut value = vec![2u8];
        value.extend_from_slice(&l.encode()[39..]);
        assert_eq!(value, hx(&x["trailer value"]));
        assert!(e.trailer.encode().ends_with(&value));
    }
    // the value with the signer kid before the time parses, and no key has that kid
    let x = &v38["refused: signer kid before time"];
    let bad = Entry::parse(&hx(&x["wire"])).unwrap();
    let mut s = Store::new(cid);
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let st = resolve(&s, 1_796_000_000).unwrap();
    assert_eq!(
        s.insert_checked(&bad.encode(), &st),
        Err(error_named(x["error"].as_str().unwrap()))
    );
    s.insert(&bad.encode()).unwrap();
    assert_eq!(resolve(&s, 1_796_000_000).unwrap().term_key, Some(k.tk1.public()));
}

fn held_set_state(s: &Store, now: u64) -> serde_json::Value {
    let st = resolve(s, now).unwrap();
    // an owner dispute shows as its two steps, anyone holding the step below can check them (12, kind 3)
    if st.frozen {
        let ev = Evidence::parse(&st.evidence[0]).unwrap();
        let (a, b) = ev.owner_steps().expect("evidence anyone can check");
        assert_eq!(st.owners.dispute, vec![a.id(), b.id()]);
    }
    // the dispute evidence is two starts of the one kind in dispute (FK-8, Amendment 17)
    if st.disputed {
        let ev = Evidence::parse(&st.evidence[0]).unwrap();
        let (a, b) = ev.start_pair().expect("evidence anyone can check");
        assert!(st.dispute.contains(&a.id()) && st.dispute.contains(&b.id()));
    }
    serde_json::json!({
        "path": st.path.iter().map(hex::encode).collect::<Vec<_>>(),
        "head": hex::encode(st.head.id),
        "disputed": st.disputed,
        "fork_at": st.fork_at,
        "term_start": st.term_start.map(hex::encode),
        "settled": st.settled.map(|h| hex::encode(h.id)),
        "dispute": st.dispute.iter().map(hex::encode).collect::<Vec<_>>(),
        "frozen": st.frozen,
    })
}

const HELD_SET_KEYS: [&str; 7] = [
    "path",
    "head",
    "disputed",
    "fork_at",
    "term_start",
    "settled",
    "dispute",
];

type Compare = fn(&serde_json::Value, &serde_json::Value, &str);

fn compare_state(got: &serde_json::Value, want: &serde_json::Value, at: &str) {
    assert_eq!(got, want, "{at}");
}

/// the held-set vectors: the random runs and case 2 (0.6), a start on an outranked term (V39), the void of an
/// owner-signed lost report (V40), the dead-term test at the newest rotation count (V41) and an owner start's
/// base (V42)
const HELD: &[(u8, &str)] = &[
    (6, "held_sets"),
    (7, "V39_outranked_base"),
    (7, "V40_lost_report_void"),
    (8, "V41_newest_count_dead"),
    (8, "V42_owner_start_base"),
    (9, "V46_owner_line"),
];

#[derive(Clone, Copy)]
enum Run {
    /// each set in the listed order, with the ids checked
    Listed,
    Reversed,
    /// reversed, with a checked insert and a compact after every insert
    Compacted,
}

/// held sets: the objects of each set in any order resolve to the state the vector lists (FK-1 to FK-4)
fn held_set_run(v: &V, file: u8, key: &str, run: Run, cmp: Compare) {
    let hs = v.of(file, key);
    let now = hs["now"].as_u64().unwrap();
    let objects = hs["objects"].as_object().unwrap();
    let base = [hx(&hs["genesis"]), hx(&hs["term 1 owner start"])];
    let cid = genesis(v).0.cid();
    for set in hs["sets"].as_array().unwrap() {
        let ids: Vec<&str> = set["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let mut wires: Vec<Vec<u8>> = ids.iter().map(|id| hx(&objects[*id])).collect();
        let mut want = serde_json::Map::new();
        for k in HELD_SET_KEYS {
            want.insert(k.into(), set[k].clone());
        }
        // the owner line's sets (V46) also say whether the community is frozen
        let frozen = set.get("frozen").is_some();
        if frozen {
            want.insert("frozen".into(), set["frozen"].clone());
        }
        let want = serde_json::Value::Object(want);
        let state = |s: &Store| {
            let mut got = held_set_state(s, now);
            if !frozen {
                got.as_object_mut().unwrap().remove("frozen");
            }
            got
        };
        let at = format!("{key} {:?}", set["flags"]);
        let mut s = Store::new(cid);
        // wires a store refuses whatever it holds: a transfer without its pin
        if let Some(refused) = set.get("refused") {
            for r in refused.as_array().unwrap() {
                assert_eq!(
                    s.insert(&hx(&r["wire"])),
                    Err(error_named(r["error"].as_str().unwrap())),
                    "{at}"
                );
            }
        }
        // kind 3 evidence held after the objects (V46): a transfer in it may come without its pin
        let evidence: Vec<Vec<u8>> = set
            .get("evidence")
            .map(|e| e.as_array().unwrap().iter().map(hx).collect())
            .unwrap_or_default();
        match run {
            Run::Listed => {
                for (id, w) in ids.iter().zip(&wires) {
                    assert_eq!(hex::encode(Entry::parse(w).unwrap().id()), *id);
                }
                for w in base.iter().chain(&wires) {
                    s.insert(w).unwrap();
                }
                for e in &evidence {
                    s.insert_evidence(e).unwrap();
                }
                cmp(&state(&s), &want, &format!("{at} listed order"));
            }
            Run::Reversed => {
                wires.reverse();
                for w in base.iter().chain(&wires) {
                    s.insert(w).unwrap();
                }
                for e in evidence.iter().rev() {
                    s.insert_evidence(e).unwrap();
                }
                cmp(&state(&s), &want, &format!("{at} reversed"));
            }
            Run::Compacted => {
                wires.reverse();
                for w in base.iter().chain(&wires) {
                    match resolve(&s, now) {
                        Some(st) => s.insert_checked(w, &st).unwrap(),
                        None => s.insert(w).unwrap(),
                    };
                    let st = resolve(&s, now).unwrap();
                    s.compact(&st);
                }
                for e in &evidence {
                    s.insert_evidence(e).unwrap();
                    let st = resolve(&s, now).unwrap();
                    s.compact(&st);
                    s = Store::from_bytes(&s.to_bytes(), &cid).unwrap();
                }
                cmp(&state(&s), &want, &format!("{at} compacted"));
            }
        }
    }
}

fn held_runs(v: &V, run: Run, cmp: Compare) {
    for (file, key) in HELD {
        held_set_run(v, *file, key, run, cmp);
    }
}

fn held_sets_listed(v: &V) {
    held_runs(v, Run::Listed, compare_state)
}

fn held_sets_reversed(v: &V) {
    held_runs(v, Run::Reversed, compare_state)
}

fn held_sets_compacted(v: &V) {
    held_runs(v, Run::Compacted, compare_state)
}

/// the held sets cover the random runs and Amendment 17 case 2 (two owner starts and a quorum start)
#[test]
fn held_sets_cover_case_2() {
    let v = V::new();
    let sets = v.six("held_sets")["sets"].as_array().unwrap();
    assert!(sets.len() >= 20);
    let case2 = sets
        .iter()
        .filter(|s| s["flags"][0].as_str().unwrap_or("").contains("owner start"))
        .count();
    assert!(case2 >= 3);
}

/// each check names the vectors it compares: (file, key). A refusal vector is tied by removing it, every
/// other one by changing every value in it; either way the check must then fail
macro_rules! checks {
    ($($f:ident => [$(($n:literal, $k:literal)),* $(,)?] $(refusals [$(($rn:literal, $rk:literal)),* $(,)?])?;)*) => {
        mod each {
            use super::*;
            $(
                #[test]
                fn $f() {
                    super::$f(&V::new());
                }
            )*
        }
        type Claims = &'static [(u8, &'static str)];
        const CHECKS: &[(&str, fn(&V), Claims, Claims)] = &[
            $((stringify!($f), $f as fn(&V), &[$(($n, $k)),*], &[$($(($rn, $rk)),*)?])),*
        ];
    };
}

checks! {
    v1_labels_and_kid => [(2, "keys")];
    v2_owner_chain => [(2, "owner_chain"), (2, "owner_chain_other_O0"), (2, "owner_rotation_1")];
    v5_genesis => [(2, "genesis")];
    v6_v7_owner_start => [(2, "owner_term_start"), (2, "same_entry_two_signatures")];
    v8_rekey_envelope => [(2, "rekey")];
    v10_request_and_requests_entry => [(2, "request_ban"), (2, "requests_entry")];
    v11_quorum_start => [(2, "quorum_term_start")];
    v12_votes_and_evidence => [(2, "fork_evidence_votes"), (2, "fork_evidence_entries")];
    v13_heartbeat_and_certificate => [(2, "heartbeat"), (2, "certificate")];
    v13_post_key => [(2, "post_key"), (2, "key_schedule_E1")];
    v14_ed25519_edges => [(2, "ed25519_L"), (2, "ed25519_S_plus_L"), (2, "ed25519_mixed_order_A")]
        refusals [
            (2, "ed25519_small_order_canonical"),
            (2, "ed25519_small_order_noncanonical"),
            (2, "ed25519_small_order_A_refused"),
            (2, "ed25519_noncanonical_R_example"),
        ];
    v15_cctv_and_speccheck => [];
    v16_padding_classes => [(2, "padding")];
    v23a_descriptor => [(4, "V23a_descriptor"), (4, "inputs")];
    v43_descriptor_window => [(8, "V43_descriptor_window")];
    v44_owner_transfer => [(9, "V44_owner_transfer")];
    v45_transfer_refusals => [(9, "V45_transfer_refusals")];
    v47_descriptor_transfer => [(9, "V47_descriptor_transfer")];
    v48_evidence_kind3 => [(9, "V48_evidence_kind3")];
    v49_join_after_transfer => [(9, "V49_join_after_transfer")];
    v24_set_roots => [(3, "V24_set_roots")];
    v25_v27_v30_v36_sealed_entries => [(3, "V25_checkpoint"), (3, "V27_dispute"), (3, "V30_continuity"), (5, "V36_lift_ban")];
    v26_v36_requests => [(3, "V26_setting_requests"), (5, "V36_lift_ban")];
    v33_notice_key => [(4, "V33_notice_key")];
    v34_period_correction => [(4, "V34_period_correction"), (3, "V28_missed_epoch_list")];
    v37_grow_envelope => [(5, "V37_grow")];
    chain_sizes => [(2, "sizes")];
    inputs_agree_across_files => [(3, "inputs_from_0.2"), (5, "inputs")];
    refusals_noncanonical => [(6, "refusals_noncanonical")];
    v38_trailer_tag3 => [(6, "V38_trailer_tag3")];
    held_sets_listed => [
        (6, "held_sets"),
        (7, "V39_outranked_base"),
        (7, "V40_lost_report_void"),
        (8, "V41_newest_count_dead"),
        (8, "V42_owner_start_base"),
        (9, "V46_owner_line"),
    ];
    held_sets_reversed => [
        (6, "held_sets"),
        (7, "V39_outranked_base"),
        (7, "V40_lost_report_void"),
        (8, "V41_newest_count_dead"),
        (8, "V42_owner_start_base"),
        (9, "V46_owner_line"),
    ];
    held_sets_compacted => [
        (6, "held_sets"),
        (7, "V39_outranked_base"),
        (7, "V40_lost_report_void"),
        (8, "V41_newest_count_dead"),
        (8, "V42_owner_start_base"),
        (9, "V46_owner_line"),
    ];
}

/// leaves a check does not compare, by file, key and JSON pointer (`*` is any one step), with the reason; every other
/// leaf of a claimed vector must make a check fail once it alone changes
const LOOSE: &[(u8, &str, &str, &str)] = &[
    (
        2,
        "sizes",
        "/64 rotations",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/descriptor, 64 rotations",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/descriptor, no rotation, 600 B term start, 512 B entitlement",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/digest header with signature",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/door event content, join 256 note + token, before padding",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/door event content, rollover + token, before padding",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/fork evidence, two entries",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/fork evidence, two votes",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/join packet at 100k, history off, 1 KB state, 50 keys, sealed",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/join packet at 100k, history on, 1 KB state, sealed",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/join packet fixed part",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/join request plaintext, 256 B note",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/join request plaintext, no note",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/part header",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/quorum start, 3 votes",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/quorum start, 3 votes, hand-off proof",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: all parts on the wire (MB, about)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: band top (two significant digits)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: dummy seals",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: inner wrap parts, 64 KB (count, at least)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: inner wraps (MB)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: seal items, members only (MB)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: seal parts (members plus dummies)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild at 100k: seal parts on the wire (MB)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild seal item",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rebuild seal part, one item (B, padded)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rejected door rebuild at 100k: requests in (MB)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rekey header entry, history off",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rekey header entry, history on",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/request: ban of one",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/request: remove 200",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rollover plaintext",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/roster rebuild keys at 100k (MB)",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        2,
        "sizes",
        "/rotation entry",
        "arithmetic, or the size of an object the crate does not build yet; the other sizes are compared",
    ),
    (
        5,
        "V37_grow",
        "/KCV",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/caller salt",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/draw node 1",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/draw node 3",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/fresh node 3 key",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/history link (CK and hs of E1 under E2's hs)",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/key schedule E2/content",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/key schedule E2/log",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/key schedule E2/mention",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/member at leaf 5: held path before (leaf first)/*",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/member at leaf 5: path after (leaf first)/*",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/new depth",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/new root R (node 1)",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/old depth",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/on the wire",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/parts root",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/read-auth seed",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/rekey op (old tree: leaf 5 alone, period 0, held node 2 = R1)",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/renumbering, depths 1 to 3 (old node: new node)/*/*",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/salt S",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/top part",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/top part length",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        5,
        "V37_grow",
        "/wrap items (child 2 under the old root, child 3 under the fresh node 3)/*",
        "grow rekey body fields, the tree side's; the entry, its parts, its signature and E2 are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/cover part (type 5)",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/cover part length",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/cover wrap item",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/cover wrap key (kind 3)",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/X_W",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/cover node",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/cover node key at the end",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/digest id (placeholder)",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/digest salt S",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/end ER",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/end head entry id",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/root at start",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/start ER",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/fixed inputs/window end time",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list aad",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list ciphertext",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list entries/*",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list key ML_0",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list part (type 4)",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list part length",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/list plaintext",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/parts root over [cover part items, list part items]",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        3,
        "V28_missed_epoch_list",
        "/tick of the second entry's root to the next period",
        "missed-epoch list and its cover, the tree side's; its genesis and cid are compared",
    ),
    (
        2,
        "padding",
        "/65537",
        "a size class above the largest; the classes the codec uses are compared",
    ),
    (
        2,
        "rekey",
        "/KCV",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/history secret (standalone)",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/history link (standalone)",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/parts root (2 bodies)",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/read-auth seed",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/root R",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/salt S",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/wrap item",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (
        2,
        "rekey",
        "/wrap key (child 3)",
        "tree fields of the rekey body; the entry, its signature and E1 are compared",
    ),
    (2, "same_entry_two_signatures", "/expected", "label"),
    (
        2,
        "owner_chain",
        "/ML-DSA-65 public keys",
        "the post-quantum reserve signs nothing in version 1; its hash is compared",
    ),
    (
        2,
        "key_schedule_E1",
        "/mention",
        "mention and room keys belong to the tree side",
    ),
    (
        2,
        "key_schedule_E1",
        "/room 00..0f",
        "mention and room keys belong to the tree side",
    ),
    (2, "ed25519_S_plus_L", "/rule", "label"),
    (
        2,
        "ed25519_S_plus_L",
        "/sig",
        "the check builds S + L from the vector's S; the changed last byte is in R",
    ),
    (2, "ed25519_mixed_order_A", "/cases/*/rule/*", "label"),
    (
        2,
        "ed25519_mixed_order_A",
        "/cases/*/cofactored would accept",
        "what a cofactored verifier would do; the crate verifies cofactorless",
    ),
    (
        2,
        "ed25519_mixed_order_A",
        "/cases/k mod 8 != 0/msg",
        "refused at the key: the message and signature are never read",
    ),
    (
        2,
        "ed25519_mixed_order_A",
        "/cases/k mod 8 != 0/sig",
        "refused at the key: the message and signature are never read",
    ),
    (
        4,
        "V23a_descriptor",
        "/inputs",
        "a note on where the inputs come from",
    ),
    (
        4,
        "V23a_descriptor",
        "/length before padding",
        "a byte count; the padded descriptor is compared in full",
    ),
    (
        4,
        "inputs",
        "/cid",
        "shared inputs, compared where the vectors that use them are",
    ),
    (
        5,
        "inputs",
        "/cid",
        "shared inputs, compared where the vectors that use them are",
    ),
    (
        4,
        "inputs",
        "/epoch id E1",
        "shared inputs, compared where the vectors that use them are",
    ),
    (
        5,
        "inputs",
        "/epoch id E1",
        "shared inputs, compared where the vectors that use them are",
    ),
    (3, "V25_checkpoint", "/note", "label"),
    (3, "V27_dispute", "/note", "label"),
    (3, "V30_continuity", "/note", "label"),
    (
        3,
        "V30_continuity",
        "/old Mc",
        "plaintext layout not built from fields; seal, header, id and signature compared",
    ),
    (
        3,
        "V30_continuity",
        "/new Mc'",
        "plaintext layout not built from fields; seal, header, id and signature compared",
    ),
    (5, "V36_lift_ban", "/note", "label"),
    (5, "V36_lift_ban", "/checkpoint/note", "label"),
    (5, "V36_lift_ban", "/requests entry/note", "label"),
    (
        5,
        "V36_lift_ban",
        "/empty ban set root (kind 3)",
        "set roots of the checkpoint plaintext, not built from fields",
    ),
    (
        5,
        "V36_lift_ban",
        "/timeout delta item, ended early (end time 0)",
        "set delta of the checkpoint plaintext, not built from fields",
    ),
    (
        5,
        "V36_lift_ban",
        "/lift request length",
        "a byte count; the request is compared in full",
    ),
    (
        5,
        "V36_lift_ban",
        "/timeout early end length",
        "a byte count; the request is compared in full",
    ),
    (
        3,
        "V26_setting_requests",
        "/name length",
        "a byte count; the request is compared in full",
    ),
    (
        3,
        "V26_setting_requests",
        "/room slot 0 length",
        "a byte count; the request is compared in full",
    ),
    (4, "V33_notice_key", "/note", "label"),
    (
        4,
        "V33_notice_key",
        "/length",
        "a byte count; the object is compared in full",
    ),
    (4, "V34_period_correction", "/note", "label"),
    (
        4,
        "V34_period_correction",
        "/length",
        "a byte count; the object is compared in full",
    ),
    (
        4,
        "V34_period_correction",
        "/highest period seen",
        "device state for the refusal rule; period correction is refused in version 1",
    ),
    (
        4,
        "V34_period_correction",
        "/time",
        "inside the object, which is compared in full",
    ),
    (
        2,
        "owner_rotation_1",
        "/wire length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "quorum_term_start",
        "/wire length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "request_ban",
        "/length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "fork_evidence_votes",
        "/length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "fork_evidence_entries",
        "/length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "heartbeat",
        "/length",
        "a byte count; the wire is compared in full",
    ),
    (
        2,
        "certificate",
        "/length",
        "a byte count; the wire is compared in full",
    ),
    (6, "refusals_noncanonical", "/*/rule", "label"),
    (
        6,
        "V38_trailer_tag3",
        "/refused: signer kid before time/state",
        "label",
    ),
    (
        6,
        "V38_trailer_tag3",
        "/refused: signer kid before time/wire",
        "refused by the field order; the changed last byte is in a signature never read",
    ),
    (7, "V39_outranked_base", "/rule", "label"),
    (
        7,
        "V39_outranked_base",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (7, "V39_outranked_base", "/sets/*/flags/*", "label"),
    (7, "V40_lost_report_void", "/rule", "label"),
    (
        7,
        "V40_lost_report_void",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (7, "V40_lost_report_void", "/sets/*/flags/*", "label"),
    (8, "V41_newest_count_dead", "/rule", "label"),
    (
        8,
        "V41_newest_count_dead",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (8, "V41_newest_count_dead", "/sets/*/flags/*", "label"),
    (8, "V42_owner_start_base", "/rule", "label"),
    (
        8,
        "V42_owner_start_base",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (8, "V42_owner_start_base", "/sets/*/flags/*", "label"),
    (
        8,
        "V42_owner_start_base",
        "/objects/7b0fd2b9836c352312d277196b9892a6b77461794692fc7c435c050451924869",
        "a quorum start without a quorum; its last byte is in its one vote, and no vote makes it valid",
    ),
    (8, "V43_descriptor_window", "/inputs", "label"),
    (9, "V44_owner_transfer", "/ml-dsa", "label"),
    (9, "V45_transfer_refusals", "/rule", "label"),
    (9, "V45_transfer_refusals", "/transfers/*/case", "label"),
    (9, "V45_transfer_refusals", "/kind 3/*/case", "label"),
    (9, "V46_owner_line", "/rule", "label"),
    (
        9,
        "V46_owner_line",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (9, "V46_owner_line", "/sets/*/flags/*", "label"),
    (
        9,
        "V46_owner_line",
        "/objects/d61ae58be094f74d1a5544286133fdfa89b4791217763e427a4a3655f3f832b9",
        "the quorum start of the takeover race; its last byte is in a vote, and the pin outranks it either way",
    ),
    (9, "V47_descriptor_transfer", "/inputs", "label"),
    (
        9,
        "V47_descriptor_transfer",
        "/refused, start at count 0",
        "refused by its start's count before its signature is read; the changed last byte is in that signature",
    ),
    (
        9,
        "V47_descriptor_transfer",
        "/refused, pin prev",
        "refused by its pin before its signature is read; the changed last byte is in that signature",
    ),
    (9, "V48_evidence_kind3", "/inputs", "label"),
    (9, "V49_join_after_transfer", "/inputs", "label"),
    (
        9,
        "V49_join_after_transfer",
        "/O_0 request at the void",
        "refused by its position before its signature is read; the changed last byte is in that signature",
    ),
    (
        9,
        "V49_join_after_transfer",
        "/request by the key the transfer reveals",
        "refused by its signer kid before its signature is read; the changed last byte is in that signature",
    ),
    (8, "V43_descriptor_window", "/more inputs", "label"),
    (
        8,
        "V43_descriptor_window",
        "/report voided",
        "refused by the void before its signature is read; the changed last byte is in that signature",
    ),
    (
        8,
        "V43_descriptor_window",
        "/count above",
        "refused by its count before its signature is read; the changed last byte is in that signature",
    ),
    (
        8,
        "V43_descriptor_window",
        "/refused",
        "refused by the void before its signature is read; the changed last byte is in that signature",
    ),
    (6, "held_sets", "/rule", "label"),
    (
        6,
        "held_sets",
        "/now",
        "a clock; one second more holds back no object of any set",
    ),
    (6, "held_sets", "/sets/*/flags/*", "label"),
    (
        6,
        "held_sets",
        "/objects/04a1500cf6d4958b92d2df4b4f4161b9f5600cc7971c4c481ee5d12ab0cf592e",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/145d2182218b338228332515650dc272d6c4d6a0c2df262543e0996642b91fee",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/8b2105e576a9e3b6c4b930d466fde093a7c534571bb55eef22d9ec1a4be69657",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/9a37cb96f7136b6f58b5b82aaa60f4c1665a8ce1ef532f14b7a20413e1a8cf38",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/cfd696151fae6febf03d695087effaf3f77582f789e07644939867d22e0180ae",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/da7ddebc7a9ce357758d12bbeb8b16277fd2599b8390cb0ea2142f7dc601d31e",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/e29bd34f06a7fc41ac360899ee7d037e808d8775dfa69116d1d51734f36ba8b0",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/ef4a24d738735cd46b8a3cd51e4f40e568f1c8fa2f5d062f434630ad68c67772",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
    (
        6,
        "held_sets",
        "/objects/f81b02aba24c993d00ef6be2530e0a4d658e51614a4bea94b88f2c918c30bee1",
        "the last byte is a vote of a quorum start no state of its sets reads; the id check covers its signed part",
    ),
];

/// vectors no check compares, with the reason
const DEFERRED: &[(u8, &str, &str)] = &[
    (
        2,
        "mldsa65_keys_from_q",
        "ML-DSA-65 key generation, crate not chosen; pk taken from the cross-checked fixture",
    ),
    (3, "cover_cost_1pct_joins", "simulation"),
    (3, "rebuild_band_padding", "arithmetic"),
    (3, "dummy_seal_check", "arithmetic"),
    (3, "V31_rebuild_seal_part", "rebuild seal part"),
    (3, "sizes", "arithmetic"),
    (4, "V32_mention", "mention wrap"),
    (4, "V35_option_alias", "option not in version 1"),
    (4, "rebuild_per_doubling", "arithmetic"),
    (4, "sizes", "arithmetic"),
];

/// the vectors gate: every key of every vector file is claimed by a check or deferred with its reason,
/// and every claim is tied to an assertion that fails once the vector changes
#[test]
fn gate_inventory() {
    let v = V::new();
    let claimed: Vec<(u8, &str)> = CHECKS
        .iter()
        .flat_map(|(_, _, a, b)| a.iter().chain(b.iter()).copied())
        .collect();
    for (n, f) in v.files() {
        for k in f.as_object().unwrap().keys() {
            let c = claimed.contains(&(n, k.as_str()));
            let d = DEFERRED.iter().any(|(dn, dk, _)| *dn == n && dk == k);
            assert!(
                c != d,
                "vector {n}:{k} must be claimed by a check or deferred, not both or neither"
            );
        }
    }
    for (n, k, _, _) in LOOSE {
        assert!(claimed.contains(&(*n, *k)), "loose {n}:{k} is not claimed");
    }
    let _one = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut loose = Vec::new();
    for (name, f, claims, refusals) in CHECKS {
        for (remove, list) in [(false, claims), (true, refusals)] {
            for (n, k) in list.iter() {
                let vp = V::poisoned(*n, k, remove);
                if std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| f(&vp))).is_ok() {
                    loose.push(format!("{n}:{k} in {name}"));
                }
            }
        }
    }
    std::panic::set_hook(hook);
    assert!(loose.is_empty(), "no assertion depends on {loose:?}");
}

fn loose_listed(file: u8, key: &str, ptr: &str) -> bool {
    LOOSE.iter().any(|(n, k, pat, _)| {
        *n == file && *k == key && {
            let a: Vec<&str> = pat.split('/').collect();
            let b: Vec<&str> = ptr.split('/').collect();
            a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| *x == "*" || x == y)
        }
    })
}

/// each leaf of each claimed vector, changed alone, must make one of the checks that claim it fail
/// a check by name, its function and the vectors it claims
type Check = (&'static str, fn(&V), Claims);

/// a check's name and function
type Named = (&'static str, fn(&V));

/// one gate at a time swaps the panic hook
static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `only` limits the run to leaves under that pointer
fn loose_leaves(checks: &[Check], only: &str) -> Vec<String> {
    let base = V::new();
    let _one = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut seen: Vec<(u8, &str)> = Vec::new();
    let mut loose = Vec::new();
    for (_, _, claims) in checks {
        for (n, k) in claims.iter() {
            if seen.contains(&(*n, *k)) {
                continue;
            }
            seen.push((*n, *k));
            let by: Vec<Named> = checks
                .iter()
                .filter(|(_, _, c)| c.contains(&(*n, *k)))
                .map(|(name, f, _)| (*name, *f))
                .collect();
            let every = HELD.contains(&(*n, *k));
            for ptr in base.leaves(*n, k) {
                if loose_listed(*n, k, &ptr) || !ptr.starts_with(only) {
                    continue;
                }
                let vp = base.poisoned_leaf(*n, k, &ptr);
                let fails =
                    |f: &fn(&V)| std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| f(&vp))).is_err();
                if every {
                    // each run of the held sets is its own claim: listed, reversed and compacted
                    for (name, f) in &by {
                        if !fails(f) {
                            loose.push(format!("{n}:{k}{ptr} in {name}"));
                        }
                    }
                } else if !by.iter().any(|(_, f)| fails(f)) {
                    loose.push(format!("{n}:{k}{ptr}"));
                }
            }
        }
    }
    std::panic::set_hook(hook);
    loose
}

/// the gate per leaf: one changed value at a time, so a check that compares only some fields fails it
#[test]
fn gate_leaves() {
    let checks: Vec<Check> = CHECKS.iter().map(|(n, f, c, _)| (*n, *f, *c)).collect();
    let loose = loose_leaves(&checks, "");
    assert!(
        loose.is_empty(),
        "{} leaves no check compares: {loose:?}",
        loose.len()
    );
    // every listed leaf exists
    let v = V::new();
    for (n, k, pat, _) in LOOSE {
        assert!(
            v.leaves(*n, k).iter().any(|p| loose_listed(*n, k, p) && {
                let a: Vec<&str> = pat.split('/').collect();
                a.len() == p.split('/').count()
            }),
            "loose {k}{pat} names no leaf"
        );
    }
}

/// the gate catches a check that no longer compares the held-set states
#[test]
fn gate_leaves_catches_a_removed_state_compare() {
    fn no_compare(v: &V) {
        held_runs(v, Run::Listed, |_, _, _| {});
    }
    // the leaves of one set are enough, and keep the debug suite short
    let loose = loose_leaves(&[("held_sets", no_compare, &[(6, "held_sets")])], "/sets/0/");
    for k in HELD_SET_KEYS {
        assert!(
            loose.iter().any(|l| l.contains(&format!("/{k}"))),
            "{k} not reported: {loose:?}"
        );
    }
}

/// a removed compare in one run of the held sets shows, though the other two runs still compare
#[test]
fn gate_leaves_catches_a_removed_compacted_compare() {
    fn no_compare(v: &V) {
        held_runs(v, Run::Compacted, |_, _, _| {});
    }
    let claims: Claims = &[(7, "V40_lost_report_void")];
    let checks: [Check; 3] = [
        ("held_sets_listed", held_sets_listed, claims),
        ("held_sets_reversed", held_sets_reversed, claims),
        ("held_sets_compacted", no_compare, claims),
    ];
    let loose = loose_leaves(&checks, "/sets/0/");
    for k in HELD_SET_KEYS {
        assert!(
            loose
                .iter()
                .any(|l| l.contains(&format!("/{k}")) && l.ends_with("in held_sets_compacted")),
            "{k} not reported: {loose:?}"
        );
    }
    assert!(loose.iter().all(|l| l.ends_with("in held_sets_compacted")));
}

/// a refusal check that no longer compares the refused bytes, or no longer needs them refused, shows
#[test]
fn gate_leaves_catches_a_weakened_refusal_compare() {
    fn no_refused(v: &V) {
        for x in v.six("refusals_noncanonical").as_array().unwrap() {
            let object = x["object"].as_str().unwrap();
            assert_eq!(parse_as(object, &hx(&x["valid"])), Ok(()));
            let _ = error_named(x["error"].as_str().unwrap());
        }
    }
    fn refused_or_not(v: &V) {
        for x in v.six("refusals_noncanonical").as_array().unwrap() {
            let object = x["object"].as_str().unwrap();
            let e = error_named(x["error"].as_str().unwrap());
            assert_eq!(parse_as(object, &hx(&x["valid"])), Ok(()));
            assert_eq!(parse_as(object, &hx(&x["refused"])).map_err(|_| e), Err(e));
        }
    }
    let claims: Claims = &[(6, "refusals_noncanonical")];
    let loose = loose_leaves(&[("refusals", no_refused, claims)], "/0/");
    for leaf in ["/0/refused", "/0/error"] {
        assert!(
            loose.iter().any(|l| l.ends_with(leaf)),
            "{leaf} not reported: {loose:?}"
        );
    }
    // the refused bytes still count, the error code no longer does
    let loose = loose_leaves(&[("refusals", refused_or_not, claims)], "/0/");
    assert_eq!(loose, ["6:refusals_noncanonical/0/error"]);
}
