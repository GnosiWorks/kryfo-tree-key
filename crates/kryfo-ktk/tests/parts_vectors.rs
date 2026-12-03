//! vectors/parts/parts.json, rebuilt by the core from the same inputs: the chain of a history-off tree of depth
//! 8, V23 (parts) with the leaf list of top part 0, V22 (b) the running digests of day 20775 and V21b (c) the
//! join packet for leaf 7. made by model/parts/parts.py; the packet seal by go crypto/hpke and openssl.

mod common;
use common::*;

use common::parts_world::*;
use kryfo_ktk::certificate::Certificate;
use kryfo_ktk::checkpoint::Checkpoint;
use kryfo_ktk::digest::{DigestHeader, Extras};
use kryfo_ktk::door::{self, JoinPacket, JoinRequest, PacketInput};
use kryfo_ktk::epoch::EpochKeys;
use kryfo_ktk::error::Error;
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::missed::{self, Window};
use kryfo_ktk::part::{self, Body, Part};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::History;
use kryfo_ktk::types::Er;
use zeroize::Zeroizing;

/// the seven entries byte for byte, and the core's store takes them as one chain
#[test]
fn chain_rebuilds() {
    let w = world();
    let x = pv();
    let c = &x["chain"]["value"];
    let es = c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"]
        .as_array()
        .unwrap();
    assert_eq!(es.len(), w.entries.len());
    for (i, (e, want)) in w.entries.iter().zip(es).enumerate() {
        assert_eq!(e.encode(), hx(&want["wire"]), "entry {i}");
        assert_eq!(e.id(), a32(&want["entry id"]), "entry {i}");
    }
    assert_eq!(w.grant.encode(), hx(&c["owner grant (role 5 to K)"]));
    assert_eq!(w.checkpoint, hx(&c["checkpoint plaintext"]));
    assert_eq!(
        Checkpoint::parse(&w.checkpoint).unwrap().encode().unwrap(),
        w.checkpoint
    );
    let mut s = Store::new(w.cid);
    for e in &w.entries {
        s.insert(&e.encode()).unwrap();
    }
    let st = resolve(&s, D * DAY + 7 * 3600).unwrap();
    assert_eq!(st.head.id, w.e(6).id());
    assert!(!st.disputed && st.fork_at.is_none());
}

/// V23 (parts): every part of the three rekeys rebuilt and checked alone and with its top part 0
#[test]
fn v23_parts() {
    let w = world();
    let x = pv();
    let v = &x["V23_parts"]["value"];
    for (i, name) in [
        "first keying (E1)",
        "remove leaves 64 and 200 (E2)",
        "join leaf 7 (E3)",
    ]
    .iter()
    .enumerate()
    {
        let (r, e) = &w.rekeys[i];
        let want = &v[name];
        let bodies = part::rekey_bodies(r).unwrap();
        assert_eq!(part::root_of(&bodies), r.parts_root, "{name}");
        assert_eq!(part::root_of(&bodies).to_vec(), hx(&want["parts root"]), "{name}");
        let parts = part::build_all(&w.cid, &e.id(), 0, &bodies, &[], &w.tk1).unwrap();
        let wp: Vec<Vec<u8>> = want["parts"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(parts, wp, "{name}");
        for p in &parts {
            let alone = part::check(p, None, &w.cid, &w).unwrap();
            assert_eq!(alone.is_pending(), p != &parts[0], "{name}");
            part::check(p, Some(&parts[0]), &w.cid, &w)
                .unwrap()
                .full()
                .unwrap();
        }
    }
    let e2 = &w.rekeys[1];
    let bodies = part::rekey_bodies(&e2.0).unwrap();
    assert_eq!(
        bodies.iter().map(|b| (b.bucket, b.count)).collect::<Vec<_>>(),
        vec![(0xFF, 1), (16, 1), (50, 1)]
    );
    let top = hx(&v["remove leaves 64 and 200 (E2)"]["parts"][0]);
    assert_eq!(Part::parse(&top).unwrap().prefix.len(), 3 * 35);
    for (name, r) in v["refused (with E2's top part 0)"].as_object().unwrap() {
        let b = hx(&r["part"]);
        let got = part::check(&b, Some(&top), &w.cid, &w).err();
        // a top part 0 is checked as itself
        let got = if name.starts_with("top part 0") {
            part::check(
                &hx(&v["remove leaves 64 and 200 (E2)"]["parts"][1]),
                Some(&b),
                &w.cid,
                &w,
            )
            .err()
        } else {
            got
        };
        assert_eq!(
            got.map(|e| format!("{e:?}")).as_deref(),
            r["code"].as_str(),
            "{name}"
        );
    }
}

/// V22 (b): the running digests of day 20775 at 03:00 (list, no entries) and 04:00 (no list)
#[test]
fn v22_running_digests() {
    let w = world();
    let x = pv();
    let v = &x["V22b_running_digests"]["value"];
    let start_t = D * DAY;
    let start = Er {
        epoch: w.e(2).id(),
        period: per(start_t),
    };
    let cp = w.head(4);
    for hour in [3u64, 4] {
        let want = &v[format!("hour {hour}")];
        let end_t = start_t + hour * 3600;
        let end = Er {
            epoch: w.e(2).id(),
            period: per(end_t),
        };
        let root_end = w.root_e1(end.period);
        let s = salt(&want["salt S"]);
        let x_w = a32(&want["X_W"]);
        let present = hour % 3 == 0;
        // nothing changed and nothing joined in the window: no digest wraps, the cover is node 1
        let nodes = missed::cover(8, &[]).unwrap();
        let cw = missed::cover_wraps(
            &w.tree_cp,
            &nodes,
            end.period,
            &s,
            &w.cid,
            &cp.id,
            &x_w,
            Vec::new(),
        )
        .unwrap();
        let mut bodies = vec![Body {
            ptype: part::TYPE_RUNNING,
            bucket: part::BUCKET_TOP,
            index: 0,
            count: 1,
            item_count: 0,
            items: Vec::new(),
        }];
        bodies.extend(missed::cover_bodies(&cw).unwrap());
        let win = Window {
            cid: &w.cid,
            start: &start,
            end: &end,
            end_head: &cp.id,
            salt: &s,
        };
        if present {
            bodies.extend(missed::list_bodies(&win, &w.root_e1(start.period), &x_w, &[]).unwrap());
        }
        let mut dh = DigestHeader {
            dtype: 2,
            cid: w.cid,
            rotations: 0,
            term: 1,
            start_er: start,
            end_er: end,
            start_time: start_t,
            end_time: end_t,
            end_head: cp,
            salt: s,
            parts_root: part::root_of(&bodies),
            kcv: kryfo_ktk::epoch::kcv(&root_end, &w.cid, end.period),
            extras: [0; 112],
            list: present,
            depth: 8,
            list_len: 0,
            signer: [0; 8],
            sig: [0; 64],
        };
        let extras = Extras {
            read_auth_seed: w.r1().read_auth_seed.clone(),
            mention_seed: Zeroizing::new([0; 32]),
            checkpoint: cp.id,
        };
        dh.seal_extras(&root_end, &extras);
        let dh = dh.sign(&w.tk1, &mut 0).unwrap();
        assert_eq!(dh.encode(), hx(&want["digest header"]), "hour {hour}");
        assert_eq!(dh.id(), a32(&want["digest id"]));
        assert_eq!(dh.open_extras(&root_end).unwrap(), extras);
        let parts = part::build_all(&w.cid, &dh.id(), end_t, &bodies, &dh.encode(), &w.tk1).unwrap();
        let wp: Vec<Vec<u8>> = want["parts"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(parts, wp, "hour {hour}");
        for p in &parts {
            part::check(p, Some(&parts[0]), &w.cid, &w)
                .unwrap()
                .full()
                .unwrap();
        }
        assert_eq!(
            part::check(&parts[1], None, &w.cid, &w).err(),
            Some(Error::NotHeld)
        );
        // a member present throughout opens the cover wrap with the root, then the list with X_W
        assert_eq!(*cw[0].open(&root_end, &s, &w.cid, 3, &cp.id).unwrap(), x_w);
        if present {
            let item = Part::parse(&parts[2]).unwrap();
            let it = item.items(18).unwrap();
            assert!(
                missed::open_list(&win, &w.root_e1(start.period), &x_w, 0, it[0])
                    .unwrap()
                    .is_empty()
            );
        }
        if hour == 3 {
            for (name, r) in v["refused (with the digest's top part 0)"].as_object().unwrap() {
                let got = part::check(&hx(&r["part"]), Some(&parts[0]), &w.cid, &w).err();
                assert_eq!(
                    got.map(|e| format!("{e:?}")).as_deref(),
                    r["code"].as_str(),
                    "{name}"
                );
            }
        }
    }
    for (name, r) in v["refused headers"].as_object().unwrap() {
        let got = DigestHeader::parse(&hx(&r["header"])).err();
        assert_eq!(
            got.map(|e| format!("{e:?}")).as_deref(),
            r["code"].as_str(),
            "{name}"
        );
    }
}

/// V21b (c): the join packet for leaf 7, built, signed, sealed with the vector's randomness, opened back
#[test]
fn v21b_join_packet() {
    let w = world();
    let x = pv();
    let v = &x["V21b_join_packet"]["value"];
    let dv = load("door/door.json");
    let d = &dv["V21b_door_requests"]["value"];
    let req0 = hx(&d["seals"][0]["request"]);
    let mc = Keypair::from_seed(&a32(&d["inputs"]["Mc seed"]));
    let jr = JoinRequest {
        cid: w.cid,
        invite_token: req0[34..66].try_into().unwrap(),
        mc: mc.public(),
        rollover_commitment: req0[98..130].try_into().unwrap(),
        mention_commitment: req0[130..162].try_into().unwrap(),
        xwing_public: req0[162..1378].try_into().unwrap(),
        reply_secret: Zeroizing::new(req0[1378..1410].try_into().unwrap()),
        name: req0[1410..1474].try_into().unwrap(),
        avatar_seed: req0[1474..1490].try_into().unwrap(),
        time: u64::from_be_bytes(req0[1490..1498].try_into().unwrap()),
        nonce: req0[1498..1514].try_into().unwrap(),
        note: Vec::new(),
        sig: [0; 64],
    }
    .sign(&mc)
    .unwrap();
    let req = door::Request::Join(jr.clone());
    assert_eq!(
        &*req.encode(),
        &hx(&v["join request (V21b (a) fields, this cid)"])[..]
    );
    assert_eq!(req.hash(), a32(&v["request hash"]));
    let t_jn = D * DAY + 6 * 3600;
    let cert = Certificate {
        cid: w.cid,
        mc: jr.mc,
        mention_commitment: jr.mention_commitment,
        rollover_commitment: jr.rollover_commitment,
        role: 1,
        term: 1,
        issued: t_jn - 10,
        issuer: [0; 8],
        name: jr.name,
        avatar_seed: jr.avatar_seed,
        sig: [0; 64],
    }
    .sign(&w.tk1);
    assert_eq!(cert.encode(), hx(&v["certificate"]));
    let start = Er {
        epoch: w.e(2).id(),
        period: per(D * DAY),
    };
    let mention = EpochKeys::derive(&w.root_e1(start.period), &w.cid, &start).mention;
    assert_eq!(*mention, a32(&v["mention seed (day 20775)"]));
    let (r3, jn) = &w.rekeys[2];
    let packet = JoinPacket::build(
        &w.tree,
        r3,
        7,
        &req,
        PacketInput {
            er: Er {
                epoch: jn.id(),
                period: per(t_jn),
            },
            display_epoch: 3,
            certificate: cert,
            head: w.head(6),
            mention_seed: &mention,
            state: vec![w.grant.encode()],
            post_keys: Vec::new(),
        },
    )
    .unwrap()
    .sign(&w.tk1)
    .unwrap();
    assert_eq!(&*packet.encode().unwrap(), &hx(&v["packet"])[..]);
    let rand: [u8; 64] = hx(&v["seal randomness"]).try_into().unwrap();
    let (enc, ct) = packet.seal(&req, &rand).unwrap();
    assert_eq!(enc.to_vec(), hx(&v["enc"]));
    assert_eq!(ct, hx(&v["ciphertext"]));
    assert_eq!(
        enc.len() + ct.len(),
        v["sealed length"].as_u64().unwrap() as usize
    );
    let seed = a32(&v["joiner x-wing seed"]);
    let back = JoinPacket::open(&seed, &req, &enc, &ct, &w.tk1.public(), History::Off).unwrap();
    assert_eq!(back.leaf, 7);
    assert_eq!(&back.path[..], &packet.path[..]);
    // another term key, a cut ciphertext and one more byte are refused
    let other = Keypair::from_seed(&[0x99; 32]).public();
    assert!(JoinPacket::open(&seed, &req, &enc, &ct, &other, History::Off).is_err());
    assert!(
        JoinPacket::open(
            &seed,
            &req,
            &enc,
            &ct[..ct.len() - 1],
            &w.tk1.public(),
            History::Off
        )
        .is_err()
    );
    let mut more = ct.clone();
    more.push(0);
    assert!(JoinPacket::open(&seed, &req, &enc, &more, &w.tk1.public(), History::Off).is_err());
}
