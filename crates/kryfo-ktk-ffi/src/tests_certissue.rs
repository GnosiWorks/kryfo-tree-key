//! ktk_keeper_certificates: certificates of the new term for the lines a repair after a void keeps

use ktk::certificate::Certificate;
use ktk::entry::Entry;
use ktk::sig::Keypair;
use ktk::types::Pos;

use crate::tests::{ffi, fields, insert_pub};
use crate::tests_repair2::{
    P, T0, TK1, TK2, W, apply, cert, keeper_rekey, line, mc_of, mc_seed, period_of, rebuilt_cert, repair,
    roots, stamp, state, u32le, world,
};
use crate::wire::Writer;
use crate::*;

/// one line of the page: head, prior certificate, role, name, avatar seed
fn item(head: &[u8; 32], prior: &[u8], role: u32, name: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(head)
        .bytes(prior)
        .u32(role)
        .bytes(name)
        .bytes(&[0x42; 16])
        .done()
        .to_vec()
}

struct Issue<'a> {
    store: &'a [u8],
    now: u64,
    floor: u32,
    seed: [u8; 32],
    issued: u64,
    period: u32,
    record: Vec<u8>,
    shut: Vec<u8>,
}

fn issue_in(x: &Issue, cid: &[u8; 32], items: &[Vec<u8>]) -> Vec<u8> {
    Writer::default()
        .bytes(cid)
        .bytes(x.store)
        .u64(x.now)
        .u32(x.floor)
        .bytes(&x.seed)
        .u64(x.issued)
        .u32(x.period)
        .bytes(&x.record)
        .bytes(&x.shut)
        .list(items.iter().map(|i| i.as_slice()))
        .done()
        .to_vec()
}

fn issue(x: &Issue, cid: &[u8; 32], items: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(ktk_keeper_certificates, &issue_in(x, cid, items)).map(|o| fields(&fields(&o)[0]))
}

/// the lines a repair keeps, each with its certificate of term 1
fn prior(w: &W, leaf: u32) -> Vec<u8> {
    item(&mc_of(leaf), &cert(&w.cid, leaf, &TK1, 1), 1, b"line")
}

/// after a real void the keeper repairs, issues the kept lines certificates of term 2 from their term 1
/// ones, and seals with them: the member on the voided epoch and the one on the base both open their seal,
/// check the certificate under the new term key and reach one root; the chain goes on from there
#[test]
fn a_repair_after_a_void_seals_with_issued_certificates() {
    for (h, ahead) in [(0, false), (1, false), (0, true)] {
        let w = world(h, ahead);
        let st = stamp(&w, &w.r2.keeper).unwrap();
        let period = u32le(&st[0]);
        let x = repair(&w, period, &TK2, &[], &[line(0), line(1)], &mc_of(2)).unwrap();
        let e = Entry::parse(&x.wire).unwrap();
        let after = insert_pub(&w.cid, &w.store, w.now, std::slice::from_ref(&x.wire));
        assert_eq!(state(&w.cid, &after, w.now)[3], x.id);
        let base = Issue {
            store: &after,
            now: w.now,
            floor: period,
            seed: TK2,
            issued: e.header.prefix.time,
            period,
            record: vec![],
            shut: mc_of(2).to_vec(),
        };
        let certs = issue(&base, &w.cid, &[prior(&w, 0), prior(&w, 1)]).unwrap();
        assert_eq!(certs.len(), 2);
        let tk2 = Keypair::from_seed(&TK2);
        for (leaf, c) in [0u32, 1].iter().zip(&certs) {
            let n = Certificate::parse(c).unwrap();
            let o = Certificate::parse(&cert(&w.cid, *leaf, &TK1, 1)).unwrap();
            n.verify(&tk2.public()).unwrap();
            assert_eq!(
                (n.cid, n.mc, n.term, n.issued),
                (w.cid, mc_of(*leaf), 2, base.issued)
            );
            assert_eq!(n.mention_commitment, o.mention_commitment);
            assert_eq!(n.rollover_commitment, o.rollover_commitment);
            assert_eq!(&n.name[..4], b"line");
            assert_eq!(n.avatar_seed, [0x42; 16]);
            assert_eq!(n.issuer, tk2.kid());
        }
        // the members take the seals made with them, to one root
        let a = rebuilt_cert(&w, &x, 0, &w.m0, &TK2, &certs[0], 0).unwrap();
        let b = rebuilt_cert(&w, &x, 1, &w.m1, &TK2, &certs[1], 1).unwrap();
        assert_eq!(roots(&w, &a)[0], roots(&w, &b)[0], "h {h} ahead {ahead}");
        // the term 1 certificate is refused by the seals: the gap this call closes
        let old = cert(&w.cid, 0, &TK1, 1);
        assert_eq!(
            rebuilt_cert(&w, &x, 0, &w.m0, &TK2, &old, 0).err(),
            Some(KTK_ERR_VALUE)
        );
        // a certificate issued for another line does not open this member's seal
        assert!(rebuilt_cert(&w, &x, 0, &w.m0, &TK2, &certs[1], 0).is_err());
        // a re-issued certificate (term 2) is a prior one too
        let again = issue(&base, &w.cid, &[item(&mc_of(0), &certs[0], 2, b"line")]).unwrap();
        assert_eq!(Certificate::parse(&again[0]).unwrap().role, 2);
        // the chain goes on from the repair
        let t = e.header.prefix.time + 1;
        let next = keeper_rekey(&w, &x.keeper, &[1], &[], &TK2, Pos::new(0, 2, 2), &x.id, t, &x.id).unwrap();
        apply(&w, &a, &next, &TK2).unwrap();
    }
}

/// the re-issued certificate keeps the line's rollover commitment: its continuity entry checks against it
/// under the new term key
#[test]
fn a_rollover_checks_against_an_issued_certificate() {
    let w = world(0, false);
    let st = stamp(&w, &w.r2.keeper).unwrap();
    let period = u32le(&st[0]);
    let x = Issue {
        store: &w.store,
        now: w.now,
        floor: period,
        seed: TK2,
        issued: w.now,
        period,
        record: vec![],
        shut: vec![],
    };
    let leaf = 1;
    let c = issue(&x, &w.cid, &[prior(&w, leaf)]).unwrap().remove(0);
    let inp = Writer::default()
        .bytes(&w.cid)
        .bytes(&mc_seed(leaf))
        .bytes(&[leaf as u8 + 0xA0; 32])
        .bytes(&[0x33; 32])
        .bytes(&Pos::new(0, 2, 1).bytes())
        .bytes(&w.start2)
        .u64(w.now)
        .done();
    let q = fields(&ffi(ktk_rollover_request, &inp).unwrap());
    let mut pt = vec![1u8];
    pt.extend_from_slice(&q[0]);
    let check = |term: &[u8; 32]| {
        let inp = Writer::default()
            .bytes(&w.cid)
            .bytes(&pt)
            .bytes(&c)
            .bytes(&Keypair::from_seed(term).public())
            .done();
        ffi(ktk_continuity_check, &inp)
    };
    let o = fields(&check(&TK2).unwrap());
    assert_eq!(o[0], mc_of(leaf));
    assert_eq!(check(&TK1).err(), Some(KTK_ERR_VALUE));
}

/// banned, frozen, named or shut out lines, the old term key, a prior certificate no start on the resolved
/// chain issued, another cid, a bad role, a live key twice, the floor and period rules
#[test]
fn certificates_are_refused() {
    let w = world(0, false);
    let st = stamp(&w, &w.r2.keeper).unwrap();
    let period = u32le(&st[0]);
    let ok = || Issue {
        store: &w.store,
        now: w.now,
        floor: period,
        seed: TK2,
        issued: w.now,
        period,
        record: vec![],
        shut: vec![],
    };
    let cid = w.cid;
    let run = |x: &Issue, items: &[Vec<u8>]| issue(x, &cid, items).err();
    let p0 = prior(&w, 0);
    issue(&ok(), &cid, std::slice::from_ref(&p0)).unwrap();
    let v = Some(KTK_ERR_VALUE);
    // the ban record: a ban, a freeze (kind 2), a named line
    for record in [
        ktk::bans::Bans::new(&[(mc_of(0), 1)]).unwrap().to_bytes(&cid),
        ktk::bans::Bans::new(&[(mc_of(0), 2)]).unwrap().to_bytes(&cid),
        ktk::bans::Bans::with_named(&[], &[mc_of(0)])
            .unwrap()
            .to_bytes(&cid),
    ] {
        let x = Issue { record, ..ok() };
        assert_eq!(run(&x, std::slice::from_ref(&p0)), v);
    }
    // a rolled line: its head shut out, or its live key (a voided rollover's old key, Amendment 43)
    let rolled = item(&[0x55; 32], &cert(&cid, 0, &TK1, 1), 1, b"");
    issue(&ok(), &cid, std::slice::from_ref(&rolled)).unwrap();
    for shut in [[0x55; 32], mc_of(0)] {
        let x = Issue {
            shut: shut.to_vec(),
            ..ok()
        };
        assert_eq!(run(&x, std::slice::from_ref(&rolled)), v);
    }
    // a banned head on a rolled line
    let x = Issue {
        record: ktk::bans::Bans::new(&[([0x55; 32], 1)]).unwrap().to_bytes(&cid),
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&rolled)), v);
    // the old term key signs nothing now
    let x = Issue { seed: TK1, ..ok() };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_SIGNER));
    // a prior certificate by a key no start on the resolved chain holds, one naming the wrong term, one
    // broken, one of another cid
    let stranger = item(&mc_of(0), &cert(&cid, 0, &[0x99; 32], 1), 1, b"");
    assert_eq!(run(&ok(), &[stranger]), Some(KTK_ERR_SIGNER));
    let wrong_term = item(&mc_of(0), &cert(&cid, 0, &TK1, 2), 1, b"");
    assert_eq!(run(&ok(), &[wrong_term]), Some(KTK_ERR_SIGNER));
    let mut broken = cert(&cid, 0, &TK1, 1);
    broken[200] ^= 1;
    assert!(run(&ok(), &[item(&mc_of(0), &broken, 1, b"")]).is_some());
    let other = item(&mc_of(0), &cert(&[0x32; 32], 0, &TK1, 1), 1, b"");
    assert_eq!(run(&ok(), &[other]), Some(KTK_ERR_CID));
    // role codes outside 1.4, a live key twice, a name too long or not text
    for role in [0, 99, 256] {
        let r = run(&ok(), &[item(&mc_of(0), &cert(&cid, 0, &TK1, 1), role, b"")]);
        assert!(r == v || r == Some(KTK_ERR_FRAMING), "role {role}");
    }
    assert_eq!(run(&ok(), &[p0.clone(), p0.clone()]), v);
    assert_eq!(
        run(&ok(), &[item(&mc_of(0), &cert(&cid, 0, &TK1, 1), 1, &[b'a'; 65])]),
        Some(KTK_ERR_CAP)
    );
    assert!(
        run(
            &ok(),
            &[item(&mc_of(0), &cert(&cid, 0, &TK1, 1), 1, &[0xff, 0xfe])]
        )
        .is_some()
    );
    // the floor: the period above it is not stored yet, below it is refused
    let x = Issue {
        floor: period - 1,
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_UNSAVED));
    let x = Issue {
        floor: period + 1,
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_PERIOD));
    // the period is the issued time's, and not below the head's
    let x = Issue {
        issued: w.now + P,
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_PERIOD));
    let early = T0 + 1;
    let x = Issue {
        issued: early,
        period: period_of(0, early),
        floor: period_of(0, early),
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_PERIOD));
    // shut out not whole keys
    let x = Issue {
        shut: vec![0; 31],
        ..ok()
    };
    assert_eq!(run(&x, std::slice::from_ref(&p0)), Some(KTK_ERR_FRAMING));
}

pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let w = world(0, false);
    let period = (w.now / P) as u32;
    let x = Issue {
        store: &w.store,
        now: w.now,
        floor: period,
        seed: TK2,
        issued: w.now,
        period,
        record: vec![],
        shut: mc_of(2).to_vec(),
    };
    vec![(
        "keeper_certificates",
        ktk_keeper_certificates,
        issue_in(&x, &w.cid, &[prior(&w, 0), prior(&w, 1)]),
    )]
}
