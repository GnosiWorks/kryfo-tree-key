//! the genesis from the owner seed (V5 from its seeds) and the keeper's mention seed of a day (8.8)

use ktk::digest::DAY;
use ktk::entry::Entry;
use ktk::owner;
use ktk::sig::Keypair;
use ktk::types::Pos;
use serde_json::Value;

use crate::tests::{CID, Ext, Rk, TERM_SEED, cert_for, ffi, fields, list, load, rk, term_pub};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

/// the V2 seeds and the 64 cross-checked ml-dsa-65 public keys of mldsa-cross.json
struct Seeds {
    o0: Vec<u8>,
    s: Vec<u8>,
    salt: Vec<u8>,
    pks: Vec<u8>,
}

fn seeds() -> Seeds {
    let v = load("vectors-0.2.json");
    let oc = &v["owner_chain"]["value"];
    let ml = load("mldsa/mldsa-cross.json");
    let rows = ml["keys"].as_array().unwrap();
    assert_eq!(rows.len(), 64);
    let mut pks = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["k"].as_u64().unwrap(), i as u64 + 1);
        pks.extend(hx(&row["pk"]));
    }
    Seeds {
        o0: hx(&v["keys"]["value"]["O_0 seed"]),
        s: hx(&oc["S"]),
        salt: hx(&oc["genesis salt"]),
        pks,
    }
}

fn genesis_in(x: &Seeds, ctype: u32, h: u32, p: u32, pks: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(&x.o0)
        .bytes(&x.s)
        .bytes(&x.salt)
        .u32(ctype)
        .u32(h)
        .u32(p)
        .bytes(pks)
        .done()
        .to_vec()
}

#[test]
fn genesis_is_v5_from_its_seeds() {
    let x = seeds();
    let v = load("vectors-0.2.json");
    let gv = &v["genesis"]["value"];
    let f = fields(&ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &x.pks)).unwrap());
    assert_eq!(f.len(), 3);
    let mut want = hx(&gv["header"]);
    want.extend(hx(&gv["body"]));
    want.extend(hx(&gv["signature"]));
    want.extend([0, 0]);
    assert_eq!(f[0], want, "the V5 wire byte for byte");
    assert_eq!(f[0].len(), 350);
    assert_eq!(f[1], hx(&gv["cid"]));
    assert_eq!(f[2], hx(&gv["entry id"]));
    // c_1 is V2's, made from the 64 public keys
    let g = owner::check_genesis(&Entry::parse(&f[0]).unwrap()).unwrap();
    assert_eq!(g.chain_head.to_vec(), hx(&v["owner_chain"]["value"]["c_1"]));
    assert_eq!(g.owner_key.to_vec(), hx(&v["keys"]["value"]["O_0"]));
}

#[test]
fn genesis_refusals_and_history_off() {
    let x = seeds();
    // history off with each allowed period; the period is in the body and the cid moves with it
    let mut cids = Vec::new();
    for p in [300, 900, 3600] {
        let f = fields(&ffi(ktk_genesis, &genesis_in(&x, 2, 0, p, &x.pks)).unwrap());
        let g = owner::check_genesis(&Entry::parse(&f[0]).unwrap()).unwrap();
        assert!(!g.history_on);
        assert_eq!(u32::from(g.period), p);
        assert_eq!(g.cid().to_vec(), f[1]);
        cids.push(f[1].clone());
    }
    cids.dedup();
    assert_eq!(cids.len(), 3);
    let official = fields(&ffi(ktk_genesis, &genesis_in(&x, 3, 1, 0, &x.pks)).unwrap());
    assert_eq!(official[0][169 + 80], 3, "community type in the body");
    // the period against the history mode
    for (h, p) in [(0, 0), (0, 600), (1, 900), (0, 70_000)] {
        assert_eq!(
            ffi(ktk_genesis, &genesis_in(&x, 1, h, p, &x.pks)),
            Err(KTK_ERR_PERIOD),
            "history {h} period {p}"
        );
    }
    assert_eq!(
        ffi(ktk_genesis, &genesis_in(&x, 4, 1, 0, &x.pks)),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        ffi(ktk_genesis, &genesis_in(&x, 1, 2, 0, &x.pks)),
        Err(KTK_ERR_VALUE)
    );
    // 63 keys, 65 keys, a key one byte short
    let n = 1952;
    assert_eq!(
        ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &x.pks[..63 * n])),
        Err(KTK_ERR_FRAMING)
    );
    let mut more = x.pks.clone();
    more.extend(&x.pks[..n]);
    assert_eq!(
        ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &more)),
        Err(KTK_ERR_CAP)
    );
    assert_eq!(
        ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &x.pks[..64 * n - 1])),
        Err(KTK_ERR_FRAMING)
    );
    // another pk_64 gives another chain head and so another community
    let mut other = x.pks.clone();
    other[64 * n - 1] ^= 1;
    let a = fields(&ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &x.pks)).unwrap());
    let b = fields(&ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &other)).unwrap());
    assert_ne!(a[1], b[1]);
}

const P: u64 = 900;
/// 2026-11-18 20:26:40 UTC
const T: u64 = 1_795_000_000;

fn day_of(t: u64) -> u32 {
    (t / DAY) as u32
}

/// the period of a time with history h
fn period_of(h: u32, t: u64) -> u32 {
    if h == 1 { 0 } else { (t / P) as u32 }
}

fn fields_at(w: &mut Writer, h: u32, seq: u64, prev: &[u8], epoch: &[u8], t: u64) {
    let p = period_of(h, t);
    w.bytes(&TERM_SEED)
        .bytes(&Pos::new(0, 1, seq).bytes())
        .bytes(prev)
        .u64(t)
        .bytes(epoch)
        .u32(p)
        .u32(seq as u32)
        .bytes(&[0; 32])
        .u32(p);
}

fn first(h: u32, leaves: &[u32], t: u64) -> Rk {
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .u32(h)
        .u32(3)
        .bytes(&leaves.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<u8>>());
    fields_at(&mut w, h, 1, &[7; 32], &[0; 32], t);
    rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap())
}

fn path(h: u32, r: &Rk, removed: &[u32], seq: u64, t: u64) -> Rk {
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .u32(h)
        .bytes(&r.keeper)
        .u32(1)
        .bytes(&removed.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<u8>>())
        .bytes(&[]);
    fields_at(&mut w, h, seq, &r.epoch, &r.epoch, t);
    rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap())
}

/// a member of the first keying through its rebuild seal
fn member(h: u32, r: &Rk, leaf: u32) -> Vec<u8> {
    let (cert, mc) = cert_for(leaf, &TERM_SEED);
    let seed = [leaf as u8 + 0x60; 32];
    let public = ktk::xwing::public_key(&seed).unwrap();
    let page = Writer::default()
        .u32(leaf)
        .bytes(&public)
        .bytes(&cert)
        .done()
        .to_vec();
    let w = Writer::default()
        .bytes(&CID)
        .u32(1)
        .u32(h)
        .bytes(&r.keeper)
        .bytes(&list(&[page]))
        .done();
    let seals = fields(&ffi(ktk_keeper_rebuild_seals, &w).unwrap());
    let items = fields(&seals[0]);
    let w = Writer::default()
        .bytes(&CID)
        .u32(h)
        .u32(1)
        .bytes(&term_pub())
        .bytes(&mc)
        .bytes(&[])
        .bytes(&r.wire)
        .u32(leaf)
        .bytes(&seed)
        .bytes(&items[0])
        .bytes(&r.list)
        .bytes(&list(&r.parts))
        .done();
    fields(&ffi(ktk_member_rebuilt, &w).unwrap())[0].clone()
}

fn apply(h: u32, m: &[u8], r: &Rk) -> Vec<u8> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(h)
        .bytes(m)
        .bytes(&term_pub())
        .bytes(&r.wire)
        .bytes(&r.list)
        .bytes(&list(&r.parts))
        .done();
    ffi(ktk_member_apply, &w).unwrap()
}

fn advance(h: u32, m: &[u8], p: u32) -> Vec<u8> {
    let w = Writer::default().bytes(&CID).u32(h).bytes(m).u32(p).done();
    ffi(ktk_member_advance, &w).unwrap()
}

/// the member's mention seed of its epoch at its period (ktk_epoch_keys)
fn member_mention(h: u32, m: &[u8], epoch: &[u8]) -> Vec<u8> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(h)
        .bytes(m)
        .bytes(epoch)
        .bytes(&[])
        .done();
    fields(&ffi(ktk_epoch_keys, &w).unwrap())[2].clone()
}

fn seed_in(h: u32, r: &Rk, p: u32, wire: &[u8], day: u32) -> Vec<u8> {
    Writer::default()
        .bytes(&CID)
        .u32(1)
        .u32(h)
        .bytes(&r.keeper)
        .u32(p)
        .bytes(wire)
        .u32(day)
        .done()
        .to_vec()
}

fn mention(h: u32, r: &Rk, day: u32) -> Result<(Vec<u8>, Vec<u8>, u32), i32> {
    let p = if h == 1 { 0 } else { P as u32 };
    ffi(ktk_keeper_mention_seed, &seed_in(h, r, p, &r.wire, day)).map(|o| {
        let f = fields(&o);
        (f[0].clone(), f[1].clone(), u32le(&f[2]))
    })
}

#[test]
fn the_keepers_mention_seed_is_the_members_history_off() {
    let h = 0;
    let d = day_of(T);
    // the first keying (a rebuild) at T: day d's seed is its own ER
    let r1 = first(h, &[0, 5], T);
    let a = member(h, &r1, 0);
    let (s, e, p) = mention(h, &r1, d).unwrap();
    assert_eq!(e, r1.epoch);
    assert_eq!(p, (T / P) as u32);
    assert_eq!(s, member_mention(h, &a, &r1.epoch), "the joiner's ER, same seed");
    // later the same day it stays that ER
    assert_eq!(mention(h, &r1, d).unwrap().0, s);
    // the next day: the ER in force at 00:00 UTC, the epoch ticked to that period
    let p1 = ((u64::from(d) + 1) * DAY / P) as u32;
    let (s1, e1, q1) = mention(h, &r1, d + 1).unwrap();
    assert_eq!((e1.clone(), q1), (r1.epoch.clone(), p1));
    assert_eq!(s1, member_mention(h, &advance(h, &a, p1), &r1.epoch));
    assert_ne!(s1, s);
    // a day before the rekey: an older ER, not held
    assert_eq!(mention(h, &r1, d - 1), Err(KTK_ERR_NOT_HELD));
    // a path rekey on day d + 1: that day began in the old epoch (not held), the day after in the new one
    let t2 = (u64::from(d) + 1) * DAY + 3_600;
    let r2 = path(h, &r1, &[5], 2, t2);
    assert_eq!(mention(h, &r2, d + 1), Err(KTK_ERR_NOT_HELD));
    let a2 = apply(h, &advance(h, &a, (t2 / P) as u32), &r2);
    let p2 = ((u64::from(d) + 2) * DAY / P) as u32;
    let (s2, e2, q2) = mention(h, &r2, d + 2).unwrap();
    assert_eq!((e2, q2), (r2.epoch.clone(), p2));
    assert_eq!(s2, member_mention(h, &advance(h, &a2, p2), &r2.epoch));
    // the rekey entry must be the blob's newest
    assert_eq!(
        ffi(
            ktk_keeper_mention_seed,
            &seed_in(h, &r2, P as u32, &r1.wire, d + 2)
        ),
        Err(KTK_ERR_NOT_HELD)
    );
    // the period must be the genesis's: one of the three with history off
    for p in [0, 600, 70_000] {
        assert_eq!(
            ffi(ktk_keeper_mention_seed, &seed_in(h, &r1, p, &r1.wire, d)),
            Err(KTK_ERR_PERIOD)
        );
    }
    // no rekey entry, a bent one
    assert!(ffi(ktk_keeper_mention_seed, &seed_in(h, &r1, P as u32, b"", d)).is_err());
    let mut bent = r1.wire.clone();
    bent[100] ^= 1;
    assert!(ffi(ktk_keeper_mention_seed, &seed_in(h, &r1, P as u32, &bent, d)).is_err());
}

#[test]
fn the_keepers_mention_seed_is_the_members_history_on() {
    let h = 1;
    let d = day_of(T);
    let r1 = first(h, &[0, 5], T);
    let a = member(h, &r1, 0);
    let (s, e, p) = mention(h, &r1, d).unwrap();
    assert_eq!((e, p), (r1.epoch.clone(), 0));
    assert_eq!(s, member_mention(h, &a, &r1.epoch));
    // with history on the ER has period 0: every later day has the same seed until the next rekey
    assert_eq!(mention(h, &r1, d + 9).unwrap().0, s);
    let t2 = (u64::from(d) + 1) * DAY + 60;
    let r2 = path(h, &r1, &[5], 2, t2);
    assert_eq!(mention(h, &r2, d + 1), Err(KTK_ERR_NOT_HELD));
    let a2 = apply(h, &a, &r2);
    let (s2, e2, _) = mention(h, &r2, d + 2).unwrap();
    assert_eq!(e2, r2.epoch);
    assert_eq!(s2, member_mention(h, &a2, &r2.epoch));
    assert_ne!(s2, s);
    assert_eq!(
        ffi(ktk_keeper_mention_seed, &seed_in(h, &r1, 900, &r1.wire, d)),
        Err(KTK_ERR_PERIOD)
    );
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let x = seeds();
    let r1 = first(0, &[0, 5], T);
    vec![
        ("genesis", ktk_genesis, genesis_in(&x, 1, 1, 0, &x.pks)),
        (
            "keeper_mention_seed",
            ktk_keeper_mention_seed,
            seed_in(0, &r1, P as u32, &r1.wire, day_of(T)),
        ),
    ]
}

#[test]
fn the_genesis_signs_with_o0_only() {
    let x = seeds();
    let f = fields(&ffi(ktk_genesis, &genesis_in(&x, 1, 1, 0, &x.pks)).unwrap());
    let e = Entry::parse(&f[0]).unwrap();
    let o0 = Keypair::from_seed(&x.o0.clone().try_into().unwrap());
    assert!(e.verify_sig(&o0.public()).is_ok());
    let other = Keypair::from_seed(&x.s.clone().try_into().unwrap());
    assert!(e.verify_sig(&other.public()).is_err());
}
