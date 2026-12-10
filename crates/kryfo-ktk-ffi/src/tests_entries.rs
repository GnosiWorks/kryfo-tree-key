//! ktk_keeper_entry: a requests, continuity or dispute entry signed by the keeper is taken by the store and
//! opened by a member; a second signature at one position, a malformed plaintext and a period off the clock
//! rules are refused

use ktk::bans::Bans;
use ktk::entry::{Entry, types};
use ktk::owner::{CommunityType, Genesis};
use ktk::request::{self, Action, Request};
use ktk::sig::Keypair;
use ktk::term::{OwnerFields, Reason, StartHeader, TermStart};
use ktk::types::{Head, Pos};

use crate::tests::{Ext, TERM_SEED, ffi, fields, insert_pub, list};
use crate::wire::Writer;
use crate::*;

const P: u64 = 900;
const T0: u64 = 1_795_000_000;
const NOW: u64 = T0 + 300;

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn period(t: u64) -> u32 {
    (t / P) as u32
}

/// a private tree, history off, P 900: genesis, owner start (0, 1) with TERM_SEED's key, first keying at
/// (0, 1, 1) of leaves 0 to 2, all in the keeper's store
struct Chain {
    cid: [u8; 32],
    store: Vec<u8>,
    keeper: Vec<u8>,
    rekey: Entry,
    parts: Vec<Vec<u8>>,
    leaf_list: Vec<u8>,
}

fn chain() -> Chain {
    let o = Keypair::from_seed(&[0x51; 32]);
    let tk = Keypair::from_seed(&TERM_SEED);
    let g = Genesis {
        owner_key: o.public(),
        chain_head: [0x52; 32],
        salt: [0x53; 16],
        community_type: CommunityType::PrivateTree,
        history_on: false,
        period: P as u16,
    };
    let genesis = ktk::owner::build_genesis(&g, &o);
    let cid = g.cid();
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: Keypair::from_seed(&[0x54; 32]).public(),
        term_key: tk.public(),
        relay_write_key: [0xE0; 32],
        owner: Some(OwnerFields {
            pinned_rotation: genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![],
        }),
    };
    let sh = StartHeader {
        cid,
        rotations: 0,
        term: 1,
        base: genesis.id(),
        time: T0,
        epoch: [0; 32],
        period: period(T0),
    };
    let start = ktk::term::build_owner_start(&sh, &ts, &o);
    let t1 = T0 + 60;
    let mut w = Writer::default();
    w.bytes(&cid)
        .u32(1)
        .u32(0)
        .u32(3)
        .bytes(&crate::tests::leaves(&[0, 1, 2]))
        .bytes(&TERM_SEED)
        .bytes(&Pos::new(0, 1, 1).bytes())
        .bytes(&start.id())
        .u64(t1)
        .bytes(&[0; 32])
        .u32(period(t1))
        .u32(1)
        .bytes(&[5; 32])
        .u32(period(t1));
    let f = fields(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&cid).done()).unwrap();
    let store = insert_pub(
        &cid,
        &blob,
        NOW,
        &[genesis.encode(), start.encode(), f[1].clone()],
    );
    Chain {
        cid,
        store,
        keeper: f[0].clone(),
        rekey: Entry::parse(&f[1]).unwrap(),
        parts: fields(&f[5]),
        leaf_list: f[6].clone(),
    }
}

/// what one call signs
#[derive(Clone, Copy)]
struct In<'a> {
    etype: u32,
    seq: u64,
    prev: [u8; 32],
    time: u64,
    period: u32,
    floor: u32,
    record: &'a [u8],
    plain: &'a [u8],
    cert_term: &'a [u8],
    applied: &'a [u8],
}

impl<'a> In<'a> {
    fn new(c: &Chain, etype: u32, plain: &'a [u8], record: &'a [u8]) -> Self {
        let time = T0 + 120;
        In {
            etype,
            seq: 2,
            prev: c.rekey.id(),
            time,
            period: period(time),
            floor: period(time),
            record,
            plain,
            cert_term: &[],
            applied: &[],
        }
    }
}

fn entry_in(c: &Chain, store: &[u8], x: &In) -> Vec<u8> {
    Writer::default()
        .bytes(&c.cid)
        .u32(1)
        .u32(0)
        .bytes(&c.keeper)
        .u32(x.floor)
        .bytes(x.record)
        .bytes(&TERM_SEED)
        .bytes(store)
        .u32(x.etype)
        .bytes(&Pos::new(0, 1, x.seq).bytes())
        .bytes(&x.prev)
        .u64(x.time)
        .u32(x.period)
        .bytes(x.plain)
        .bytes(x.cert_term)
        .bytes(x.applied)
        .done()
        .to_vec()
}

/// wire entry and id
fn sign(c: &Chain, store: &[u8], x: &In) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let f = fields(&ffi(ktk_keeper_entry, &entry_in(c, store, x))?);
    assert_eq!(f.len(), 2);
    Ok((f[0].clone(), f[1].clone()))
}

/// the store's results for one wire entry: status, code
fn insert_one(c: &Chain, store: &[u8], wire: &[u8]) -> (Vec<u8>, [u8; 2]) {
    let inp = Writer::default()
        .bytes(&c.cid)
        .bytes(store)
        .u64(NOW)
        .list([wire])
        .list([])
        .done();
    let f = fields(&ffi(ktk_store_insert, &inp).unwrap());
    (f[0].clone(), f[1][..2].try_into().unwrap())
}

/// the head of the store's state view
fn head_of(c: &Chain, store: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let inp = Writer::default().bytes(&c.cid).bytes(store).u64(NOW).done();
    let f = fields(&ffi(ktk_store_state, &inp).unwrap());
    (f[2].clone(), f[3].clone())
}

/// a member at leaf 0 of the first keying, its path stepped to `p`
fn member(c: &Chain, p: u32) -> Vec<u8> {
    let tk = Keypair::from_seed(&TERM_SEED);
    let mc = Keypair::from_seed(&[0x55; 32]).public();
    let cert = ktk::certificate::Certificate {
        cid: c.cid,
        mc,
        mention_commitment: [1; 32],
        rollover_commitment: [2; 32],
        role: 1,
        term: 1,
        issued: 1,
        issuer: tk.kid(),
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(&tk)
    .encode();
    let seed = [0x56; 32];
    let page = Writer::default()
        .u32(0)
        .bytes(&ktk::xwing::public_key(&seed).unwrap())
        .bytes(&cert)
        .done()
        .to_vec();
    let w = Writer::default()
        .bytes(&c.cid)
        .u32(1)
        .u32(0)
        .bytes(&c.keeper)
        .bytes(&list(&[page]))
        .done();
    let seals = fields(&ffi(ktk_keeper_rebuild_seals, &w).unwrap());
    let w = Writer::default()
        .bytes(&c.cid)
        .u32(0)
        .u32(1)
        .bytes(&tk.public())
        .bytes(&mc)
        .bytes(&[])
        .bytes(&c.rekey.encode())
        .u32(0)
        .bytes(&seed)
        .bytes(&fields(&seals[0])[0])
        .bytes(&c.leaf_list)
        .bytes(&list(&c.parts))
        .done();
    let m = fields(&ffi(ktk_member_rebuilt, &w).unwrap())[0].clone();
    let w = Writer::default().bytes(&c.cid).u32(0).bytes(&m).u32(p).done();
    ffi(ktk_member_advance, &w).unwrap()
}

/// the member's open of a wire entry: type, plaintext
fn open(c: &Chain, m: &[u8], wire: &[u8]) -> (u32, Vec<u8>) {
    let w = Writer::default()
        .bytes(&c.cid)
        .u32(0)
        .bytes(m)
        .bytes(&c.rekey.id())
        .bytes(&[])
        .done();
    let log = fields(&ffi(ktk_epoch_keys, &w).unwrap())[1].clone();
    let w = Writer::default()
        .bytes(&log)
        .bytes(&Keypair::from_seed(&TERM_SEED).public())
        .bytes(wire)
        .done();
    let f = fields(&ffi(ktk_entry_open, &w).unwrap());
    (u32le(&f[0]), f[3].clone())
}

fn admin() -> Keypair {
    Keypair::from_seed(&[0x57; 32])
}

fn req(c: &Chain, id: u8, a: Action) -> Request {
    let made = Head {
        pos: c.rekey.pos(),
        id: c.rekey.id(),
    };
    Request::sign(&admin(), c.cid, made, T0 + 100, [id; 16], a)
}

fn ban(c: &Chain, id: u8, line: [u8; 32]) -> Request {
    req(
        c,
        id,
        Action::Ban {
            delete_all: false,
            heads: vec![line],
        },
    )
}

fn record_after(c: &Chain, actions: &[&Action]) -> Vec<u8> {
    let mut b = Bans::default();
    for a in actions {
        b.apply(a).unwrap();
    }
    b.to_bytes(&c.cid)
}

fn kp(name: &str) -> Keypair {
    Keypair::from_seed(&ktk::label::h(&[b"ffi entry", name.as_bytes()]))
}

fn rollover(c: &Chain, old: &Keypair, rk: &Keypair, new: &Keypair, n: u8) -> Vec<u8> {
    ktk::door::Rollover {
        cid: c.cid,
        old_mc: [0; 32],
        rk: [0; 32],
        new_mc: [0; 32],
        new_rollover_commitment: [7; 32],
        new_mention_commitment: [8; 32],
        xwing_public: ktk::xwing::public_key(&[n; 32]).unwrap(),
        reply_secret: zeroize::Zeroizing::new([10; 32]),
        last_head: Head {
            pos: c.rekey.pos(),
            id: c.rekey.id(),
        },
        time: T0 + 100,
        nonce: [n; 16],
        sigs: [[0; 64]; 3],
    }
    .sign(old, rk, new)
    .encode()
    .to_vec()
}

/// a kind 1 dispute over the line of kp("mc"), its certificate signed by TERM_SEED's key in term 1
fn dispute(c: &Chain, claims: [Vec<u8>; 2]) -> (Vec<u8>, [u8; 32]) {
    let (mc, rk) = (kp("mc"), kp("rk"));
    let cert = ktk::certificate::Certificate {
        cid: c.cid,
        mc: mc.public(),
        mention_commitment: [3; 32],
        rollover_commitment: ktk::door::rollover_commitment(&rk.public()),
        role: 1,
        term: 1,
        issued: T0,
        issuer: [0; 8],
        name: [0; 64],
        avatar_seed: [4; 16],
        sig: [0; 64],
    }
    .sign(&Keypair::from_seed(&TERM_SEED));
    let d = ktk::dispute::Dispute {
        kind: 1,
        line: mc.public(),
        claimed: mc.public(),
        certificate: cert,
        continuity: [0; 32],
        removed: vec![mc.public()],
        claims,
    };
    (d.encode(), mc.public())
}

fn two_claims(c: &Chain) -> [Vec<u8>; 2] {
    let (mc, rk) = (kp("mc"), kp("rk"));
    [
        rollover(c, &mc, &rk, &kp("a"), 1),
        rollover(c, &mc, &rk, &kp("b"), 2),
    ]
}

/// a requests entry made by the call: the store takes it as its new head, a member opens it with its own
/// log key and reads the requests as signed; the same position is refused once stored, and every type the
/// call writes goes the same way
#[test]
fn entries_round_trip_through_the_store_and_a_member() {
    let c = chain();
    let line = [0x60; 32];
    let q = ban(&c, 1, line);
    let plain = request::encode_requests(core::slice::from_ref(&q));
    let record = record_after(&c, &[&q.action]);
    let x = In::new(&c, 4, &plain, &record);
    let (wire, id) = sign(&c, &c.store, &x).unwrap();
    let e = Entry::parse(&wire).unwrap();
    assert_eq!(e.etype(), types::REQUESTS);
    assert_eq!(e.id().to_vec(), id);
    let (s1, st) = insert_one(&c, &c.store, &wire);
    assert_eq!(st, [0, 0], "the store takes it as new");
    let (hpos, hid) = head_of(&c, &s1);
    assert_eq!(hpos, Pos::new(0, 1, 2).bytes());
    assert_eq!(hid, id);
    let m = member(&c, x.period);
    let (t, pt) = open(&c, &m, &wire);
    assert_eq!(t, 4);
    assert_eq!(request::parse_requests(&pt).unwrap(), vec![q.clone()]);
    // the same position again once stored: refused, nothing signed; before the store it is the caller's
    // crash case and signs (that one never left)
    assert_eq!(sign(&c, &s1, &x), Err(KTK_ERR_SIGNED));
    assert!(sign(&c, &c.store, &x).is_ok());
    // a position below the newest the key signed: refused the same way
    let low = In {
        seq: 1,
        prev: [0; 32],
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &s1, &low), Err(KTK_ERR_SIGNED));

    // continuity at seq 3 after it
    let (old, rk, new) = (kp("old"), kp("rk2"), kp("new"));
    let mut cont = vec![1u8];
    cont.extend(rollover(&c, &old, &rk, &new, 3));
    let x3 = In {
        seq: 3,
        prev: e.id(),
        ..In::new(&c, 6, &cont, &record)
    };
    let (w3, id3) = sign(&c, &s1, &x3).unwrap();
    let (s3, st) = insert_one(&c, &s1, &w3);
    assert_eq!(st, [0, 0]);
    assert_eq!(head_of(&c, &s3).1, id3);
    assert_eq!(open(&c, &m, &w3), (6, cont.clone()));

    // dispute at seq 4: the record is the one ktk_keeper_dispute gave
    let (dplain, dline) = dispute(&c, two_claims(&c));
    let term = Keypair::from_seed(&TERM_SEED).public();
    let kd = Writer::default()
        .bytes(&c.cid)
        .u32(0)
        .bytes(&record)
        .bytes(&dplain)
        .bytes(&term)
        .bytes(&[])
        .done();
    let frozen = fields(&ffi(ktk_keeper_dispute, &kd).unwrap())[0].clone();
    let x4 = In {
        seq: 4,
        prev: Entry::parse(&w3).unwrap().id(),
        cert_term: &term,
        ..In::new(&c, 7, &dplain, &frozen)
    };
    // the record before the freeze: refused
    let unfrozen = In {
        record: &record,
        ..x4
    };
    assert_eq!(sign(&c, &s3, &unfrozen), Err(KTK_ERR_VALUE));
    let (w4, id4) = sign(&c, &s3, &x4).unwrap();
    let (s4, st) = insert_one(&c, &s3, &w4);
    assert_eq!(st, [0, 0]);
    assert_eq!(head_of(&c, &s4).1, id4);
    let (t, pt) = open(&c, &m, &w4);
    assert_eq!((t, &pt), (7, &dplain));
    let check = Writer::default()
        .bytes(&c.cid)
        .bytes(&pt)
        .bytes(&term)
        .bytes(&[])
        .done();
    let f = fields(&ffi(ktk_dispute_check, &check).unwrap());
    assert_eq!(f[1], dline);
}

/// 5.6: the period is the stored floor and that of the time; a repair stamped ahead of the clock (Amendment
/// 46) lets the keeper sign at once at the stamp ktk_keeper_due gives, and the store and a member take it
#[test]
fn the_period_follows_the_floor_and_the_stamp() {
    let c = chain();
    let line = [0x61; 32];
    let q = ban(&c, 2, line);
    let plain = request::encode_requests(core::slice::from_ref(&q));
    let record = record_after(&c, &[&q.action]);
    let x = In::new(&c, 4, &plain, &record);
    // the floor below or above the period
    let below = In {
        floor: x.period + 1,
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &c.store, &below), Err(KTK_ERR_PERIOD));
    let above = In {
        floor: x.period - 1,
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &c.store, &above), Err(KTK_ERR_UNSAVED));
    // a period that is not the time's, at the floor
    let off = In {
        period: x.period + 1,
        floor: x.period + 1,
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &c.store, &off), Err(KTK_ERR_PERIOD));
    // a repair stamped one period ahead of the clock: due stamps there
    let now = T0 + 130;
    let ahead = period(now) + 1;
    let due = Writer::default()
        .bytes(&c.cid)
        .u32(ahead)
        .bytes(&record)
        .u64(now)
        .u32(P as u32)
        .u32(1)
        .u32(1)
        .u64(T0)
        .u32(period(T0))
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .u32(3)
        .bytes(&[])
        .bytes(&[])
        .u32(ahead)
        .done();
    let d = fields(&ffi(ktk_keeper_due, &due).unwrap());
    assert_eq!(u32le(&d[0]), 0, "no wait");
    let (dp, dt) = (u32le(&d[1]), u64::from_le_bytes(d[2][..].try_into().unwrap()));
    assert_eq!((dp, dt), (ahead, u64::from(ahead) * P));
    let pre = Writer::default()
        .bytes(&c.cid)
        .u32(ahead)
        .bytes(&record)
        .u32(dp)
        .done();
    let floor = u32le(&fields(&ffi(ktk_keeper_prepare, &pre).unwrap())[1]);
    let stamped = In {
        time: dt,
        period: dp,
        floor,
        ..In::new(&c, 4, &plain, &record)
    };
    let (wire, id) = sign(&c, &c.store, &stamped).unwrap();
    let (s, st) = insert_one(&c, &c.store, &wire);
    assert_eq!(st, [0, 0]);
    assert_eq!(head_of(&c, &s).1, id);
    let m = member(&c, dp);
    assert_eq!(open(&c, &m, &wire).0, 4);
    // the clock alone, below the stamp: refused at that floor
    let clock = In {
        time: now,
        period: period(now),
        floor,
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &c.store, &clock), Err(KTK_ERR_PERIOD));
    // after the stamped entry the clock period is below prev's: refused even at a matching floor
    let back = In {
        seq: 3,
        prev: Entry::parse(&wire).unwrap().id(),
        time: now,
        period: period(now),
        floor: period(now),
        ..In::new(&c, 4, &plain, &record)
    };
    assert_eq!(sign(&c, &s, &back), Err(KTK_ERR_PERIOD));
}

/// the position and the call's own fields: seq 0, a prev that is not held one below, a keeper blob out of
/// step with the chain, another term key, a type the call does not write, extras on a non-dispute
#[test]
fn positions_and_fields_are_checked() {
    let c = chain();
    let q = ban(&c, 3, [0x62; 32]);
    let plain = request::encode_requests(core::slice::from_ref(&q));
    let record = record_after(&c, &[&q.action]);
    let at = |f: fn(&mut In)| {
        let mut x = In::new(&c, 4, &plain, &record);
        f(&mut x);
        sign(&c, &c.store, &x).err()
    };
    assert_eq!(at(|x| x.seq = 0), Some(KTK_ERR_POSITION));
    assert_eq!(at(|x| x.prev = [9; 32]), Some(KTK_ERR_PREV));
    assert_eq!(at(|x| x.seq = 3), Some(KTK_ERR_PREV));
    assert_eq!(at(|x| x.etype = 5), Some(KTK_ERR_VALUE));
    assert_eq!(at(|x| x.etype = 10), Some(KTK_ERR_VALUE));
    assert_eq!(at(|x| x.applied = &[1]), Some(KTK_ERR_VALUE));
    // prev the term start: the epoch in force there is none, the keeper's is the rekey's
    let start = Entry::parse(&{
        let s = ktk::fork::Store::from_bytes(&c.store, &c.cid).unwrap();
        s.ids()
            .flat_map(|i| s.copies(i).first())
            .find(|e| e.etype() == types::TERM_START)
            .unwrap()
            .encode()
    })
    .unwrap();
    let mut x = In::new(&c, 4, &plain, &record);
    x.seq = 1;
    x.prev = start.id();
    // the rekey at seq 1 is this key's: a second signature there is refused before anything else
    assert_eq!(sign(&c, &c.store, &x), Err(KTK_ERR_SIGNED));
    // another term key's seed: its start is not this one
    let other = entry_in(&c, &c.store, &In::new(&c, 4, &plain, &record));
    let i = other
        .windows(32)
        .position(|w| w == TERM_SEED)
        .expect("seed in the input");
    let mut other = other;
    other[i..i + 32].copy_from_slice(&[0x58; 32]);
    assert_eq!(ffi(ktk_keeper_entry, &other), Err(KTK_ERR_SIGNER));
    // a store without the chain
    let empty = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    assert_eq!(
        sign(&c, &empty, &In::new(&c, 4, &plain, &record)),
        Err(KTK_ERR_NOT_HELD)
    );
    // a cut input
    let full = entry_in(&c, &c.store, &In::new(&c, 4, &plain, &record));
    assert!(ffi(ktk_keeper_entry, &full[..full.len() - 1]).is_err());
}

/// the plaintext by its type: nothing malformed is signed
#[test]
fn malformed_plaintexts_are_refused() {
    let c = chain();
    let line = [0x63; 32];
    let q = ban(&c, 4, line);
    let record = record_after(&c, &[&q.action]);
    let try_ = |etype: u32, plain: &[u8], record: &[u8]| {
        sign(&c, &c.store, &In::new(&c, etype, plain, record)).err()
    };
    let code = |e: ktk::Error| Some(e.code() as i32);
    // requests: none, 65, another cid, an id twice, a ban the record does not hold, a lift it still holds,
    // bytes after the list
    assert_eq!(try_(4, &0u16.to_be_bytes(), &record), code(ktk::Error::Cap));
    let many: Vec<Request> = (0..65).map(|i| ban(&c, i, line)).collect();
    assert_eq!(
        try_(4, &request::encode_requests(&many), &record),
        code(ktk::Error::Cap)
    );
    let mut alien = ban(&c, 5, line);
    alien.cid = [0x31; 32];
    assert_eq!(
        try_(4, &request::encode_requests(&[alien]), &record),
        code(ktk::Error::Cid)
    );
    let twice = request::encode_requests(&[q.clone(), q.clone()]);
    assert_eq!(try_(4, &twice, &record), Some(KTK_ERR_VALUE));
    let one = request::encode_requests(core::slice::from_ref(&q));
    assert_eq!(try_(4, &one, &[]), Some(KTK_ERR_VALUE));
    let lift = req(&c, 6, Action::LiftBan { heads: vec![line] });
    let both = request::encode_requests(&[q.clone(), lift.clone()]);
    assert_eq!(try_(4, &both, &record), Some(KTK_ERR_VALUE));
    let lifted = record_after(&c, &[&q.action, &lift.action]);
    assert!(try_(4, &both, &lifted).is_none());
    let mut long = one.clone();
    long.push(0);
    assert_eq!(try_(4, &long, &record), code(ktk::Error::Trailing));
    assert_eq!(
        try_(4, &vec![0; PLAIN_CAP_TEST + 1], &record),
        code(ktk::Error::Cap)
    );
    // continuity: short, long, version 2, another cid, a signature broken
    let (old, rk, new) = (kp("old"), kp("rk2"), kp("new"));
    let mut cont = vec![1u8];
    cont.extend(rollover(&c, &old, &rk, &new, 3));
    assert!(try_(6, &cont, &record).is_none());
    assert_eq!(
        try_(6, &cont[..cont.len() - 1], &record),
        code(ktk::Error::Truncated)
    );
    let mut x = cont.clone();
    x.push(0);
    assert_eq!(try_(6, &x, &record), code(ktk::Error::Cap));
    let mut x = cont.clone();
    x[0] = 2;
    assert_eq!(try_(6, &x, &record), code(ktk::Error::Version));
    let mut x = cont.clone();
    x[3] ^= 1;
    assert_eq!(try_(6, &x, &record), code(ktk::Error::Cid));
    let mut x = cont.clone();
    x[1 + 1_500] ^= 1;
    assert_eq!(try_(6, &x, &record), code(ktk::Error::Signature));
    // dispute: valid only with the certificate's term key, its line frozen, and claims whose X-Wing keys
    // are at issue (10.7, Amendment 45: 15)
    let term = Keypair::from_seed(&TERM_SEED).public();
    let (dplain, dline) = dispute(&c, two_claims(&c));
    let frozen = {
        let mut b = Bans::default();
        b.freeze(&dline);
        b.to_bytes(&c.cid)
    };
    let disp = |plain: &[u8], record: &[u8], t: &[u8]| {
        let x = In {
            cert_term: t,
            ..In::new(&c, 7, plain, record)
        };
        sign(&c, &c.store, &x).err()
    };
    assert!(disp(&dplain, &frozen, &term).is_none());
    assert_eq!(disp(&dplain, &[], &term), Some(KTK_ERR_VALUE));
    assert_eq!(disp(&dplain, &frozen, &[]), Some(KTK_ERR_FRAMING));
    let other = Keypair::from_seed(&[0x42; 32]).public();
    assert_eq!(disp(&dplain, &frozen, &other), code(ktk::Error::Signer));
    let [a, mut b] = two_claims(&c);
    // the X25519 half of claim B's X-Wing key set to a small-order point (zero)
    let xw = 194 + ktk::xwing::PUBLIC_LEN - 32;
    b[xw..xw + 32].copy_from_slice(&[0; 32]);
    let (bad, _) = dispute(&c, [a.clone(), b]);
    assert_eq!(disp(&bad, &frozen, &term), code(ktk::Error::KeyAtIssue));
    let (same, _) = dispute(&c, [a.clone(), a]);
    assert_eq!(disp(&same, &frozen, &term), Some(KTK_ERR_VALUE));
    assert_eq!(disp(&dplain[..100], &frozen, &term), code(ktk::Error::Truncated));
}

const PLAIN_CAP_TEST: usize = 32_768 - 16 - 16;

/// one valid input for the fuzz
pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let c = chain();
    let q = ban(&c, 7, [0x64; 32]);
    let plain = request::encode_requests(core::slice::from_ref(&q));
    let record = record_after(&c, &[&q.action]);
    vec![(
        "keeper_entry",
        ktk_keeper_entry,
        entry_in(&c, &c.store, &In::new(&c, 4, &plain, &record)),
    )]
}
