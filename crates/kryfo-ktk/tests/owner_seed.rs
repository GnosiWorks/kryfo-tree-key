//! owner transfer edge cases: an old seed can only freeze, never take a community back
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::entry::{Entry, types};
use kryfo_ktk::fork::{FROZEN_STEPS, PENDING, Store, resolve};
use kryfo_ktk::label::h;
use kryfo_ktk::owner::{self, Rotation, Transfer};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart};
use kryfo_ktk::types::{Head, Id, Pos};

const NOW: u64 = 1_796_000_000;
const XT: u64 = 1_795_600_000;

struct Chain0 {
    s: [u8; 32],
    salt: [u8; 16],
    o0: PublicKey,
    pq: [[u8; 32]; 64],
    c: Vec<[u8; 32]>,
}

fn chain0(v: &V) -> Chain0 {
    let oc = v.two("owner_chain");
    let ml = load("mldsa/mldsa-cross.json");
    let mut pq = [[0u8; 32]; 64];
    for (k, x) in ml["keys"].as_array().unwrap().iter().enumerate() {
        pq[k] = owner::pq_hash(&hx(&x["pk"]));
    }
    let s = a32(&oc["S"]);
    let salt: [u8; 16] = hx(&oc["genesis salt"]).try_into().unwrap();
    let o0 = a32(&oc["O_0"]);
    let c = owner::seed_chain(&s, &salt, &o0, &pq);
    Chain0 { s, salt, o0, pq, c }
}

struct Succ {
    o0: Keypair,
    salt: [u8; 16],
    c: Vec<[u8; 32]>,
    tk: Keypair,
}

fn succ(tag: u8) -> Succ {
    let o0 = Keypair::from_seed(&seq::<32>(tag));
    let s = seq::<32>(tag.wrapping_add(0x20));
    let salt = seq::<16>(tag.wrapping_add(0x40));
    let mut pq = [[0u8; 32]; 64];
    for (j, r) in pq.iter_mut().enumerate() {
        *r = h(&[b"made-up r'", &[tag, j as u8]]);
    }
    let c = owner::seed_chain(&s, &salt, &o0.public(), &pq);
    let tk = Keypair::from_seed(&seq::<32>(tag.wrapping_add(0x60)));
    Succ { o0, salt, c, tk }
}

fn link(c: &Chain0, j: usize) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        *owner::owner_seed(&c.s, &c.salt, &c.o0, j as u32),
        c.pq[j - 1],
        c.c[j],
    )
}

fn cid(v: &V) -> Id {
    genesis(v).0.cid()
}

fn rot_at(v: &V, c0: &Chain0, k: u16, pred: Id, void: (u32, u64), time: u64) -> Entry {
    let (s, r, next) = link(c0, k as usize);
    let body = Rotation {
        owner_key: Keypair::from_seed(&s).public(),
        pq: r,
        next,
        void_term: void.0,
        void_seq: void.1,
        predecessor: pred,
    };
    owner::build_rotation(&cid(v), k, &body, time, &s)
}

#[allow(clippy::too_many_arguments)]
fn pin(v: &V, t: &Transfer, tid: Id, n: u16, term: u32, epoch: Id, to: &Succ, time: u64) -> Entry {
    let k = keys(v);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: to.tk.public(),
        relay_write_key: seq(0xE1),
        owner: Some(OwnerFields {
            pinned_rotation: tid,
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let sh = StartHeader {
        cid: cid(v),
        rotations: n,
        term,
        base: t.base.id,
        time,
        epoch,
        period: 0,
    };
    term::build_owner_start(&sh, &ts, &to.o0)
}

#[allow(clippy::too_many_arguments)]
fn xfer_at(
    v: &V,
    c0: &Chain0,
    n: u16,
    base: Head,
    pred: Id,
    term: u32,
    epoch: Id,
    to: &Succ,
    time: u64,
) -> Entry {
    let (s, r, next) = link(c0, n as usize);
    let t = Transfer {
        revealed: Keypair::from_seed(&s).public(),
        pq: r,
        next,
        base,
        predecessor: pred,
        new_owner: to.o0.public(),
        new_head: to.c[0],
        new_salt: to.salt,
    };
    let tid = t.entry_id(&cid(v), n, time);
    let p = pin(v, &t, tid, n, term, epoch, to, XT + 50);
    owner::build_transfer(&cid(v), n, &t, time, &s, p).unwrap()
}

fn head(e: &Entry) -> Head {
    Head {
        pos: e.pos(),
        id: e.id(),
    }
}

fn base_chain(v: &V) -> Vec<Entry> {
    let c = chain(v);
    vec![c.genesis, c.owner_start, c.rekey, c.requests]
}

fn store_of(v: &V, es: &[&Entry]) -> Store {
    let mut s = Store::new(cid(v));
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    s
}

/// an O_0 owner start at (0, term, 0): an entry the old owner can publish whenever it likes
fn o0_start(v: &V, term: u32) -> Entry {
    let c = chain(v);
    let mut ts = owner_start_fields(v);
    ts.term_key = Keypair::from_seed(&[term as u8; 32]).public();
    let sh = StartHeader {
        cid: cid(v),
        rotations: 0,
        term,
        base: c.requests.id(),
        time: XT + 70,
        epoch: c.rekey.id(),
        period: 0,
    };
    term::build_owner_start(&sh, &ts, &keys(v).o0)
}

#[test]
fn a_freeze_stays_when_a_named_base_arrives() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let honest = xfer_at(
        &v,
        &c0,
        1,
        head(&c.requests),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &succ(0x71),
        XT + 10,
    );
    let x = o0_start(&v, 9);
    let bogus = Head {
        pos: Pos::new(0, 1, 7),
        id: x.id(),
    };
    let evil = xfer_at(
        &v,
        &c0,
        1,
        bogus,
        c.genesis.id(),
        2,
        c.rekey.id(),
        &succ(0x91),
        XT + 11,
    );
    let mut es: Vec<&Entry> = Vec::new();
    let bc = base_chain(&v);
    es.extend(bc.iter());
    es.push(&honest);
    es.push(&evil);
    let mut s = store_of(&v, &es);
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen, "frozen before the base arrives");
    s.insert(&x.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen, "frozen undone by an entry the old owner publishes");
    // an owner dispute proves no entry on or off the chain
    assert_eq!(
        st.on_chain(c.requests.pos(), &c.requests.id()),
        Ok(kryfo_ktk::fork::OnChain::Unresolved)
    );
}

#[test]
fn an_old_seed_cannot_take_the_community_back() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let honest = xfer_at(
        &v,
        &c0,
        1,
        head(&c.requests),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &succ(0x71),
        XT + 10,
    );
    let x = o0_start(&v, 9);
    let bogus = Head {
        pos: Pos::new(0, 1, 7),
        id: x.id(),
    };
    // the old seed grinds ids so the dispute pair is its two steps, not the honest transfer
    let mut t = XT + 100;
    let evil = loop {
        let e = xfer_at(&v, &c0, 1, bogus, c.genesis.id(), 2, c.rekey.id(), &succ(0x91), t);
        t += 1;
        if e.id() < honest.id() {
            break e;
        }
    };
    let r1 = loop {
        let e = rot_at(&v, &c0, 1, c.genesis.id(), (1, 3), t);
        t += 1;
        if e.id() < honest.id() {
            break e;
        }
    };
    let bc = base_chain(&v);
    let mut es: Vec<&Entry> = bc.iter().collect();
    es.extend([&honest, &evil, &r1]);
    let mut s = store_of(&v, &es);
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen);
    s.compact(&st);
    let honest_kept = !s.copies(&honest.id()).is_empty();
    s.insert(&x.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    let st = resolve(&s, NOW).unwrap();
    // the old owner's own O_1 owner start at count 1 on rotation 1
    let o1 = Keypair::from_seed(&link(&c0, 1).0);
    let mut ts = owner_start_fields(&v);
    ts.term_key = Keypair::from_seed(&[0x33; 32]).public();
    if let Some(o) = ts.owner.as_mut() {
        o.pinned_rotation = r1.id();
    }
    let s1 = term::build_owner_start(
        &StartHeader {
            cid: cid(&v),
            rotations: 1,
            term: 2,
            base: c.requests.id(),
            time: XT + 30,
            epoch: c.rekey.id(),
            period: 0,
        },
        &ts,
        &o1,
    );
    let _ = s.insert(&s1.encode());
    let st2 = resolve(&s, NOW).unwrap();
    assert!(st.frozen, "old seed took the community back");
    assert!(honest_kept, "the honest transfer was dropped");
    assert_ne!(st2.term_start, Some(s1.id()));
}

#[test]
fn a_transfer_never_rests_on_a_rotation() {
    // rotation 1 held and no start at count 1: a transfer at 2 on rotation 1 itself is refused, its pin could never
    // count (4.3)
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let r1 = rot_at(&v, &c0, 1, c.genesis.id(), (1, 3), XT + 1);
    let x = xfer_at(&v, &c0, 2, head(&r1), r1.id(), 1, [0u8; 32], &succ(0x71), XT + 10);
    assert_eq!(
        owner::check_transfer_alone(&x, &cid(&v)).map(|_| ()),
        Err(Error::Position)
    );
    let bc = base_chain(&v);
    let mut es: Vec<&Entry> = bc.iter().collect();
    es.push(&r1);
    let mut s = store_of(&v, &es);
    assert_eq!(s.insert(&x.encode()), Err(Error::Position));
}

#[test]
fn a_wrong_key_start_at_a_transfer_count_is_refused() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let honest = xfer_at(
        &v,
        &c0,
        1,
        head(&c.requests),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &succ(0x71),
        XT + 10,
    );
    let bc = base_chain(&v);
    let mut es: Vec<&Entry> = bc.iter().collect();
    es.push(&honest);
    let mut s = store_of(&v, &es);
    let st = resolve(&s, NOW).unwrap();
    // an owner start at count 1 under a key nobody owns
    let mut ts = owner_start_fields(&v);
    if let Some(o) = ts.owner.as_mut() {
        o.pinned_rotation = honest.id();
    }
    let junk = term::build_owner_start(
        &StartHeader {
            cid: cid(&v),
            rotations: 1,
            term: 3,
            base: c.requests.id(),
            time: XT + 30,
            epoch: c.rekey.id(),
            period: 0,
        },
        &ts,
        &Keypair::from_seed(&[0x44; 32]),
    );
    assert_eq!(s.insert_checked(&junk.encode(), &st), Err(Error::Signature));
}

#[test]
fn a_term_0_base_at_count_1_is_the_genesis_only() {
    // at count 1 the only base at term 0 is the genesis itself: another seq or another id is refused (4.3)
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let gid = c.genesis.id();
    let at = |seq: u64, id: Id| Head {
        pos: Pos::new(0, 0, seq),
        id,
    };
    let ok = xfer_at(&v, &c0, 1, at(0, gid), gid, 1, [0u8; 32], &succ(0x71), XT + 10);
    assert!(owner::check_transfer_alone(&ok, &cid(&v)).is_ok());
    for base in [at(5, gid), at(0, c.requests.id())] {
        let x = xfer_at(&v, &c0, 1, base, gid, 1, [0u8; 32], &succ(0x71), XT + 10);
        assert_eq!(
            owner::check_transfer_alone(&x, &cid(&v)).map(|_| ()),
            Err(Error::Position)
        );
        let bc = base_chain(&v);
        let mut s = store_of(&v, &bc.iter().collect::<Vec<_>>());
        assert_eq!(s.insert(&x.encode()), Err(Error::Position));
    }
}

#[test]
fn steps_kept_at_a_frozen_count_are_capped() {
    // after a freeze an old seed can sign any number of valid steps at that count: the dispute pair and a few
    // more stay checked, the rest sit in the pending budget, and the community stays frozen
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = xfer_at(
        &v,
        &c0,
        1,
        head(&c.requests),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &succ(0x71),
        XT + 10,
    );
    let bc = base_chain(&v);
    let mut es: Vec<&Entry> = bc.iter().collect();
    es.push(&x);
    let mut s = store_of(&v, &es);
    let n = PENDING + 40;
    for i in 0..n {
        let r = rot_at(&v, &c0, 1, c.genesis.id(), (1, 3 + i as u64), XT + 1);
        s.insert(&r.encode()).unwrap();
    }
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.owners.frozen, Some(1));
    let pair = st.owners.dispute.clone();
    s.compact(&st);
    let steps = |s: &Store| {
        s.ids()
            .filter(|id| matches!(s.copies(id)[0].etype(), types::ROTATION | types::TRANSFER))
            .count()
    };
    assert!(steps(&s) <= FROZEN_STEPS + PENDING, "{}", steps(&s));
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.owners.frozen, Some(1));
    assert_eq!(st.owners.dispute, pair);
    // a checked insert of one more takes a pending slot, never a checked one
    let more = rot_at(&v, &c0, 1, c.genesis.id(), (1, 3 + n as u64), XT + 1);
    let _ = s.insert_checked(&more.encode(), &st);
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    assert!(steps(&s) <= FROZEN_STEPS + PENDING);
    let b = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    let st = resolve(&b, NOW).unwrap();
    assert_eq!(st.owners.dispute, pair);
    assert!(st.frozen);
}
