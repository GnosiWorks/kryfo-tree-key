//! owner transfer (4.3, Amendment 24): the owner line, the pin, the owner dispute and its evidence, the
//! descriptor with transfers, and the successor's recovery check. The attack cases of the design are here.
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::descriptor::{Descriptor, DoorKey, Profile};
use kryfo_ktk::entry::{Entry, Trailer, types};
use kryfo_ktk::evidence::{self, Evidence, Kind};
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::label::h;
use kryfo_ktk::owner::{self, Rotation, Transfer};
use kryfo_ktk::request::{Action, Request};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart};
use kryfo_ktk::types::{Head, Id, Pos};

const NOW: u64 = 1_796_000_000;
const XT: u64 = 1_795_600_000;

/// the V2 owner chain: S, salt, O_0 and every r_k from the ML-DSA keys of V3
struct Chain0 {
    s: [u8; 32],
    salt: [u8; 16],
    o0: PublicKey,
    pq: [[u8; 32]; 64],
    /// c_1 to c_65 at index 0 to 64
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
    assert_eq!(c[0], genesis(v).0.chain_head);
    Chain0 { s, salt, o0, pq, c }
}

/// a successor's chain from a tag: O'_0, S', the new salt and made-up r'_j (the core takes them as input)
struct Succ {
    o0: Keypair,
    s: [u8; 32],
    salt: [u8; 16],
    pq: [[u8; 32]; 64],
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
    Succ {
        o0,
        s,
        salt,
        pq,
        c,
        tk,
    }
}

/// the chain a step reveals its key from: the genesis chain, or a successor's
enum From<'a> {
    Genesis(&'a Chain0),
    Succ(&'a Succ),
}

impl From<'_> {
    /// (s_j, r_j, c_j+1) of index j
    fn link(&self, j: usize) -> ([u8; 32], [u8; 32], [u8; 32]) {
        match self {
            From::Genesis(c) => (
                *owner::owner_seed(&c.s, &c.salt, &c.o0, j as u32),
                c.pq[j - 1],
                c.c[j],
            ),
            From::Succ(n) => (
                *owner::owner_seed(&n.s, &n.salt, &n.o0.public(), j as u32),
                n.pq[j - 1],
                n.c[j],
            ),
        }
    }
}

fn cid(v: &V) -> Id {
    genesis(v).0.cid()
}

/// step k revealing index j of a chain, on predecessor `pred`, void position (k-1, term, seq)
fn rot(v: &V, from: &From, k: u16, j: usize, pred: Id, void: (u32, u64)) -> Entry {
    let (s, r, next) = from.link(j);
    let body = Rotation {
        owner_key: Keypair::from_seed(&s).public(),
        pq: r,
        next,
        void_term: void.0,
        void_seq: void.1,
        predecessor: pred,
    };
    owner::build_rotation(&cid(v), k, &body, XT + k as u64, &s)
}

fn transfer_body(from: &From, j: usize, base: Head, pred: Id, to: &Succ) -> (Transfer, [u8; 32]) {
    let (s, r, next) = from.link(j);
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
    (t, s)
}

/// the pin: the new owner's first start at count n, on the base head, term `term`
fn pin(v: &V, t: &Transfer, tid: Id, n: u16, term: u32, epoch: Id, to: &Succ) -> Entry {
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
        time: XT + 50,
        epoch,
        period: 0,
    };
    term::build_owner_start(&sh, &ts, &to.o0)
}

/// a whole transfer at count n with its pin at `term`
#[allow(clippy::too_many_arguments)]
fn xfer(
    v: &V,
    from: &From,
    n: u16,
    j: usize,
    base: Head,
    pred: Id,
    term: u32,
    epoch: Id,
    to: &Succ,
) -> Entry {
    let (t, s) = transfer_body(from, j, base, pred, to);
    let tid = t.entry_id(&cid(v), n, XT + 10);
    let p = pin(v, &t, tid, n, term, epoch, to);
    owner::build_transfer(&cid(v), n, &t, XT + 10, &s, p).unwrap()
}

fn head(e: &Entry) -> Head {
    Head {
        pos: e.pos(),
        id: e.id(),
    }
}

/// the V10 chain: genesis, owner start (0, 1), rekey (0, 1, 1), requests (0, 1, 2)
fn base_chain(v: &V) -> Vec<Entry> {
    let c = chain(v);
    vec![c.genesis, c.owner_start, c.rekey, c.requests]
}

/// transfer at count 1 on the requests head, pin at term 2
fn x1(v: &V, to: &Succ) -> Entry {
    let c = chain(v);
    xfer(
        v,
        &From::Genesis(&chain0(v)),
        1,
        1,
        head(&c.requests),
        c.genesis.id(),
        2,
        c.rekey.id(),
        to,
    )
}

fn store_of(v: &V, es: &[&Entry]) -> Store {
    let mut s = Store::new(cid(v));
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    s
}

fn with(base: &[Entry], more: &[&Entry]) -> Vec<Entry> {
    let mut out = base.to_vec();
    out.extend(more.iter().map(|e| (*e).clone()));
    out
}

/// the state is the same for the listed order, the reverse and a checked insert with a compact after each
fn every_order(v: &V, es: &[Entry]) -> kryfo_ktk::fork::State {
    let refs: Vec<&Entry> = es.iter().collect();
    let a = resolve(&store_of(v, &refs), NOW).unwrap();
    // the genesis first, the rest reversed
    let mut rev = refs[1..].to_vec();
    rev.reverse();
    rev.insert(0, refs[0]);
    let b = resolve(&store_of(v, &rev), NOW).unwrap();
    let mut s = Store::new(cid(v));
    for e in &rev {
        match resolve(&s, NOW) {
            Some(st) => {
                let _ = s.insert_checked(&e.encode(), &st);
            }
            None => {
                s.insert(&e.encode()).unwrap();
            }
        }
        if let Some(st) = resolve(&s, NOW) {
            s.compact(&st);
        }
    }
    let c = resolve(&s, NOW).unwrap();
    // every order of what comes after the first four objects, the genesis first, checked and compacted
    let fixed = 4.min(refs.len());
    let extra: Vec<&Entry> = refs[fixed..].to_vec();
    let mut orders: Vec<kryfo_ktk::fork::State> = Vec::new();
    if extra.len() <= 4 {
        for p in permutations(extra.len()) {
            let mut s = store_of(v, &refs[..fixed]);
            for i in p {
                let st = resolve(&s, NOW).unwrap();
                let _ = s.insert_checked(&extra[i].encode(), &st);
                let st = resolve(&s, NOW).unwrap();
                s.compact(&st);
            }
            orders.push(resolve(&s, NOW).unwrap());
        }
    }
    for x in [&b, &c].into_iter().chain(orders.iter()) {
        assert_eq!(x.path, a.path);
        assert_eq!(x.term_start, a.term_start);
        assert_eq!(x.frozen, a.frozen);
        assert_eq!(x.owners.newest, a.owners.newest);
    }
    a
}

/// every order of 0..n
fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for at in 0..=p.len() {
            let mut q = p.clone();
            q.insert(at, n - 1);
            out.push(q);
        }
    }
    out
}

fn pin_id(x: &Entry) -> Id {
    x.trailer.pin.as_ref().unwrap().id()
}

#[test]
fn transfer_with_its_pin_counts() {
    let v = V::new();
    let to = succ(0x71);
    let x = x1(&v, &to);
    assert_eq!(x.body.len(), owner::TRANSFER_BODY_LEN);
    assert_eq!(x.encode().len() - x.trailer.encode().len(), 489);
    let st = every_order(&v, &with(&base_chain(&v), &[&x]));
    assert!(!st.frozen);
    assert_eq!(st.owners.newest, 1);
    assert_eq!(st.owners.keys[1], to.o0.public());
    assert!(st.owners.transfers[1]);
    assert_eq!(st.owners.voids[1], Some(Pos::new(0, 1, 3)));
    assert_eq!(st.term_start, Some(pin_id(&x)));
    assert_eq!(st.term_key, Some(to.tk.public()));
}

#[test]
fn transfer_without_its_pin_is_refused() {
    let v = V::new();
    let mut x = x1(&v, &succ(0x71));
    x.trailer = Trailer::default();
    let mut s = Store::new(cid(&v));
    assert_eq!(s.insert(&x.encode()), Err(Error::Trailer));
    // a pin on a start is refused too: it rides only on a transfer
    let mut os = chain(&v).owner_start;
    os.trailer.pin = x1(&v, &succ(0x71)).trailer.pin;
    assert_eq!(s.insert(&os.encode()), Err(Error::Trailer));
}

#[test]
fn a_pin_must_name_the_transfer_under_the_new_key_on_the_base() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let (t, s1) = transfer_body(&From::Genesis(&c0), 1, head(&c.requests), c.genesis.id(), &to);
    let tid = t.entry_id(&cid(&v), 1, XT + 10);
    let good = pin(&v, &t, tid, 1, 2, c.rekey.id(), &to);
    assert!(owner::build_transfer(&cid(&v), 1, &t, XT + 10, &s1, good.clone()).is_ok());
    // another id, another key, another base, another count, a term not above the base's
    let other_id = pin(&v, &t, [9u8; 32], 1, 2, c.rekey.id(), &to);
    let other_key = pin(
        &v,
        &t,
        tid,
        1,
        2,
        c.rekey.id(),
        &Succ {
            o0: Keypair::from_seed(&[5u8; 32]),
            ..succ(0x71)
        },
    );
    let mut moved = t;
    moved.base.id = c.rekey.id();
    let other_base = pin(&v, &moved, tid, 1, 2, c.rekey.id(), &to);
    let other_count = pin(&v, &t, tid, 2, 2, c.rekey.id(), &to);
    let low_term = pin(&v, &t, tid, 1, 1, c.rekey.id(), &to);
    for (p, err) in [
        (other_id, Error::Predecessor),
        (other_key, Error::Signer),
        (other_base, Error::TermStart),
        (other_count, Error::TermStart),
        (low_term, Error::TermStart),
    ] {
        assert_eq!(
            owner::build_transfer(&cid(&v), 1, &t, XT + 10, &s1, p).map(|_| ()),
            Err(err)
        );
    }
    // a transfer whose trailer carries a pin that does not name it is refused on insert
    let x = owner::build_transfer(&cid(&v), 1, &t, XT + 10, &s1, good).unwrap();
    let mut y = x.clone();
    y.trailer.pin = Some(Box::new(pin(&v, &t, [9u8; 32], 1, 2, c.rekey.id(), &to)));
    assert_eq!(Store::new(cid(&v)).insert(&y.encode()), Err(Error::Predecessor));
    // the pin must have an empty trailer of its own
    let mut z = x.clone();
    let mut inner = (**z.trailer.pin.as_ref().unwrap()).clone();
    inner.trailer.pin = Some(Box::new(good_pin(&v)));
    z.trailer.pin = Some(Box::new(inner));
    assert_eq!(Entry::parse(&z.encode()), Err(Error::Trailer));
}

fn good_pin(v: &V) -> Entry {
    (**x1(v, &succ(0x71)).trailer.pin.as_ref().unwrap()).clone()
}

#[test]
fn the_live_key_cannot_sign_a_transfer() {
    // a thief of O_0 alone: a transfer revealing O_0 or signed by it does not open c_1
    let v = V::new();
    let c = chain(&v);
    let k = keys(&v);
    let to = succ(0x71);
    let c0 = chain0(&v);
    let (mut t, _) = transfer_body(&From::Genesis(&c0), 1, head(&c.requests), c.genesis.id(), &to);
    t.revealed = k.o0.public();
    let tid = t.entry_id(&cid(&v), 1, XT + 10);
    let p = pin(&v, &t, tid, 1, 2, c.rekey.id(), &to);
    let x = owner::build_transfer(&cid(&v), 1, &t, XT + 10, &[0u8; 32], p.clone());
    assert_eq!(x.map(|_| ()), Err(Error::Signer));
    let seed0 = a32(&v.two("keys")["O_0 seed"]);
    let x = owner::build_transfer(&cid(&v), 1, &t, XT + 10, &seed0, p).unwrap();
    let st = every_order(&v, &with(&base_chain(&v), &[&x]));
    assert_eq!(st.owners.newest, 0);
    assert_eq!(st.term_start, Some(c.owner_start.id()));
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(s.insert_checked(&x.encode(), &st), Err(Error::Commitment));
}

#[test]
fn the_old_owner_racing_a_rotation_freezes_the_community() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &r1]));
    assert!(st.frozen);
    assert_eq!(st.owners.frozen, Some(1));
    assert_eq!(st.owners.newest, 0);
    assert_eq!(st.term_start, None);
    assert_eq!(st.term_key, None);
    assert_eq!(st.path, vec![c.genesis.id()]);
    let mut d = vec![x.id(), r1.id()];
    d.sort();
    assert_eq!(st.owners.dispute, d);
    // the evidence: anyone holding the genesis checks it
    let ev = Evidence::parse(&st.evidence[0]).unwrap();
    assert_eq!(ev.kind, Kind::OwnerSteps);
    ev.check_owner_steps(&c0.c[0], &[c.genesis.id()], &keys(&v).o0.public())
        .unwrap();
    assert_eq!(
        ev.check_owner_steps(&c0.c[1], &[c.genesis.id()], &keys(&v).o0.public()),
        Err(Error::Commitment)
    );
    assert_eq!(
        ev.check_owner_steps(&c0.c[0], &[c.owner_start.id()], &keys(&v).o0.public()),
        Err(Error::Predecessor)
    );
    // a later owner start the old key could sign changes nothing: frozen for good
    let late = owner_start_at(&v, 9, head(&c.requests), c.rekey.id());
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &r1, &late]));
    assert!(st.frozen);
    assert_eq!(st.term_start, None);
    // the old owner's rotations on, up to 2, change nothing either
    let r2 = rot(&v, &From::Genesis(&c0), 2, 2, r1.id(), (0, 0));
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &r1, &r2]));
    assert_eq!(st.owners.frozen, Some(1));
}

fn owner_start_at(v: &V, term: u32, base: Head, epoch: Id) -> Entry {
    let mut ts = owner_start_fields(v);
    ts.term_key = Keypair::from_seed(&[term as u8; 32]).public();
    let sh = StartHeader {
        cid: cid(v),
        rotations: 0,
        term,
        base: base.id,
        time: XT + 70,
        epoch,
        period: 0,
    };
    term::build_owner_start(&sh, &ts, &keys(v).o0)
}

#[test]
fn the_old_chain_cannot_go_on_after_a_transfer() {
    let v = V::new();
    let c0 = chain0(&v);
    let to = succ(0x71);
    let x = x1(&v, &to);
    // rotation 2 of the old chain on the transfer fails the commitment; the new chain's counts
    let old2 = rot(&v, &From::Genesis(&c0), 2, 2, x.id(), (1, 1));
    let new2 = rot(&v, &From::Succ(&to), 2, 1, x.id(), (1, 1));
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &old2]));
    assert_eq!(st.owners.newest, 1);
    let mut s = store_of(&v, &with(&base_chain(&v), &[&x]).iter().collect::<Vec<_>>());
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(s.insert_checked(&old2.encode(), &st), Err(Error::Commitment));
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &old2, &new2]));
    assert_eq!(st.owners.newest, 2);
    assert_eq!(
        st.owners.keys[2],
        Keypair::from_seed(&From::Succ(&to).link(1).0).public()
    );
    assert!(!st.owners.transfers[2]);
}

#[test]
fn the_old_live_key_is_void_after_the_base() {
    // a stolen O_0 after the hand-over: an owner start of its own at count 0 after the base is void, one below
    // the void (a twin at the base's term) sits at count 0 and outranks nothing
    let v = V::new();
    let c = chain(&v);
    let x = x1(&v, &succ(0x71));
    let late = owner_start_at(&v, 5, head(&c.requests), c.rekey.id());
    let twin = owner_start_at(&v, 1, head(&c.genesis), [0u8; 32]);
    for e in [&late, &twin] {
        let st = every_order(&v, &with(&base_chain(&v), &[&x, e]));
        assert_eq!(st.term_start, Some(pin_id(&x)));
    }
    // before the transfer, the late start would have counted
    let st = every_order(&v, &with(&base_chain(&v), &[&late]));
    assert_eq!(st.term_start, Some(late.id()));
}

#[test]
fn the_old_owners_grants_stop_at_the_void() {
    let v = V::new();
    let x = x1(&v, &succ(0x71));
    let d = descriptor_with(&v, vec![strip(&x)], vec![good_pin(&v)], &succ(0x71).tk);
    let d = Descriptor::parse(&d).unwrap();
    let k = keys(&v);
    let grant = |at: Pos| {
        Request::sign(
            &k.o0,
            cid(&v),
            Head {
                pos: at,
                id: [1u8; 32],
            },
            REQ_TIME,
            seq(0x10),
            Action::Ban {
                delete_all: false,
                heads: vec![[2u8; 32]],
            },
        )
    };
    assert!(d.check_owner_request(&grant(Pos::new(0, 1, 2))).is_ok());
    assert_eq!(
        d.check_owner_request(&grant(Pos::new(0, 1, 3))),
        Err(Error::Position)
    );
    assert_eq!(d.owner_key_at(Pos::new(1, 2, 0)), Ok(succ(0x71).o0.public()));
}

#[test]
fn two_transfers_at_one_count_freeze_the_community() {
    let v = V::new();
    let a = x1(&v, &succ(0x71));
    let b = x1(&v, &succ(0x91));
    let st = every_order(&v, &with(&base_chain(&v), &[&a, &b]));
    assert_eq!(st.owners.frozen, Some(1));
    // the same new owner signing two pins for two versions is a dispute of its own making
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let (t, s1) = transfer_body(&From::Genesis(&c0), 1, head(&c.rekey), c.genesis.id(), &to);
    let tid = t.entry_id(&cid(&v), 1, XT + 10);
    let p = pin(&v, &t, tid, 1, 2, c.rekey.id(), &to);
    let a2 = owner::build_transfer(&cid(&v), 1, &t, XT + 10, &s1, p).unwrap();
    let st = every_order(&v, &with(&base_chain(&v), &[&a, &a2]));
    assert_eq!(st.owners.frozen, Some(1));
    let ev = Evidence::parse(&st.evidence[0]).unwrap();
    ev.check_owner_steps(&c0.c[0], &[c.genesis.id()], &keys(&v).o0.public())
        .unwrap();
}

#[test]
fn three_steps_at_one_count_freeze_in_every_order_and_all_are_kept() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let a = x1(&v, &succ(0x71));
    let b = x1(&v, &succ(0x91));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    for pair in [[&a, &b], [&a, &r1], [&b, &r1]] {
        assert!(every_order(&v, &with(&base_chain(&v), &pair)).frozen);
    }
    let all = with(&base_chain(&v), &[&a, &b, &r1]);
    let st = every_order(&v, &all);
    assert!(st.frozen);
    // a freeze needs any two: in every order of the three, from the second step on
    let three = [&a, &b, &r1];
    for p in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
        for (n, i) in p.iter().enumerate() {
            s.insert(&three[*i].encode()).unwrap();
            let st = resolve(&s, NOW).unwrap();
            s.compact(&st);
            assert_eq!(resolve(&s, NOW).unwrap().frozen, n >= 1, "{p:?} after {n}");
        }
    }
    let mut s = store_of(&v, &all.iter().collect::<Vec<_>>());
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    let steps = s
        .ids()
        .filter(|id| matches!(s.copies(id)[0].etype(), types::ROTATION | types::TRANSFER))
        .count();
    assert_eq!(steps, 3);
    assert!(resolve(&s, NOW).unwrap().frozen);
}

#[test]
fn an_old_seed_transfer_at_an_earlier_rotated_count_freezes_and_takes_nothing() {
    // the case that rules out "a transfer outranks a rotation": rotation 1, an honest transfer at count 2,
    // and the old seed's transfer at count 1 to a key of its own
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let o1 = Keypair::from_seed(&From::Genesis(&c0).link(1).0);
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
    let honest = xfer(
        &v,
        &From::Genesis(&c0),
        2,
        2,
        head(&s1),
        r1.id(),
        3,
        c.rekey.id(),
        &succ(0x71),
    );
    let st = every_order(&v, &with(&base_chain(&v), &[&r1, &s1, &honest]));
    assert_eq!(st.owners.newest, 2);
    assert_eq!(st.term_start, Some(pin_id(&honest)));
    let back = x1(&v, &succ(0x91));
    let st = every_order(&v, &with(&base_chain(&v), &[&r1, &s1, &honest, &back]));
    assert_eq!(st.owners.frozen, Some(1));
    assert_eq!(st.term_start, None);
}

#[test]
fn a_transfer_during_a_fork_rests_below_it() {
    // the old keeper forked its term at seq 2; the pin's base is the last entry before the fork
    let v = V::new();
    let c = chain(&v);
    let to = succ(0x71);
    let x = xfer(
        &v,
        &From::Genesis(&chain0(&v)),
        1,
        1,
        head(&c.rekey),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &to,
    );
    let es = with(&base_chain(&v), &[&c.requests_b, &x]);
    let st = every_order(&v, &es);
    assert_eq!(st.term_start, Some(pin_id(&x)));
    assert_eq!(st.fork_at, None);
    assert!(!st.frozen);
    assert_eq!(st.settled.map(|h| h.id), Some(c.rekey.id()));
    // without the transfer the same store has the fork at seq 2
    let st = every_order(&v, &with(&base_chain(&v), &[&c.requests_b]));
    assert_eq!(st.fork_at, Some(2));
}

#[test]
fn a_transfer_ends_a_takeover_race_at_the_count_below() {
    let v = V::new();
    let c = chain(&v);
    let x = x1(&v, &succ(0x71));
    let st = every_order(&v, &with(&base_chain(&v), &[&c.quorum, &x]));
    assert_eq!(st.term_start, Some(pin_id(&x)));
    let st = every_order(&v, &with(&base_chain(&v), &[&c.quorum]));
    assert_eq!(st.term_start, Some(c.quorum.id()));
}

#[test]
fn a_pin_waits_for_its_base() {
    let v = V::new();
    let c = chain(&v);
    let x = x1(&v, &succ(0x71));
    let es = vec![
        c.genesis.clone(),
        c.owner_start.clone(),
        c.rekey.clone(),
        x.clone(),
    ];
    let st = every_order(&v, &es);
    // the transfer counts on the line and voids O_0 after the base; the pin waits and its base is wanted
    assert_eq!(st.owners.newest, 1);
    assert_eq!(st.term_start, Some(c.owner_start.id()));
    assert!(st.wanted.contains(&c.requests.id()));
    let st = every_order(&v, &with(&es, &[&c.requests]));
    assert_eq!(st.term_start, Some(pin_id(&x)));
    // a base held at another position than the transfer names: the transfer is a step, its pin never counts
    let to = succ(0x71);
    let c0 = chain0(&v);
    let (t, s1) = transfer_body(
        &From::Genesis(&c0),
        1,
        Head {
            pos: Pos::new(0, 1, 7),
            id: c.requests.id(),
        },
        c.genesis.id(),
        &to,
    );
    let tid = t.entry_id(&cid(&v), 1, XT + 10);
    let p = pin(&v, &t, tid, 1, 2, c.rekey.id(), &to);
    let bad = owner::build_transfer(&cid(&v), 1, &t, XT + 10, &s1, p).unwrap();
    let st = every_order(&v, &with(&base_chain(&v), &[&bad]));
    assert_eq!(st.owners.newest, 1);
    assert_ne!(st.term_start, Some(pin_id(&bad)));
}

#[test]
fn a_new_owners_first_rotation_does_not_unpin_the_transfer() {
    let v = V::new();
    let to = succ(0x71);
    let x = x1(&v, &to);
    let p = good_pin(&v);
    // rotation 2 voids the pin's own position: the pin is void as a start, the transfer stays on the line
    let r2 = rot(&v, &From::Succ(&to), 2, 1, x.id(), (2, 0));
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &r2]));
    assert_eq!(st.owners.newest, 2);
    assert!(st.owners.transfers[1]);
    assert_ne!(st.term_start, Some(p.id()));
}

#[test]
fn transfer_refusals_on_its_own() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let k = keys(&v);
    let (t, s1) = transfer_body(&From::Genesis(&c0), 1, head(&c.requests), c.genesis.id(), &to);
    let build = |t: &Transfer, n: u16| {
        let tid = t.entry_id(&cid(&v), n, XT + 10);
        let p = pin(&v, t, tid, n, 2, c.rekey.id(), &to);
        owner::build_transfer(&cid(&v), n, t, XT + 10, &s1, p).unwrap()
    };
    let on = |e: &Entry| owner::check_transfer_pinned(e, &cid(&v), &c0.c[0], &c.genesis.id(), &k.o0.public());
    assert!(on(&build(&t, 1)).is_ok());
    let mut zero = t;
    zero.new_head = [0u8; 32];
    assert_eq!(Transfer::parse(&zero.encode()), Err(Error::Commitment));
    let mut next0 = t;
    next0.next = [0u8; 32];
    assert_eq!(Transfer::parse(&next0.encode()), Err(Error::Commitment));
    let mut small = t;
    small.new_owner = [0u8; 32];
    assert_eq!(Transfer::parse(&small.encode()), Err(Error::KeyAtIssue));
    let mut same = t;
    same.new_owner = t.revealed;
    assert_eq!(Transfer::parse(&same.encode()), Err(Error::Value));
    // the new key equal to O(n-1)
    let mut prev = t;
    prev.new_owner = k.o0.public();
    let tid = prev.entry_id(&cid(&v), 1, XT + 10);
    let pk = Succ {
        o0: Keypair::from_seed(&a32(&v.two("keys")["O_0 seed"])),
        ..succ(0x71)
    };
    let p = pin(&v, &prev, tid, 1, 2, c.rekey.id(), &pk);
    let e = owner::build_transfer(&cid(&v), 1, &prev, XT + 10, &s1, p).unwrap();
    assert_eq!(on(&e), Err(Error::Value));
    // a base at a count other than n-1, a count of 64
    let mut high = t;
    high.base.pos = Pos::new(1, 1, 2);
    assert_eq!(
        owner::check_transfer_alone(&build(&high, 1), &cid(&v)),
        Err(Error::Position)
    );
    // at count 64 refused, at 63 the checks go on to the signature (the header was changed after signing)
    for (n, err) in [(64u16, Error::Position), (63, Error::Signature)] {
        let mut at = t;
        at.base.pos = Pos::new(n - 1, 1, 2);
        let mut e = build(&at, 1);
        e.header.prefix.pos = Pos::new(n, 0, 0);
        assert_eq!(
            owner::check_transfer_alone(&e, &cid(&v)).map(|_| ()),
            Err(err),
            "{n}"
        );
    }
    // the wrong commitment or predecessor
    let x = build(&t, 1);
    assert_eq!(
        owner::check_transfer_pinned(&x, &cid(&v), &c0.c[1], &c.genesis.id(), &k.o0.public()).map(|_| ()),
        Err(Error::Commitment)
    );
    assert_eq!(
        owner::check_transfer_pinned(&x, &cid(&v), &c0.c[0], &c.rekey.id(), &k.o0.public()).map(|_| ()),
        Err(Error::Predecessor)
    );
    // a transfer with another trailer item
    let mut votes = x.clone();
    votes.trailer.votes = vec![(0, [1u8; 64])];
    assert_eq!(
        owner::check_transfer_alone(&votes, &cid(&v)).map(|_| ()),
        Err(Error::Trailer)
    );
}

#[test]
fn the_successors_recovery_file_checks_against_the_transfer() {
    let v = V::new();
    let to = succ(0x71);
    let x = x1(&v, &to);
    let t = Transfer::parse(&x.body).unwrap();
    owner::check_successor_file(&to.s, &to.pq, &t).unwrap();
    assert_eq!(
        owner::check_successor_file(&succ(0x72).s, &to.pq, &t),
        Err(Error::Commitment)
    );
    let mut pq = to.pq;
    pq[63][0] ^= 1;
    assert_eq!(
        owner::check_successor_file(&to.s, &pq, &t),
        Err(Error::Commitment)
    );
}

#[test]
fn evidence_kind_3_goes_into_the_store_and_freezes() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let ev = evidence::encode(Kind::OwnerSteps, &cid(&v), &x.encode(), &r1.encode());
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    s.insert_evidence(&ev).unwrap();
    assert!(resolve(&s, NOW).unwrap().frozen);
    // two versions of one rotation are no evidence, nor a transfer without its pin
    let r1b = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 2));
    let two = evidence::encode(Kind::OwnerSteps, &cid(&v), &r1b.encode(), &r1.encode());
    assert_eq!(
        Evidence::parse(&two).unwrap().owner_steps().map(|_| ()),
        Err(Error::Evidence)
    );
    // a transfer without its pin is evidence too, and freezes the store it goes into
    let mut bare = x.clone();
    bare.trailer = Trailer::default();
    let unpinned = evidence::encode(Kind::OwnerSteps, &cid(&v), &bare.encode(), &r1.encode());
    Evidence::parse(&unpinned).unwrap().owner_steps().unwrap();
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    s.insert_evidence(&unpinned).unwrap();
    assert!(resolve(&s, NOW).unwrap().frozen);
    let same = evidence::encode(Kind::OwnerSteps, &cid(&v), &x.encode(), &x.encode());
    assert_eq!(
        Evidence::parse(&same).unwrap().owner_steps().map(|_| ()),
        Err(Error::Evidence)
    );
    // at another count
    let r2 = rot(&v, &From::Genesis(&c0), 2, 2, r1.id(), (1, 3));
    let apart = evidence::encode(Kind::OwnerSteps, &cid(&v), &x.encode(), &r2.encode());
    assert_eq!(
        Evidence::parse(&apart).unwrap().owner_steps().map(|_| ()),
        Err(Error::Evidence)
    );
}

/// a step as a descriptor carries it: without the pin
fn strip(e: &Entry) -> Entry {
    let mut e = e.clone();
    e.trailer = Trailer::default();
    e
}

fn descriptor_with(v: &V, rotations: Vec<Entry>, starts: Vec<Entry>, tk: &Keypair) -> Vec<u8> {
    descriptor_with_seq(v, rotations, starts, tk, 1)
}

fn descriptor_with_seq(v: &V, rotations: Vec<Entry>, starts: Vec<Entry>, tk: &Keypair, n: u64) -> Vec<u8> {
    let parsed = Descriptor::parse(&hx(&v.four("V23a_descriptor")["descriptor"])).unwrap();
    let pk = parsed.door_keys[0].public.clone();
    let day = v.four("inputs")["day"].as_u64().unwrap() as u32;
    let g = cid(v);
    let mut d = Descriptor {
        cid: g,
        seq: n,
        genesis: genesis(v).1,
        rotations,
        starts,
        door_keys: [
            DoorKey::sign(tk, &g, day - 1, pk.clone()),
            DoorKey::sign(tk, &g, day, pk.clone()),
            DoorKey::sign(tk, &g, day + 1, pk),
        ],
        profile: Profile {
            entitlement: vec![],
            ..parsed.profile
        },
        sig: [0u8; 64],
    };
    d.sign(tk)
}

#[test]
fn a_descriptor_carries_a_transfer_and_its_pin() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let x = x1(&v, &to);
    let p = good_pin(&v);
    let b = descriptor_with(&v, vec![strip(&x)], vec![p.clone()], &to.tk);
    assert_eq!(b.len(), 8192);
    let d = Descriptor::parse(&b).unwrap();
    assert_eq!(d.rotations[0], strip(&x));
    // a step carried with a trailer, the pin included: refused
    let pinned = descriptor_with(&v, vec![x.clone()], vec![p.clone()], &to.tk);
    assert_eq!(Descriptor::parse(&pinned).map(|_| ()), Err(Error::Trailer));
    // a transfer is never the same step as the rotation it shares its first 96 bytes with
    let c0r1 = rot(&v, &From::Genesis(&chain0(&v)), 1, 1, c.genesis.id(), (1, 3));
    assert_eq!(x.body[..96], c0r1.body[..96]);

    // the newest step a transfer with the starts at count 0: refused
    let old = descriptor_with(&v, vec![strip(&x)], vec![c.owner_start.clone()], &keys(&v).tk1);
    assert_eq!(Descriptor::parse(&old).map(|_| ()), Err(Error::TermStart));
    // a start at count 1 under the new key on another base: not the pin
    let t = Transfer::parse(&x.body).unwrap();
    let mut moved = t;
    moved.base.id = c.rekey.id();
    let off = pin(&v, &moved, x.id(), 1, 2, c.rekey.id(), &to);
    let b2 = descriptor_with(&v, vec![strip(&x)], vec![off], &to.tk);
    assert_eq!(Descriptor::parse(&b2).map(|_| ()), Err(Error::TermStart));
    // a transfer with its pin in the trailer is written without it
    // neither newer: the transfer descriptor and one on the old owner's rotations 1 and 2
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let r2 = rot(&v, &From::Genesis(&c0), 2, 2, r1.id(), (9, 0));
    let o1 = Keypair::from_seed(&From::Genesis(&c0).link(1).0);
    let mut ts = owner_start_fields(&v);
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
    let rb = descriptor_with(&v, vec![r1.clone(), r2.clone()], vec![s1.clone()], &keys(&v).tk1);
    let rd = Descriptor::parse(&rb).unwrap();
    assert_eq!(rd.is_newer_than(&d), Err(Error::NotNewer));
    assert_eq!(d.is_newer_than(&rd), Err(Error::NotNewer));
    assert_eq!(d.owner_dispute(&rd), Some(1));
    assert_eq!(rd.owner_dispute(&d), Some(1));
    // two versions of rotation 1 are no dispute
    let r1b = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 2));
    let mut ts2 = ts.clone();
    if let Some(o) = ts2.owner.as_mut() {
        o.pinned_rotation = r1b.id();
    }
    let s1b = term::build_owner_start(
        &StartHeader {
            cid: cid(&v),
            rotations: 1,
            term: 2,
            base: c.requests.id(),
            time: XT + 30,
            epoch: c.rekey.id(),
            period: 0,
        },
        &ts2,
        &o1,
    );
    let rb2 = Descriptor::parse(&descriptor_with(&v, vec![r1b], vec![s1b], &keys(&v).tk1)).unwrap();
    assert_eq!(rd.owner_dispute(&rb2), None);
    // mixed steps, self-delimited: rotation 1, a transfer at count 2 and its pin
    let honest = xfer(
        &v,
        &From::Genesis(&c0),
        2,
        2,
        head(&s1),
        r1.id(),
        3,
        c.rekey.id(),
        &to,
    );
    let mb = descriptor_with(
        &v,
        vec![r1.clone(), strip(&honest)],
        vec![(**honest.trailer.pin.as_ref().unwrap()).clone()],
        &to.tk,
    );
    let md = Descriptor::parse(&mb).unwrap();
    assert_eq!(md.rotations.len(), 2);
    assert_eq!(md.rotations[1].etype(), types::TRANSFER);
    // newer than the descriptor on rotation 1 alone, at the same rotation version
    let one = Descriptor::parse(&descriptor_with(
        &v,
        vec![r1.clone()],
        vec![s1.clone()],
        &keys(&v).tk1,
    ))
    .unwrap();
    assert_eq!(md.is_newer_than(&one), Ok(()));
    assert_eq!(one.is_newer_than(&md), Err(Error::NotNewer));
    // a transfer newest held, the other side a re-signed copy: by entry id
    assert_eq!(md.is_newer_than(&md), Err(Error::NotNewer));
    // held: rotation 1 with a start at count 1; offered: a transfer at count 1, a later sequence. The two share
    // their first 96 bytes, yet neither is the other's prefix
    let held = Descriptor::parse(&descriptor_with_seq(
        &v,
        vec![r1.clone()],
        vec![s1.clone()],
        &keys(&v).tk1,
        1,
    ))
    .unwrap();
    let offer = Descriptor::parse(&descriptor_with_seq(
        &v,
        vec![strip(&x)],
        vec![p.clone()],
        &to.tk,
        9,
    ))
    .unwrap();
    assert_eq!(offer.is_newer_than(&held), Err(Error::NotNewer));
    assert_eq!(offer.owner_dispute(&held), Some(1));
}

#[test]
fn the_largest_descriptor_fits_the_cap() {
    // 63 transfers and one rotation in place of the 64 rotations of the largest case (11.2)
    let worst = 32_172 - 64 * 375 + 63 * owner::TRANSFER_BODY_LEN + 63 * 235 + 375;
    assert_eq!(worst, 39_354);
    assert!(worst > 32_768 && worst <= kryfo_ktk::caps::DESCRIPTOR);
    assert_eq!(kryfo_ktk::caps::DESCRIPTOR, 65_536);
}

#[test]
fn a_transfer_on_a_transfer_takes_the_new_chain() {
    // count 1 to B, then B hands over at count 2 with B's next committed key
    let v = V::new();
    let c = chain(&v);
    let b = succ(0x71);
    let x = x1(&v, &b);
    let p = good_pin(&v);
    let c2 = succ(0xA1);
    let x2 = xfer(&v, &From::Succ(&b), 2, 1, head(&p), x.id(), 3, c.rekey.id(), &c2);
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &x2]));
    assert_eq!(st.owners.newest, 2);
    assert_eq!(st.owners.keys[2], c2.o0.public());
    assert_eq!(st.term_start, Some(pin_id(&x2)));
    // the old genesis chain's O_2 cannot hand over at count 2
    let c0 = chain0(&v);
    let wrong = xfer(
        &v,
        &From::Genesis(&c0),
        2,
        2,
        head(&p),
        x.id(),
        3,
        c.rekey.id(),
        &c2,
    );
    let st = every_order(&v, &with(&base_chain(&v), &[&x, &wrong]));
    assert_eq!(st.owners.newest, 1);
}

#[test]
fn a_rotation_at_count_64_after_a_transfer_has_a_next_commitment() {
    // the new chain's key at count 64 is not its last: its next commitment is not zero
    let v = V::new();
    let to = succ(0x71);
    let (s, r, next) = From::Succ(&to).link(63);
    assert_ne!(next, [0u8; 32]);
    let body = Rotation {
        owner_key: Keypair::from_seed(&s).public(),
        pq: r,
        next,
        void_term: 0,
        void_seq: 0,
        predecessor: [3u8; 32],
    };
    let e = owner::build_rotation(&cid(&v), 64, &body, XT, &s);
    assert!(owner::check_rotation(&e, &cid(&v), &to.c[62], &[3u8; 32]).is_ok());
}

#[test]
fn a_quorum_start_never_carries_a_pin() {
    let v = V::new();
    let c = chain(&v);
    let k = keys(&v);
    let mut q = c.quorum.clone();
    q.trailer.pin = Some(Box::new(good_pin(&v)));
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    assert_eq!(s.insert(&q.encode()), Err(Error::Trailer));
    let list = [k.adm[1].public(), k.adm[2].public(), k.adm[3].public()];
    let parent = term::Parent {
        cid: &cid(&v),
        rotations: 0,
        term: 1,
        term_key: &k.tk1.public(),
        keeper_admin: &k.adm[0].public(),
        list: &list,
        in_set: &[0, 1, 2],
        owner_key: &k.o0.public(),
    };
    assert!(term::check_quorum_start(&c.quorum, &parent).is_ok());
    assert_eq!(
        term::check_quorum_start(&q, &parent).map(|_| ()),
        Err(Error::Trailer)
    );
}

#[test]
fn a_transfer_and_its_pin_do_not_replay_into_another_community() {
    let v = V::new();
    let x = x1(&v, &succ(0x71));
    assert_eq!(Store::new([7u8; 32]).insert(&x.encode()), Err(Error::Cid));
    assert_eq!(
        owner::check_transfer_alone(&x, &[7u8; 32]).map(|_| ()),
        Err(Error::Cid)
    );
    // the pin names the transfer's id, which hashes the cid
    let t = Transfer::parse(&x.body).unwrap();
    let p = good_pin(&v);
    assert_eq!(
        owner::check_pin(&t, &t.entry_id(&[7u8; 32], 1, XT + 10), &cid(&v), 1, &p).map(|_| ()),
        Err(Error::Predecessor)
    );
}

#[test]
fn a_store_with_a_transfer_or_a_dispute_reads_back_the_same() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    for extra in [vec![&x], vec![&x, &r1]] {
        let es = with(&base_chain(&v), &extra);
        let s = store_of(&v, &es.iter().collect::<Vec<_>>());
        let a = resolve(&s, NOW).unwrap();
        let back = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
        let b = resolve(&back, NOW).unwrap();
        assert_eq!(a.frozen, b.frozen);
        assert_eq!(a.term_start, b.term_start);
        assert_eq!(a.owners.dispute, b.owners.dispute);
        assert_eq!(a.evidence, b.evidence);
    }
}

#[test]
fn transfer_header_and_key_refusals() {
    let v = V::new();
    let x = x1(&v, &succ(0x71));
    let at = |f: &dyn Fn(&mut Entry)| {
        let mut e = x.clone();
        f(&mut e);
        owner::check_transfer_alone(&e, &cid(&v)).map(|_| ())
    };
    assert_eq!(at(&|e| e.header.prefix.cid = [7u8; 32]), Err(Error::Cid));
    assert_eq!(
        at(&|e| e.header.prefix.pos = Pos::new(1, 1, 0)),
        Err(Error::Position)
    );
    assert_eq!(
        at(&|e| e.header.prefix.pos = Pos::new(1, 0, 1)),
        Err(Error::Position)
    );
    assert_eq!(at(&|e| e.header.prefix.epoch = [1u8; 32]), Err(Error::Epoch));
    assert_eq!(at(&|e| e.header.prefix.period = 1), Err(Error::Epoch));
    assert_eq!(at(&|e| e.header.prefix.prev = [1u8; 32]), Err(Error::Predecessor));
    assert_eq!(at(&|e| e.sig[0] ^= 1), Err(Error::Signature));
    let mut t = Transfer::parse(&x.body).unwrap();
    t.revealed = [0u8; 32];
    assert_eq!(Transfer::parse(&t.encode()), Err(Error::KeyAtIssue));
}

#[test]
fn kind_3_items_are_checked_each_on_its_own() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let ev = |b: &Entry| evidence::encode(Kind::OwnerSteps, &cid(&v), &x.encode(), &b.encode());
    let steps = |w: Vec<u8>| Evidence::parse(&w).unwrap().owner_steps().map(|_| ());
    assert!(steps(ev(&r1)).is_ok());
    // a rotation of another community, one with a trailer, one with a bad signature
    let (s1, r, next) = From::Genesis(&c0).link(1);
    let body = Rotation {
        owner_key: Keypair::from_seed(&s1).public(),
        pq: r,
        next,
        void_term: 1,
        void_seq: 3,
        predecessor: c.genesis.id(),
    };
    let other = owner::build_rotation(&[7u8; 32], 1, &body, XT + 1, &s1);
    assert_eq!(steps(ev(&other)), Err(Error::Evidence));
    let mut votes = r1.clone();
    votes.trailer.votes = vec![(0, [1u8; 64])];
    assert_eq!(steps(ev(&votes)), Err(Error::Trailer));
    let mut bad = r1.clone();
    bad.sig[0] ^= 1;
    assert_eq!(steps(ev(&bad)), Err(Error::Signature));
    // a transfer item is checked on its own too: its signature and its pin
    let mut xs = x.clone();
    xs.sig[0] ^= 1;
    let w = evidence::encode(Kind::OwnerSteps, &cid(&v), &xs.encode(), &r1.encode());
    assert_eq!(steps(w), Err(Error::Signature));
}

#[test]
fn a_pin_missing_from_the_store_comes_back_from_its_transfer() {
    // a blob that holds the transfer but not its pin, as a budget may leave it: compact takes the pin from the
    // transfer's trailer
    let v = V::new();
    let x = x1(&v, &succ(0x71));
    let mut blob = vec![2u8];
    blob.extend_from_slice(&cid(&v));
    blob.push(1);
    let es = with(&base_chain(&v), &[&x]);
    blob.extend_from_slice(&(es.len() as u32).to_be_bytes());
    for e in &es {
        let w = e.encode();
        blob.extend_from_slice(&(w.len() as u32).to_be_bytes());
        blob.extend_from_slice(&w);
    }
    blob.extend_from_slice(&0u32.to_be_bytes());
    let mut s = Store::from_bytes(&blob, &cid(&v)).unwrap();
    assert!(s.copies(&pin_id(&x)).is_empty());
    let st = resolve(&s, NOW).unwrap();
    assert_ne!(st.term_start, Some(pin_id(&x)));
    s.compact(&st);
    assert_eq!(resolve(&s, NOW).unwrap().term_start, Some(pin_id(&x)));
}

/// kind 3 in entry id order, as a state writes it
fn kind3(v: &V, a: &Entry, b: &Entry) -> Vec<u8> {
    let (a, b) = if a.id() < b.id() { (a, b) } else { (b, a) };
    evidence::encode(Kind::OwnerSteps, &cid(v), &a.encode(), &b.encode())
}

/// kind 3 may carry a transfer without its pin, as a descriptor carries it. The store counts it as a
/// step of the dispute, so evidence and state agree; the control stream still refuses it
#[test]
fn kind_3_with_an_unpinned_transfer_freezes_the_old_seeds_line() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let bare = strip(&x);
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let r2 = rot(&v, &From::Genesis(&c0), 2, 2, r1.id(), (9, 0));
    let ev = kind3(&v, &bare, &r1);
    let e = Evidence::parse(&ev).unwrap();
    e.owner_steps().unwrap();
    e.check_owner_steps(&c0.c[0], &[c.genesis.id()], &keys(&v).o0.public())
        .unwrap();
    // the old seed's line, rotations 1 and 2, is what a relay that took its descriptor serves
    let line = with(&base_chain(&v), &[&r1, &r2]);
    let mut s = store_of(&v, &line.iter().collect::<Vec<_>>());
    assert!(!resolve(&s, NOW).unwrap().frozen);
    assert_eq!(s.insert(&bare.encode()), Err(Error::Trailer));
    assert_eq!(s.insert_evidence(&ev), Ok(kryfo_ktk::fork::Inserted::New));
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen);
    assert_eq!(st.owners.frozen, Some(1));
    assert_eq!(st.term_start, None);
    let mut d = vec![x.id(), r1.id()];
    d.sort();
    assert_eq!(st.owners.dispute, d);
    // the state's evidence is the same pair, still without the pin
    assert_eq!(st.evidence, vec![ev.clone()]);
    // compact and a blob round trip keep it, and the pinned copy arriving later changes nothing
    s.compact(&st);
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen);
    assert_eq!(st.owners.dispute, d);
    let mut back = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    let b = resolve(&back, NOW).unwrap();
    assert!(b.frozen);
    assert_eq!(b.owners.dispute, d);
    back.insert(&x.encode()).unwrap();
    let b = resolve(&back, NOW).unwrap();
    back.compact(&b);
    assert!(resolve(&back, NOW).unwrap().frozen);
    // the same evidence into a store on the honest line freezes it too
    let mut h = store_of(&v, &with(&base_chain(&v), &[&x]).iter().collect::<Vec<_>>());
    assert!(!resolve(&h, NOW).unwrap().frozen);
    h.insert_evidence(&ev).unwrap();
    assert!(resolve(&h, NOW).unwrap().frozen);
}

/// any two transfers at one count freeze, to the same new owner too, pinned or not
#[test]
fn kind_3_with_two_transfers_to_the_same_owner_freezes() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let x = x1(&v, &to);
    let y = xfer(
        &v,
        &From::Genesis(&c0),
        1,
        1,
        head(&c.rekey),
        c.genesis.id(),
        2,
        c.rekey.id(),
        &to,
    );
    assert_ne!(x.id(), y.id());
    let mut d = vec![x.id(), y.id()];
    d.sort();
    for (a, b) in [
        (strip(&x), strip(&y)),
        (x.clone(), strip(&y)),
        (strip(&x), y.clone()),
    ] {
        let ev = kind3(&v, &a, &b);
        Evidence::parse(&ev)
            .unwrap()
            .check_owner_steps(&c0.c[0], &[c.genesis.id()], &keys(&v).o0.public())
            .unwrap();
        let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
        s.insert_evidence(&ev).unwrap();
        let st = resolve(&s, NOW).unwrap();
        assert!(st.frozen);
        assert_eq!(st.owners.dispute, d);
    }
    // one transfer with and without its pin is one step: no evidence
    let same = evidence::encode(Kind::OwnerSteps, &cid(&v), &x.encode(), &strip(&x).encode());
    assert_eq!(
        Evidence::parse(&same).unwrap().owner_steps().map(|_| ()),
        Err(Error::Evidence)
    );
    // an unpinned item takes no other trailer
    let mut odd = strip(&x);
    odd.trailer.cosig = Some(([0u8; 8], [0u8; 64]));
    let ev = evidence::encode(Kind::OwnerSteps, &cid(&v), &odd.encode(), &strip(&y).encode());
    assert!(
        Evidence::parse(&ev)
            .and_then(|e| e.owner_steps().map(|_| ()))
            .is_err()
    );
}

/// a bare copy of the line's transfer, carried beside a step off the line, adds nothing: the pinned copy stays in
/// use through compact and a blob round trip, and its pin keeps counting
#[test]
fn an_unpinned_copy_of_the_lines_transfer_changes_nothing() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    // a rotation at count 1 on a predecessor nobody holds: no step on the line
    let off = rot(&v, &From::Genesis(&c0), 1, 1, c.rekey.id(), (1, 3));
    let ev = kind3(&v, &strip(&x), &off);
    let mut s = store_of(&v, &with(&base_chain(&v), &[&x]).iter().collect::<Vec<_>>());
    let want = resolve(&s, NOW).unwrap();
    assert_eq!(want.term_start, Some(pin_id(&x)));
    s.insert_evidence(&ev).unwrap();
    for _ in 0..2 {
        let st = resolve(&s, NOW).unwrap();
        assert!(!st.frozen);
        assert_eq!(st.term_start, want.term_start);
        assert_eq!(st.path, want.path);
        s.compact(&st);
        s = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    }
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.term_start, want.term_start);
    // the bare copy first, then the pinned one: the pinned copy is the one kept
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    s.insert_evidence(&ev).unwrap();
    s.insert(&x.encode()).unwrap();
    for _ in 0..2 {
        let st = resolve(&s, NOW).unwrap();
        assert_eq!(st.term_start, want.term_start);
        s.compact(&st);
        s = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    }
    assert_eq!(resolve(&s, NOW).unwrap().term_start, want.term_start);
    // a bare transfer beside a step off the line is no step of its own: the line stays at count 0
    let base = base_chain(&v);
    let mut s = store_of(&v, &base.iter().collect::<Vec<_>>());
    let want = resolve(&s, NOW).unwrap();
    s.insert_evidence(&kind3(&v, &strip(&x), &off)).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert!(!st.frozen);
    assert_eq!(st.owners.newest, 0);
    assert_eq!(st.term_start, want.term_start);
    assert_eq!(st.path, want.path);
}

/// every held subset that is frozen stays frozen as each missing object arrives, with a compact and a blob round
/// trip in between: an unpinned transfer that froze the store never drops out of the dispute
#[test]
fn a_freeze_by_an_unpinned_transfer_is_monotone() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let x = x1(&v, &succ(0x71));
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let r2 = rot(&v, &From::Genesis(&c0), 2, 2, r1.id(), (9, 0));
    let late = owner_start_at(&v, 9, head(&c.requests), c.rekey.id());
    let ev = kind3(&v, &strip(&x), &r1);
    // (is evidence, bytes)
    let items: Vec<(bool, Vec<u8>)> = vec![
        (true, ev),
        (false, x.encode()),
        (false, r1.encode()),
        (false, r2.encode()),
        (false, late.encode()),
    ];
    let give = |s: &mut Store, i: usize| {
        let (is_ev, b) = &items[i];
        if *is_ev {
            s.insert_evidence(b).unwrap();
        } else if let Some(st) = resolve(s, NOW) {
            let _ = s.insert_checked(b, &st);
        } else {
            s.insert(b).unwrap();
        }
    };
    let mut frozen_sets = 0;
    let mut additions = 0;
    for mask in 0u32..32 {
        let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
        for i in 0..5 {
            if mask >> i & 1 == 1 {
                give(&mut s, i);
            }
        }
        if !resolve(&s, NOW).unwrap().frozen {
            continue;
        }
        frozen_sets += 1;
        for i in (0..5).filter(|i| mask >> i & 1 == 0) {
            let st = resolve(&s, NOW).unwrap();
            s.compact(&st);
            s = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
            give(&mut s, i);
            additions += 1;
            assert!(resolve(&s, NOW).unwrap().frozen, "mask {mask} then {i}");
        }
    }
    assert!(frozen_sets >= 16 && additions > 0, "{frozen_sets} {additions}");
}

/// a transfer without its pin held ahead of the clock waits: a compact before its time keeps it, and once the
/// clock reaches it the dispute stands
#[test]
fn an_unpinned_transfer_ahead_of_the_clock_waits() {
    let v = V::new();
    let c = chain(&v);
    let c0 = chain0(&v);
    let to = succ(0x71);
    let late = XT + 20_000;
    let (t, sk) = transfer_body(&From::Genesis(&c0), 1, head(&c.requests), c.genesis.id(), &to);
    let p = pin(&v, &t, t.entry_id(&cid(&v), 1, late), 1, 2, c.rekey.id(), &to);
    let x = owner::build_transfer(&cid(&v), 1, &t, late, &sk, p).unwrap();
    let r1 = rot(&v, &From::Genesis(&c0), 1, 1, c.genesis.id(), (1, 3));
    let mut s = store_of(&v, &base_chain(&v).iter().collect::<Vec<_>>());
    s.insert_evidence(&kind3(&v, &strip(&x), &r1)).unwrap();
    let early = resolve(&s, XT + 5).unwrap();
    assert!(!early.frozen);
    assert_eq!(early.owners.newest, 1);
    s.compact(&early);
    let s = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert!(st.frozen);
    let mut d = vec![x.id(), r1.id()];
    d.sort();
    assert_eq!(st.owners.dispute, d);
}
