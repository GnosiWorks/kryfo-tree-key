//! hostile input: junk copies, junk trailers, floods and arrival order. A relay that misbehaves must only
//! be behind (RL-2, RL-5): every case here ends in the state of the clean store.
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::entry::{self, Entry, Trailer};
use kryfo_ktk::evidence::{self, Evidence, Kind};
use kryfo_ktk::fork::{Inserted, MARKS, PENDING, State, Store, resolve};
use kryfo_ktk::owner;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::term::{self, LostReport, OwnerFields, Reason, StartHeader, TermStart, Vote};
use kryfo_ktk::types::{Id, Pos};

const NOW: u64 = 1_796_000_000;

fn cid(v: &V) -> Id {
    genesis(v).0.cid()
}

/// what a device does with a batch from a relay: insert each wire (checked against the last state
/// where there is one), resolve, compact, and fetch again whatever came back as a fetch hint
fn sync(s: &mut Store, wires: &[Vec<u8>], checked: bool) -> Option<State> {
    let mut st = resolve(s, NOW);
    let mut again: Vec<&Vec<u8>> = Vec::new();
    for w in wires {
        let r = match (&st, checked) {
            (Some(x), true) => s.insert_checked(w, x),
            _ => s.insert(w),
        };
        if r == Err(Error::NotHeld) {
            again.push(w);
        }
        st = resolve(s, NOW);
        if let Some(x) = &st {
            s.compact(x);
        }
    }
    for w in again {
        let _ = match &st {
            Some(x) => s.insert_checked(w, x),
            None => s.insert(w),
        };
        st = resolve(s, NOW);
        if let Some(x) = &st {
            s.compact(x);
        }
    }
    st
}

fn clean(v: &V, es: &[&Entry]) -> State {
    let mut s = Store::new(cid(v));
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    resolve(&s, NOW).unwrap()
}

fn wires(es: &[&Entry]) -> Vec<Vec<u8>> {
    es.iter().map(|e| e.encode()).collect()
}

fn with_sig(e: &Entry, b: u8) -> Entry {
    let mut j = e.clone();
    j.sig = [b; 64];
    j
}

/// both flows, plain inserts and checked inserts, give the clean state
fn both_flows(v: &V, junk_then_real: &[Vec<u8>], real: &[&Entry]) {
    let want = clean(v, real);
    for checked in [false, true] {
        let mut s = Store::new(cid(v));
        let st = sync(&mut s, junk_then_real, checked).expect("a state");
        assert_eq!(st.path, want.path, "checked inserts: {checked}");
        assert_eq!(st.head, want.head);
        assert_eq!(st.term_key, want.term_key);
        // compact left one copy of every id on the path
        for id in &st.path {
            assert_eq!(s.copies(id).len(), 1);
        }
    }
}

#[test]
fn a_junk_trailer_copy_never_hides_a_keeper_entry() {
    let v = V::new();
    let c = chain(&v);
    let mut junk = c.requests.clone();
    junk.trailer = Trailer {
        votes: vec![(0, [0u8; 64])],
        ..Default::default()
    };
    let real = [&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    let mut w = wires(&real[..3]);
    w.push(junk.encode());
    w.push(c.requests.encode());
    both_flows(&v, &w, &real);
    // and a plain insert refuses a trailer a keeper entry may not carry
    let mut s = Store::new(cid(&v));
    assert_eq!(s.insert(&junk.encode()), Err(Error::Trailer));
}

#[test]
fn junk_copies_never_block_a_keeper_entry() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    let mut w = wires(&real[..3]);
    for i in 0..6u8 {
        w.push(with_sig(&c.requests, i + 1).encode());
    }
    w.push(c.requests.encode());
    both_flows(&v, &w, &real);
}

#[test]
fn junk_copies_never_block_an_owner_start() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start, &c.rekey];
    let mut w = wires(&real[..1]);
    for i in 0..6u8 {
        w.push(with_sig(&c.owner_start, i + 1).encode());
    }
    w.push(c.owner_start.encode());
    w.push(c.rekey.encode());
    both_flows(&v, &w, &real);
}

#[test]
fn junk_votes_never_block_a_quorum_start() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum];
    let mut w = wires(&real[..4]);
    for i in 0..6u8 {
        let mut j = c.quorum.clone();
        j.trailer.votes = vec![(1, [i + 1; 64]), (2, [i + 9; 64])];
        w.push(j.encode());
    }
    w.push(c.quorum.encode());
    both_flows(&v, &w, &real);
    assert_eq!(clean(&v, &real).term_key, Some(keys(&v).tk2.public()));
}

#[test]
fn junk_genesis_copies_never_block_the_community() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start];
    let mut w = Vec::new();
    for i in 0..6u8 {
        w.push(with_sig(&c.genesis, i + 1).encode());
    }
    w.extend(wires(&real));
    both_flows(&v, &w, &real);
    let mut s = Store::new(cid(&v));
    assert_eq!(s.insert(&with_sig(&c.genesis, 1).encode()), Err(Error::Signature));
}

/// junk copies taken before anything can check them: a fetch hint while the slot is full, then a clean
/// state once the term start is in and compact has run
#[test]
fn full_unchecked_slot_is_fetch_hint() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    s.insert(&c.genesis.encode()).unwrap();
    for i in 0..4u8 {
        s.insert(&with_sig(&c.requests, i + 1).encode()).unwrap();
    }
    assert_eq!(s.insert(&c.requests.encode()), Err(Error::NotHeld));
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(s.insert_checked(&c.requests.encode(), &st), Err(Error::NotHeld));
    // the term start fixes the term key: compact drops the junk, the real copy goes in
    s.insert(&c.owner_start.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    assert!(s.copies(&c.requests.id()).is_empty());
    s.insert(&c.rekey.encode()).unwrap();
    s.insert(&c.requests.encode()).unwrap();
    assert_eq!(resolve(&s, NOW).unwrap().head.id, c.requests.id());
    // with the term key known, a checked insert drops the junk copies held before it
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start] {
        s.insert(&e.encode()).unwrap();
    }
    for i in 0..4u8 {
        s.insert(&with_sig(&c.requests, i + 1).encode()).unwrap();
    }
    let st = resolve(&s, NOW).unwrap();
    s.insert_checked(&c.requests.encode(), &st).unwrap();
    assert_eq!(s.copies(&c.requests.id()), core::slice::from_ref(&c.requests));
}

fn owner_start_t(v: &V, signer: &Keypair, rot: u16, term_no: u32, base: &Entry, pinned: Id) -> Entry {
    let k = keys(v);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&seq(0xC1)).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: pinned,
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let h = StartHeader {
        cid: cid(v),
        rotations: rot,
        term: term_no,
        base: base.id(),
        time: REQ_TIME + 8 * 3600,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_owner_start(&h, &ts, signer)
}

#[test]
fn disputed_evidence_carries_the_valid_copies() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    // two owner starts at term 2 (an owner start outranks the quorum start there)
    let os2 = owner_start_t(&v, &keys(&v).o0, 0, 2, &c.requests, c.genesis.id());
    let os2b = owner_start_t(&v, &keys(&v).o0, 0, 2, &c.later[0], c.genesis.id());
    s.insert(&c.later[0].encode()).unwrap();
    let _ = s.insert(&with_sig(&os2, 3).encode());
    s.insert(&os2.encode()).unwrap();
    s.insert(&os2b.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert!(st.disputed);
    let ev = Evidence::parse(&st.evidence[0]).unwrap();
    let (a, b) = ev.start_pair().unwrap();
    let o0 = keys(&v).o0.public();
    for e in [a, b] {
        let ts = TermStart::parse(&e.body).unwrap();
        if ts.is_owner() {
            e.verify_sig(&o0).unwrap();
        } else {
            e.verify_sig(&ts.keeper_admin).unwrap();
        }
    }
}

#[test]
fn a_far_ahead_twin_is_fork_evidence_at_once() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let mut salt: [u8; 16] = seq(0x31);
    salt.reverse();
    let twin = requests_entry(&v, NOW + 4 * 3600, salt);
    s.insert(&twin.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    // the twin is held back from applying, but it is evidence now
    assert_eq!(st.held_ahead, 1);
    assert_eq!(st.fork_at, Some(2));
    assert_eq!(st.head.id, c.rekey.id());
    let ev = Evidence::parse(&st.evidence[0]).unwrap();
    ev.check_entries(&keys(&v).tk1.public()).unwrap();
}

fn o1_seed(v: &V) -> [u8; 32] {
    let oc = v.two("owner_chain");
    let s1 = owner::owner_seed(
        &a32(&oc["S"]),
        &hx(&oc["genesis salt"]).try_into().unwrap(),
        &a32(&oc["O_0"]),
        1,
    );
    *s1
}

fn lost_takeover(v: &V, signer: &Keypair) -> Entry {
    let k = keys(v);
    let c = chain(v);
    let l = LostReport::sign(signer, cid(v), 0, 1, REQ_TIME + 3600);
    let fields = term::vote_fields(
        &cid(v),
        0,
        2,
        &k.adm[1].public(),
        &k.tk2.public(),
        &c.requests.id(),
        Reason::KeeperLost,
    );
    let votes = [1usize, 2]
        .iter()
        .map(|&i| (i as u8, Vote::sign(&k.adm[i + 1], fields.clone()).sig))
        .collect();
    let ts = TermStart {
        reason: Reason::KeeperLost,
        keeper_admin: k.adm[1].public(),
        term_key: k.tk2.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid: cid(v),
        rotations: 0,
        term: 2,
        base: c.requests.id(),
        time: REQ_TIME + 7 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    term::build_quorum_start(
        &h,
        &ts,
        &k.adm[1],
        Trailer {
            votes,
            trigger: Some(entry::Trigger::LostReport {
                signer: l.signer,
                time: l.time,
                sig: l.sig,
            }),
            ..Default::default()
        },
    )
}

fn rotation_1(v: &V, void_term: u32, void_seq: u64) -> Entry {
    let r1 = Entry::parse(&hx(&v.two("owner_rotation_1")["wire"])).unwrap();
    let mut body = owner::Rotation::parse(&r1.body).unwrap();
    body.void_term = void_term;
    body.void_seq = void_seq;
    owner::build_rotation(&cid(v), 1, &body, 1_795_500_100, &o1_seed(v))
}

/// a rotation never undoes a keeper lost takeover it does not void
#[test]
fn rotation_keeps_a_keeper_lost_takeover() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let q = lost_takeover(&v, &k.o0);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &q] {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(resolve(&s, NOW).unwrap().term_key, Some(k.tk2.public()));
    // rotation 1 whose void position leaves every O_0 object standing
    s.insert(&rotation_1(&v, 1000, 0).encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.owners.newest, 1);
    assert_eq!(st.term_key, Some(k.tk2.public()));
    assert_eq!(st.head.id, q.id());
}

/// a rotation voids an owner-signed lost report after its void position
#[test]
fn rotation_voids_owner_lost_report() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let q = lost_takeover(&v, &k.o0);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &q] {
        s.insert(&e.encode()).unwrap();
    }
    // void from (0, 1, 3): the owner start of term 1 stands, the O_0 report for the term 2 start does not
    s.insert(&rotation_1(&v, 1, 3).encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.term_key, Some(k.tk1.public()));
    assert_eq!(st.head.id, c.requests.id());
}

/// a term start across an unknown entry type needs an update
#[test]
fn start_across_unknown_type() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mk = |etype: u8, seqn: u64, prev: Id| {
        let p = entry::Prefix {
            etype,
            flags: 0,
            cid: cid(&v),
            pos: Pos::new(0, 1, seqn),
            prev,
            time: REQ_TIME,
            epoch: c.rekey.id(),
            period: 0,
            signer: k.tk1.kid(),
        };
        entry::build(p, vec![7u8; 48], &k.tk1, Trailer::default())
    };
    let unk = mk(0x09, 2, c.rekey.id());
    let next = mk(0x04, 3, unk.id());
    let os2 = owner_start_t(&v, &k.o0, 0, 2, &next, c.genesis.id());
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &unk, &next, &os2] {
        s.insert(&e.encode()).unwrap();
    }
    let st = resolve(&s, NOW).unwrap();
    assert!(!st.path.contains(&unk.id()));
    assert!(st.update_needed);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// a well-formed keeper entry nobody can check: random prev, junk signature; `at` is the cid and epoch
fn junk_entry(at: &(Id, Id), r: &mut Rng, n: u64, body: &[u8]) -> Entry {
    let mut prev = [0u8; 32];
    for x in prev.chunks_mut(8) {
        x.copy_from_slice(&r.next().to_be_bytes());
    }
    let p = entry::Prefix {
        etype: 0x04,
        flags: 0,
        cid: at.0,
        pos: Pos::new(0, 1, 2 + n),
        prev,
        time: REQ_TIME,
        epoch: at.1,
        period: 0,
        signer: [9u8; 8],
    };
    let h = entry::Header::for_body(p, body);
    Entry {
        header: h,
        body: body.to_vec(),
        sig: [5u8; 64],
        trailer: Trailer::default(),
    }
}

fn big_body(r: &mut Rng) -> Vec<u8> {
    (0..32_768).map(|_| r.next() as u8).collect()
}

#[test]
fn a_junk_flood_never_loses_the_chain() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    let want = clean(&v, &real);
    let mut s = Store::new(cid(&v));
    for e in real {
        s.insert(&e.encode()).unwrap();
    }
    let at = (cid(&v), c.rekey.id());
    let mut r = Rng(42);
    let body = big_body(&mut r);
    let mut refused = 0;
    for n in 0..2_200u64 {
        if s.insert(&junk_entry(&at, &mut r, n, &body).encode()).is_err() {
            refused += 1;
        }
    }
    let b = s.to_bytes();
    assert!(b.len() <= kryfo_ktk::caps::STATE_BLOB, "blob {} B", b.len());
    assert!(refused > 0);
    let back = Store::from_bytes(&b, &cid(&v)).expect("the blob reloads");
    assert_eq!(resolve(&back, NOW).unwrap().path, want.path);
    // compact drops what nobody can check beyond the pending budget, the chain stays
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    assert!(s.len() < 600, "{} ids after compact", s.len());
    assert_eq!(resolve(&s, NOW).unwrap().path, want.path);
    // a verified entry is never refused for space: the next keeper entry goes in
    for n in 0..2_200u64 {
        let _ = s.insert(&junk_entry(&at, &mut r, n + 5_000, &body).encode());
    }
    let st = resolve(&s, NOW).unwrap();
    let next = &c.later[0];
    s.insert_checked(&next.encode(), &st).unwrap();
    assert_eq!(resolve(&s, NOW).unwrap().head.id, next.id());
}

/// a blob over the cap, as an older build could write it, is read and pruned, never lost
#[test]
fn an_oversized_blob_is_pruned_not_lost() {
    let v = V::new();
    let c = chain(&v);
    let real = [&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    let want = clean(&v, &real);
    let at = (cid(&v), c.rekey.id());
    let mut r = Rng(7);
    let body = big_body(&mut r);
    let mut items: Vec<Vec<u8>> = wires(&real);
    for n in 0..2_103u64 {
        items.push(junk_entry(&at, &mut r, n, &body).encode());
    }
    let mut b = vec![1u8];
    b.extend_from_slice(&cid(&v));
    b.push(1);
    b.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for w in &items {
        b.extend_from_slice(&(w.len() as u32).to_be_bytes());
        b.extend_from_slice(w);
    }
    assert!(b.len() > kryfo_ktk::caps::STATE_BLOB);
    let s = Store::from_bytes(&b, &cid(&v)).expect("an oversized blob is pruned");
    assert!(s.to_bytes().len() <= kryfo_ktk::caps::STATE_BLOB);
    assert_eq!(resolve(&s, NOW).unwrap().path, want.path);
}

#[test]
fn standalone_fork_evidence_stops_the_walk() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let hs = |e: &Entry| {
        let mut x = e.header.encode().to_vec();
        x.extend_from_slice(&e.sig);
        x
    };
    let mut pair = [hs(&c.requests), hs(&c.requests_b)];
    pair.sort();
    let ev = evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]);
    s.insert_evidence(&ev).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.fork_at, Some(2));
    assert_eq!(st.head.id, c.rekey.id());
    // kept across a restart
    let back = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    assert_eq!(resolve(&back, NOW).unwrap().fork_at, Some(2));
    // junk evidence changes nothing
    let mut s2 = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s2.insert(&e.encode()).unwrap();
    }
    let mut j = hs(&c.requests_b);
    j[200] ^= 1;
    let mut pair = [hs(&c.requests), j];
    pair.sort();
    let _ = s2.insert_evidence(&evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]));
    let st = resolve(&s2, NOW).unwrap();
    assert_eq!(st.fork_at, None);
    assert_eq!(st.head.id, c.requests.id());
}

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut x = b.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(6) {
            0 if !x.is_empty() => {
                let i = r.below(x.len());
                x[i] ^= 1 << r.below(8);
            }
            1 if !x.is_empty() => {
                let i = r.below(x.len());
                x[i] = [0, 0xff, 1, 0x80][r.below(4)];
            }
            2 if !x.is_empty() => {
                let n = r.below(x.len());
                x.truncate(n);
            }
            3 => {
                let i = r.below(x.len() + 1);
                x.insert(i, r.next() as u8);
            }
            // a length field set to something large
            4 if x.len() > 4 => {
                let i = r.below(x.len() - 2);
                x[i] = 0xff;
                x[i + 1] = 0xff;
            }
            _ => {}
        }
    }
    x
}

/// a mutation pass over every parser and the store: no panic, no overflow, no hang. `FUZZ_N` rounds
/// (default 500); every 50 rounds a store of the real chain and mutated copies goes through plain and
/// checked inserts, standalone evidence, resolve, compact and both blob layouts
#[test]
fn mutated_input_never_panics() {
    use kryfo_ktk::descriptor::Descriptor;
    use kryfo_ktk::request;
    let v = V::new();
    let c = chain(&v);
    let mut seeds: Vec<Vec<u8>> = vec![
        c.genesis.encode(),
        c.owner_start.encode(),
        c.rekey.encode(),
        c.requests.encode(),
        c.quorum.encode(),
    ];
    seeds.extend(c.later.iter().map(|e| e.encode()));
    seeds.push(lost_takeover(&v, &keys(&v).o0).encode());
    seeds.push(rotation_1(&v, 1, 3).encode());
    let desc = hx(&v.four("V23a_descriptor")["descriptor"]);
    let window = hx(&v.eight("V43_descriptor_window")["descriptor"]);
    let ev = hx(&v.two("fork_evidence_votes")["bytes"]);
    let ev1 = hx(&v.two("fork_evidence_entries")["bytes"]);
    let req = ban_request(&v).encode();
    let pt = request::encode_requests(&[ban_request(&v)]);
    let vote = Vote::sign(&keys(&v).adm[2], quorum(&v).1).encode();
    let lost = LostReport::sign(&keys(&v).o0, cid(&v), 0, 1, 5).encode();
    let mut r = Rng(0x9e3779b97f4a7c15);
    let n: usize = std::env::var("FUZZ_N")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(500);
    let mut parsed_ok = 0usize;
    for round in 0..n {
        let i = r.below(seeds.len());
        let m = mutate(&mut r, &seeds[i]);
        if Entry::parse(&m).is_ok() {
            parsed_ok += 1;
        }
        let _ = entry::Header::parse(&m[..m.len().min(169)]);
        let _ = Trailer::parse(&m[m.len().saturating_sub(r.below(200))..]);
        let _ = Descriptor::parse(&mutate(&mut r, &desc));
        let _ = Descriptor::parse(&mutate(&mut r, &window));
        let _ = Evidence::parse(&mutate(&mut r, &ev)).map(|e| e.check_votes(&keys(&v).adm[2].public()));
        let _ = Evidence::parse(&mutate(&mut r, &ev1)).map(|e| {
            let _ = e.check_entries(&keys(&v).tk1.public());
            e.start_pair().map(|_| ())
        });
        let _ = request::Request::parse(&mutate(&mut r, &req));
        let _ = request::parse_requests(&mutate(&mut r, &pt));
        let _ = Vote::parse(&mutate(&mut r, &vote));
        let _ = LostReport::parse(&mutate(&mut r, &lost));
        let _ = TermStart::parse(&mutate(&mut r, &c.owner_start.body));
        let _ = owner::Genesis::parse(&mutate(&mut r, &c.genesis.body));
        if round % 50 == 0 {
            let mut s = Store::new(cid(&v));
            for e in &seeds {
                let _ = s.insert(e);
            }
            let st = resolve(&s, NOW);
            for _ in 0..20 {
                let j = r.below(seeds.len());
                let w = mutate(&mut r, &seeds[j]);
                let _ = match (&st, r.below(2)) {
                    (Some(x), 0) => s.insert_checked(&w, x),
                    _ => s.insert(&w),
                };
            }
            let _ = s.insert_evidence(&mutate(&mut r, &ev1));
            let _ = s.insert_evidence(&ev1);
            if let Some(x) = &st {
                let _ = s.insert_evidence_checked(&mutate(&mut r, &ev1), x);
            }
            let clock = [NOW, r.next(), 0, u64::MAX][r.below(4)];
            if let Some(st) = resolve(&s, clock) {
                s.compact(&st);
                let _ = resolve(&s, clock).map(|x| x.head);
            }
            let b = s.to_bytes();
            let _ =
                Store::from_bytes(&mutate(&mut r, &b), s.cid()).map(|s2| resolve(&s2, NOW).map(|x| x.head));
            // the layout before fork markers: no evidence count at the end
            let mut b1 = b.clone();
            b1[0] = 1;
            b1.truncate(b1.len() - 4 - s.evidence().iter().map(|m| 4 + m.len()).sum::<usize>());
            let back = Store::from_bytes(&b1, s.cid()).expect("the older layout reads");
            let _ =
                Store::from_bytes(&mutate(&mut r, &b1), s.cid()).map(|s2| resolve(&s2, NOW).map(|x| x.head));
            let _ = resolve(&back, NOW);
        }
    }
    println!("rounds {n}, mutated entries that still parsed {parsed_ok}");
}

/// copies of one takeover with an owner-signed and an admin-signed report: in either arrival order the
/// one a later rotation cannot void is the one kept
#[test]
fn unvoidable_report_copy_kept() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let by_owner = lost_takeover(&v, &k.o0);
    let by_admin = lost_takeover(&v, &k.adm[0]);
    assert_eq!(by_owner.id(), by_admin.id());
    for (a, b) in [(&by_owner, &by_admin), (&by_admin, &by_owner)] {
        let mut s = Store::new(cid(&v));
        for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
            s.insert(&e.encode()).unwrap();
        }
        sync(&mut s, &[a.encode(), b.encode()], true);
        assert_eq!(s.copies(&a.id()).len(), 1);
        // void from (0, 1, 3): an owner-signed report for the term 2 start would be void
        sync(&mut s, &[rotation_1(&v, 1, 3).encode()], true);
        let st = resolve(&s, NOW).unwrap();
        assert_eq!(st.owners.newest, 1);
        assert_eq!(st.term_key, Some(k.tk2.public()));
    }
}

#[test]
fn a_full_pending_budget_never_blocks_a_rotation() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let at = (cid(&v), c.rekey.id());
    let mut r = Rng(9);
    for n in 0..(PENDING as u64 + 50) {
        let _ = s.insert(&junk_entry(&at, &mut r, n, &[7u8; 40]).encode());
    }
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    let st = resolve(&s, NOW).unwrap();
    // pending is full, the rotation opens the held commitment: it is checked, not pending
    let rot = rotation_1(&v, 1000, 0);
    s.insert_checked(&rot.encode(), &st).unwrap();
    assert_eq!(resolve(&s, NOW).unwrap().owners.newest, 1);
    // a rotation that does not open it fails for good
    let mut body = owner::Rotation::parse(&rot.body).unwrap();
    body.pq = [1u8; 32];
    let bad = owner::build_rotation(&cid(&v), 1, &body, 1_795_500_200, &o1_seed(&v));
    assert_eq!(
        s.insert_checked(&bad.encode(), &resolve(&s, NOW).unwrap()),
        Err(Error::Commitment)
    );
}

fn header_and_sig(e: &Entry) -> Vec<u8> {
    let mut x = e.header.encode().to_vec();
    x.extend_from_slice(&e.sig);
    x
}

#[test]
fn junk_markers_never_block_real_evidence() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    // well-shaped pairs for a term no held start opens
    for n in 0..(MARKS as u64 + 10) {
        let mk = |t: u64| {
            let p = entry::Prefix {
                etype: 0x04,
                flags: 0,
                cid: cid(&v),
                pos: Pos::new(0, 5, 2 + n),
                prev: [1u8; 32],
                time: t,
                epoch: [0u8; 32],
                period: 0,
                signer: [7u8; 8],
            };
            let mut x = entry::Header::for_body(p, &[0u8; 40]).encode().to_vec();
            x.extend_from_slice(&[3u8; 64]);
            x
        };
        let mut pair = [mk(1), mk(2)];
        pair.sort();
        let _ = s.insert_evidence(&evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]));
    }
    assert_eq!(s.evidence().len(), MARKS);
    let mut pair = [header_and_sig(&c.requests), header_and_sig(&c.requests_b)];
    pair.sort();
    let real = evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]);
    // a store that has seen no state judges no marker: the real one is a fetch hint until a compact
    assert_eq!(s.insert_evidence(&real), Err(Error::NotHeld));
    settle(&mut s);
    s.insert_evidence(&real).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.fork_at, Some(2));
    // once checked, junk never pushes it out
    s.compact(&st);
    for n in 0..(MARKS as u64 * 2) {
        let mut j = header_and_sig(&c.requests_b);
        j[100] ^= (n as u8) | 1;
        let mut pair = [header_and_sig(&c.requests), j];
        pair.sort();
        let _ = s.insert_evidence(&evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]));
    }
    assert!(s.evidence().contains(&real));
    assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2));
}

/// two owner starts at the top position with different pins: no entry hash picks the version (CH-2),
/// the later void position counts
#[test]
fn two_top_owner_starts_with_different_pins_pin_nothing() {
    let v = V::new();
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let early = rotation_1(&v, 1, 3);
    let late = rotation_1(&v, 1, 5);
    let a = owner_start_t(&v, &o1, 1, 2, &c.requests, early.id());
    let b = owner_start_t(&v, &o1, 1, 2, &c.requests, late.id());
    let base = [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &early, &late];
    for (x, y) in [(&a, &b), (&b, &a)] {
        let mut s = Store::new(cid(&v));
        for e in base.iter().chain([&x, &y]) {
            s.insert(&e.encode()).unwrap();
        }
        let st = resolve(&s, NOW).unwrap();
        assert!(st.disputed);
        assert_eq!(st.owners.voids[1], Some(Pos::new(0, 1, 5)));
    }
    // one start alone pins its version
    let mut s = Store::new(cid(&v));
    for e in base.iter().chain([&&a]) {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(resolve(&s, NOW).unwrap().owners.voids[1], Some(Pos::new(0, 1, 3)));
}

#[test]
fn public_calls_refuse_bad_input_without_panic() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let r = owner::Rotation::parse(&rotation_1(&v, 1, 3).body).unwrap();
    assert_eq!(r.void_pos(0), Err(Error::Position));
    assert_eq!(r.void_pos(1), Ok(Pos::new(0, 1, 3)));
    let list = [k.adm[1].public(), k.adm[2].public(), k.adm[3].public()];
    let parent = |in_set: &'static [usize]| term::Parent {
        cid: Box::leak(Box::new(cid(&v))),
        rotations: 0,
        term: 1,
        term_key: Box::leak(Box::new(k.tk1.public())),
        keeper_admin: Box::leak(Box::new(k.adm[0].public())),
        list: Box::leak(Box::new(list)),
        in_set,
        owner_key: Box::leak(Box::new(k.o0.public())),
    };
    assert!(term::check_quorum_start(&c.quorum, &parent(&[0, 1, 2])).is_ok());
    assert_eq!(
        term::check_quorum_start(&c.quorum, &parent(&[9])),
        Err(Error::TermStart)
    );
    assert_eq!(
        term::check_quorum_start(&c.quorum, &parent(&[0, 9])),
        Err(Error::Votes)
    );
    let ts = TermStart::parse(&c.quorum.body).unwrap();
    assert_eq!(term::set_after(&list, &[0, 1, 9], &ts), vec![1]);
}

fn rand_id(r: &mut Rng) -> Id {
    let mut p = [0u8; 32];
    for x in p.chunks_mut(8) {
        x.copy_from_slice(&r.next().to_be_bytes());
    }
    p
}

/// a well-formed entry at any position: random prev, a signer kid no start names, junk signature
fn junk_at(v: &V, r: &mut Rng, pos: Pos, body: &[u8], sig: u8) -> Entry {
    let p = entry::Prefix {
        etype: 0x04,
        flags: 0,
        cid: cid(v),
        pos,
        prev: rand_id(r),
        time: REQ_TIME,
        epoch: chain(v).rekey.id(),
        period: 0,
        signer: [9u8; 8],
    };
    let h = entry::Header::for_body(p, body);
    Entry {
        header: h,
        body: body.to_vec(),
        sig: [sig; 64],
        trailer: Trailer::default(),
    }
}

fn settle(s: &mut Store) -> State {
    let st = resolve(s, NOW).unwrap();
    s.compact(&st);
    resolve(s, NOW).unwrap()
}

/// junk at positions that can never be valid (term 0 holds only the genesis) never holds the pending
/// budget: an honest object nobody can check yet still goes in
#[test]
fn dead_position_junk_never_holds_the_pending_budget() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let mut st = settle(&mut s);
    let mut r = Rng(3);
    for n in 0..PENDING as u64 {
        let _ = s.insert_checked(
            &junk_at(&v, &mut r, Pos::new(0, 0, 1 + n), &[7u8; 40], 5).encode(),
            &st,
        );
    }
    for _ in 0..3 {
        st = settle(&mut s);
    }
    // the quorum start before its base: nobody can check it yet
    assert_eq!(
        s.insert_checked(&c.quorum.encode(), &st),
        Ok(kryfo_ktk::fork::Inserted::New)
    );
    let st = settle(&mut s);
    s.insert_checked(&c.requests.encode(), &st).unwrap();
    assert_eq!(settle(&mut s).term_start, Some(c.quorum.id()));
}

/// junk whose signer no held start of its term names makes room for an honest object nobody can check
#[test]
fn unnamed_junk_makes_room() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(4);
    for n in 0..PENDING as u64 {
        let _ = s.insert_checked(
            &junk_at(&v, &mut r, Pos::new(0, 1, 2 + n), &[7u8; 40], 5).encode(),
            &st,
        );
    }
    let st = settle(&mut s);
    assert_eq!(
        s.insert_checked(&c.quorum.encode(), &st),
        Ok(kryfo_ktk::fork::Inserted::New)
    );
    let st = settle(&mut s);
    s.insert_checked(&c.requests.encode(), &st).unwrap();
    assert_eq!(settle(&mut s).term_start, Some(c.quorum.id()));
}

/// junk alone never makes the store drop verified fork evidence: the pending budget counts bytes, and
/// pending ids go before verified ones
#[test]
fn a_junk_flood_never_drops_a_fork_twin() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    let twin = requests_entry(&v, REQ_TIME + 60, seq(0x55));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &twin] {
        s.insert(&e.encode()).unwrap();
    }
    let mut st = settle(&mut s);
    assert_eq!(st.fork_at, Some(2));
    let mut r = Rng(11);
    let body = big_body(&mut r);
    let mut peak = 0;
    for n in 0..PENDING as u64 {
        let base = junk_at(&v, &mut r, Pos::new(0, 1, 1), &body, 1);
        for k in 0..4u8 {
            let mut j = base.clone();
            j.sig = [k + 1; 64];
            match s.insert_checked(&j.encode(), &st) {
                Ok(_) | Err(Error::NotHeld) => {}
                Err(x) => panic!("{x:?}"),
            }
            peak = peak.max(s.blob_len());
        }
        if n % 8 == 0 {
            st = settle(&mut s);
        }
    }
    let st = settle(&mut s);
    assert_eq!(st.fork_at, Some(2));
    assert!(!s.copies(&c.requests.id()).is_empty() && !s.copies(&twin.id()).is_empty());
    let mark = kryfo_ktk::caps::STATE_BLOB - kryfo_ktk::caps::STATE_BLOB / 8;
    assert!(peak < mark, "junk alone reached {peak} B");
}

/// at the byte cap an object nobody can check yet is a fetch hint, never a hard error
#[test]
fn pending_at_cap_is_fetch_hint() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let at = (cid(&v), c.rekey.id());
    let mut r = Rng(12);
    let body = big_body(&mut r);
    let mut n = 0;
    while s.insert(&junk_entry(&at, &mut r, n, &body).encode()).is_ok() {
        n += 1;
    }
    assert_eq!(
        s.insert(&junk_entry(&at, &mut r, n, &body).encode()),
        Err(Error::NotHeld)
    );
    // a store full of verified entries: the next object nobody can check is a fetch hint too
    let k = keys(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let mut prev = c.rekey.id();
    let mut n = 0u64;
    let quorum_len = c.quorum.encode().len();
    while kryfo_ktk::caps::STATE_BLOB - s.blob_len() >= quorum_len {
        let room = kryfo_ktk::caps::STATE_BLOB - s.blob_len();
        // 4 B length, the header, the signature and the empty trailer around the body
        let len = (room - 300)
            .saturating_sub(4 + kryfo_ktk::entry::HEADER_LEN + 64 + 2)
            .clamp(1, 32_768);
        let p = entry::Prefix {
            etype: 0x84,
            flags: 0,
            cid: cid(&v),
            pos: Pos::new(0, 1, 2 + n),
            prev,
            time: REQ_TIME + n,
            epoch: c.rekey.id(),
            period: 0,
            signer: k.tk1.kid(),
        };
        let e = entry::build(p, vec![1u8; len], &k.tk1, Trailer::default());
        prev = e.id();
        s.insert(&e.encode()).unwrap();
        n += 1;
    }
    let st = settle(&mut s);
    assert_eq!(st.head.pos, Pos::new(0, 1, 1 + n));
    assert!(kryfo_ktk::caps::STATE_BLOB - s.blob_len() < quorum_len);
    assert_eq!(s.insert_checked(&c.quorum.encode(), &st), Err(Error::NotHeld));
}

/// Amendment 17 case 2: two owner starts and a quorum start at one term. The state is the common prefix
/// of the owner starts' bases, and the evidence is the two owner starts
#[test]
fn two_owner_starts_and_a_quorum_start_at_one_term() {
    let v = V::new();
    let c = chain(&v);
    let o0 = keys(&v).o0;
    for i in 0..6u64 {
        let mut s = Store::new(cid(&v));
        for e in [
            &c.genesis,
            &c.owner_start,
            &c.rekey,
            &c.requests,
            &c.later[0],
            &c.later[1],
            &c.quorum,
        ] {
            s.insert(&e.encode()).unwrap();
        }
        let mut a = owner_start_t(&v, &o0, 0, 2, &c.later[0], c.genesis.id());
        let mut b = owner_start_t(&v, &o0, 0, 2, &c.later[1], c.genesis.id());
        // other times give other ids, so the id order of the three starts changes
        for (e, t) in [(&mut a, i), (&mut b, 100 + i)] {
            let mut ts = TermStart::parse(&e.body).unwrap();
            ts.relay_write_key[0] = t as u8;
            let h = StartHeader {
                cid: cid(&v),
                rotations: 0,
                term: 2,
                base: e.header.prefix.prev,
                time: e.header.prefix.time,
                epoch: c.rekey.id(),
                period: 0,
            };
            *e = term::build_owner_start(&h, &ts, &o0);
        }
        s.insert(&a.encode()).unwrap();
        s.insert(&b.encode()).unwrap();
        let st = resolve(&s, NOW).unwrap();
        assert!(st.disputed);
        assert_eq!(st.head.id, c.later[0].id(), "run {i}");
        assert_eq!(st.term_start, None);
        let ev = Evidence::parse(&st.evidence[0]).unwrap();
        let (x, y) = ev.start_pair().expect("evidence anyone can use");
        let mut got = [x.id(), y.id()];
        got.sort();
        let mut want = [a.id(), b.id()];
        want.sort();
        assert_eq!(got, want, "run {i}");
    }
}

/// a reloaded store knows what it checked: an honest object nobody can check yet is taken as before
#[test]
fn a_reloaded_store_knows_what_it_checked() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let mut prev = c.rekey.id();
    for n in 0..(PENDING as u64 + 20) {
        let p = entry::Prefix {
            etype: 0x84,
            flags: 0,
            cid: cid(&v),
            pos: Pos::new(0, 1, 2 + n),
            prev,
            time: REQ_TIME + n,
            epoch: c.rekey.id(),
            period: 0,
            signer: k.tk1.kid(),
        };
        let e = entry::build(p, vec![1u8; 40], &k.tk1, Trailer::default());
        prev = e.id();
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let live = s.clone().insert_checked(&c.quorum.encode(), &st);
    let back = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    let st = resolve(&back, NOW).unwrap();
    assert_eq!(back.clone().insert_checked(&c.quorum.encode(), &st), live);
    assert_eq!(live, Ok(kryfo_ktk::fork::Inserted::New));
}

/// real fork evidence first, then a relay's batch of junk markers before any compact: the real one stays
#[test]
fn a_real_marker_first_is_never_pushed_out() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let mut pair = [header_and_sig(&c.requests), header_and_sig(&c.requests_b)];
    pair.sort();
    let real = evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]);
    s.insert_evidence(&real).unwrap();
    for n in 0..(MARKS as u64 * 2) {
        let mk = |t: u64| {
            let p = entry::Prefix {
                etype: 0x04,
                flags: 0,
                cid: cid(&v),
                pos: Pos::new(0, 5, 2 + n),
                prev: [1u8; 32],
                time: t,
                epoch: [0u8; 32],
                period: 0,
                signer: [7u8; 8],
            };
            let mut x = entry::Header::for_body(p, &[0u8; 40]).encode().to_vec();
            x.extend_from_slice(&[3u8; 64]);
            x
        };
        let mut pair = [mk(1), mk(2)];
        pair.sort();
        let _ = s.insert_evidence(&evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]));
        // junk under the real term key's kid: plausible, but it fails under that key
        let mut j = header_and_sig(&c.requests_b);
        j[100] ^= (n as u8) | 1;
        let mut pair = [header_and_sig(&c.requests), j];
        pair.sort();
        let _ = s.insert_evidence(&evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]));
    }
    assert!(s.evidence().contains(&real));
    assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2));
}

fn junk_marker(v: &V, n: u64) -> Vec<u8> {
    let mk = |t: u64| {
        let p = entry::Prefix {
            etype: 0x04,
            flags: 0,
            cid: cid(v),
            pos: Pos::new(0, 5, 2 + n),
            prev: [1u8; 32],
            time: t,
            epoch: [0u8; 32],
            period: 0,
            signer: [7u8; 8],
        };
        let mut x = entry::Header::for_body(p, &[0u8; 40]).encode().to_vec();
        x.extend_from_slice(&[3u8; 64]);
        x
    };
    let mut pair = [mk(1), mk(2)];
    pair.sort();
    evidence::encode(Kind::Entries, &cid(v), &pair[0], &pair[1])
}

/// junk markers, then the real one, then more junk, with no compact in between once the store has seen
/// a state: the real one stays; checked on arrival, a marker that fails is refused and one that passes is
/// never pushed out
#[test]
fn a_real_marker_between_junk_markers_stays() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    settle(&mut s);
    let mut pair = [header_and_sig(&c.requests), header_and_sig(&c.requests_b)];
    pair.sort();
    let real = evidence::encode(Kind::Entries, &cid(&v), &pair[0], &pair[1]);
    for n in 0..MARKS as u64 {
        let _ = s.insert_evidence(&junk_marker(&v, n));
    }
    s.insert_evidence(&real).unwrap();
    for n in 0..(MARKS as u64 * 2) {
        let _ = s.insert_evidence(&junk_marker(&v, n + 1_000));
    }
    assert!(s.evidence().contains(&real));
    assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2));
    // checked on arrival
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let st = resolve(&s, NOW).unwrap();
    let mut j = header_and_sig(&c.requests_b);
    j[100] ^= 1;
    let mut bad = [header_and_sig(&c.requests), j];
    bad.sort();
    let bad = evidence::encode(Kind::Entries, &cid(&v), &bad[0], &bad[1]);
    assert_eq!(s.insert_evidence_checked(&bad, &st), Err(Error::Signature));
    s.insert_evidence_checked(&real, &st).unwrap();
    for n in 0..(MARKS as u64 * 2) {
        let _ = s.insert_evidence_checked(&junk_marker(&v, n), &st);
    }
    assert!(s.evidence().contains(&real));
    assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2));
}

/// compact never drops what the state reads: a second entry the term key signed at a held seq is fork
/// evidence wherever its prev points, so compact keeps it, and the next resolve gives the same state
#[test]
fn compact_keeps_a_twin_whose_prev_is_elsewhere() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    for prev in [c.genesis.id(), c.owner_start.id()] {
        let p = entry::Prefix {
            etype: 0x84,
            flags: 0,
            cid: cid(&v),
            pos: Pos::new(0, 1, 2),
            prev,
            time: REQ_TIME + 9,
            epoch: c.rekey.id(),
            period: 0,
            signer: k.tk1.kid(),
        };
        let twin = entry::build(p, vec![2u8; 40], &k.tk1, Trailer::default());
        let mut s = s.clone();
        s.insert(&twin.encode()).unwrap();
        let st = resolve(&s, NOW).unwrap();
        assert_eq!(st.fork_at, Some(2));
        s.compact(&st);
        assert!(!s.copies(&twin.id()).is_empty());
        assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2));
    }
}

/// a start that fails for good is dropped by compact even while it is held ahead of the clock: no state
/// reads an invalid start, so only the held-ahead count falls
#[test]
fn compact_drops_a_failing_start_held_ahead() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    // a quorum start on requests with one vote of three: no majority, and its time is ahead of the clock
    let fields = term::vote_fields(
        &cid(&v),
        0,
        2,
        &k.adm[1].public(),
        &k.tk2.public(),
        &c.requests.id(),
        Reason::Silence,
    );
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: k.adm[1].public(),
        term_key: k.tk2.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid: cid(&v),
        rotations: 0,
        term: 2,
        base: c.requests.id(),
        time: NOW + 4 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    let tr = Trailer {
        votes: vec![(2, Vote::sign(&k.adm[3], fields).sig)],
        ..Default::default()
    };
    let bad = term::build_quorum_start(&h, &ts, &k.adm[1], tr);
    s.insert(&bad.encode()).unwrap();
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.held_ahead, 1);
    s.compact(&st);
    assert!(s.copies(&bad.id()).is_empty());
    let after = resolve(&s, NOW).unwrap();
    assert_eq!(after.held_ahead, 0);
    assert_eq!(
        (after.path, after.head, after.term_start, after.fork_at),
        (st.path, st.head, st.term_start, st.fork_at)
    );
}

/// past the relieve mark with only verified entries, the twins the fork evidence rests on stay
#[test]
fn relieve_keeps_the_fork_twins() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let mark = kryfo_ktk::caps::STATE_BLOB - kryfo_ktk::caps::STATE_BLOB / 8;
    let mk = |n: u64, prev: Id, fill: u8| {
        let p = entry::Prefix {
            etype: 0x84,
            flags: 0,
            cid: cid(&v),
            pos: Pos::new(0, 1, 2 + n),
            prev,
            time: REQ_TIME + n,
            epoch: c.rekey.id(),
            period: 0,
            signer: k.tk1.kid(),
        };
        entry::build(p, vec![fill; 32_768], &k.tk1, Trailer::default())
    };
    let mut prev = c.rekey.id();
    let mut n = 0;
    while s.blob_len() < mark + 200_000 {
        let e = mk(n, prev, 1);
        s.insert(&e.encode()).unwrap();
        if s.blob_len() >= mark + 100_000 {
            // the twin of the last entry
            s.insert(&mk(n, prev, 2).encode()).unwrap();
            break;
        }
        prev = e.id();
        n += 1;
    }
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.fork_at, Some(2 + n));
    s.compact(&st);
    assert_eq!(resolve(&s, NOW).unwrap().fork_at, Some(2 + n));
}

/// a quorum start of the next term on `base`, candidate B, votes by B and C (the set of the term 2 quorum
/// start once its candidate A is out)
fn quorum_on_q(v: &V, base: &Entry, term_no: u32) -> Entry {
    let k = keys(v);
    let tk = Keypair::from_seed(&seq(0x77));
    let fields = term::vote_fields(
        &cid(v),
        0,
        term_no,
        &k.adm[2].public(),
        &tk.public(),
        &base.id(),
        Reason::Silence,
    );
    let votes = vec![
        (1u8, Vote::sign(&k.adm[2], fields.clone()).sig),
        (2u8, Vote::sign(&k.adm[3], fields).sig),
    ];
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: k.adm[2].public(),
        term_key: tk.public(),
        relay_write_key: seq(0xE1),
        owner: None,
    };
    let h = StartHeader {
        cid: cid(v),
        rotations: 0,
        term: term_no,
        base: base.id(),
        time: REQ_TIME + 9 * 3600,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_quorum_start(
        &h,
        &ts,
        &k.adm[2],
        Trailer {
            votes,
            ..Default::default()
        },
    )
}

/// the epoch id after the fixture's rekey, built once per thread: the fixture chain is slow to build
fn epoch(v: &V) -> Id {
    thread_local!(static E: core::cell::OnceCell<Id> = const { core::cell::OnceCell::new() });
    E.with(|e| *e.get_or_init(|| chain(v).rekey.id()))
}

/// an entry signed by `key` at `pos` on `prev`
fn signed_at(v: &V, key: &Keypair, pos: Pos, prev: Id, body: Vec<u8>, time: u64) -> Entry {
    let p = entry::Prefix {
        etype: 0x84,
        flags: 0,
        cid: cid(v),
        pos,
        prev,
        time,
        epoch: epoch(v),
        period: 0,
        signer: key.kid(),
    };
    entry::build(p, body, key, Trailer::default())
}

fn held_state(v: &V, es: &[&Entry]) -> State {
    let mut s = Store::new(cid(v));
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    settle(&mut s)
}

/// a term that lost to an owner start is dead: no start of a higher term rests on it, of either kind and
/// on the start or on an entry of its term, and no start rests on such a start
#[test]
fn no_start_rests_on_an_outranked_term() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os = owner_start_t(&v, &k.o0, 0, 2, &c.requests, c.genesis.id());
    let base = [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum];
    let q3 = quorum_on_q(&v, &c.quorum, 3);
    // without the owner start the term 3 start counts
    let mut es = base.to_vec();
    es.push(&q3);
    assert_eq!(held_state(&v, &es).term_start, Some(q3.id()));
    // with it, term 2 is the owner start's and term 3 rests on a dead term
    es.push(&os);
    let st = held_state(&v, &es);
    assert_eq!(st.term_start, Some(os.id()));
    assert_eq!(st.head.id, os.id());
    assert_eq!(st.settled.map(|h| h.id), Some(c.requests.id()));
    // on an entry of the dead term
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let q3e = quorum_on_q(&v, &e1, 3);
    let mut es2 = base.to_vec();
    es2.extend([&e1, &q3e, &os]);
    assert_eq!(held_state(&v, &es2).term_start, Some(os.id()));
    // an owner start rests on a dead term no more than a quorum start
    let o3 = owner_start_t(&v, &k.o0, 0, 3, &e1, c.genesis.id());
    let mut es3 = base.to_vec();
    es3.extend([&e1, &o3, &os]);
    assert_eq!(held_state(&v, &es3).term_start, Some(os.id()));
    // nor a start that rests on such a start
    let q4 = quorum_on_q(&v, &q3, 4);
    let mut es4 = es.clone();
    es4.push(&q4);
    assert_eq!(held_state(&v, &es4).term_start, Some(os.id()));
}

/// the test is by position: once a rotation voids the outranking owner start, the term counts again, the
/// same after a compact and a reload as in a fresh store
#[test]
fn dead_term_counts_after_void() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os = owner_start_t(&v, &k.o0, 0, 2, &c.requests, c.genesis.id());
    let q3 = quorum_on_q(&v, &c.quorum, 3);
    let es = [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &os,
        &q3,
    ];
    let mut s = Store::new(cid(&v));
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(settle(&mut s).term_start, Some(os.id()));
    let mut s = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    let st = settle(&mut s);
    // void from (0, 2, 0): the owner start of term 2 is void, the quorum start there is not owner-signed
    let r1 = rotation_1(&v, 2, 0);
    s.insert_checked(&r1.encode(), &st).unwrap();
    let st = settle(&mut s);
    let mut fresh = es.to_vec();
    fresh.push(&r1);
    let want = held_state(&v, &fresh);
    assert_eq!(st.term_start, Some(q3.id()));
    assert_eq!(
        (st.path.clone(), st.head, st.settled),
        (want.path, want.head, want.settled)
    );
}

/// an owner-signed lost report sits at the quorum start's own position: void from a void position between
/// the base and the start or at the start, standing one above it; the keeper's admin key is never voided
#[test]
fn an_owner_lost_report_is_voided_at_the_start_position() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let base = [&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    for (who, signer) in [("owner", &k.o0), ("keeper admin", &k.adm[0])] {
        let q = lost_takeover(&v, signer);
        for (vt, vs, stands) in [(1, 3, false), (2, 0, false), (2, 1, true)] {
            let r1 = rotation_1(&v, vt, vs);
            let mut es = base.to_vec();
            es.extend([&q, &r1]);
            let st = held_state(&v, &es);
            let want = stands || who == "keeper admin";
            assert_eq!(
                st.term_start == Some(q.id()),
                want,
                "{who} report, void ({vt}, {vs})"
            );
        }
    }
}

/// 32 KB entries a flood sends: past the relieve mark in release, past the pending budget in a debug build
const FLOOD: u64 = if cfg!(debug_assertions) { 400 } else { 1_950 };
/// what a flood under a bounded key may leave: the pending budget and the honest chain
const BOUNDED: usize = kryfo_ktk::fork::PENDING_BYTES + 256 * 1024;

fn flood_body(r: &mut Rng) -> Vec<u8> {
    (0..32_000).map(|_| r.next() as u8).collect()
}

/// twenty entries of the term in force, held ahead of the clock (the keeper's clock is ahead)
fn held_ahead(v: &V, key: &Keypair, start: &Entry) -> Vec<Entry> {
    let mut prev = start.id();
    let mut out = Vec::new();
    for n in 1..=20u64 {
        let e = signed_at(
            v,
            key,
            Pos::new(0, 2, n),
            prev,
            vec![n as u8; 40],
            NOW + 4 * 3600 + n,
        );
        prev = e.id();
        out.push(e);
    }
    out
}

fn all_held(s: &Store, es: &[Entry]) -> usize {
    es.iter().filter(|e| !s.copies(&e.id()).is_empty()).count()
}

/// floods `make(n)` through checked inserts with a compact every 64
fn flood(s: &mut Store, st: State, make: &mut dyn FnMut(u64) -> Entry) -> State {
    flood_n(s, st, FLOOD, make)
}

fn flood_n(s: &mut Store, mut st: State, count: u64, make: &mut dyn FnMut(u64) -> Entry) -> State {
    for n in 0..count {
        let _ = s.insert_checked(&make(n).encode(), &st);
        if n % 64 == 0 {
            st = settle(s);
        }
    }
    settle(s)
}

/// a stolen key of the term before signs entries on random prevs: they pass under that term's key, but
/// count against a budget, and the in-force keeper's entries held ahead are never dropped for them
#[test]
fn previous_term_key_flood() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let hon = held_ahead(&v, &k.tk2, &c.quorum);
    for e in &hon {
        s.insert_checked(&e.encode(), &st).unwrap();
    }
    let st = settle(&mut s);
    assert_eq!(all_held(&s, &hon), 20);
    let mut r = Rng(71);
    let body = flood_body(&mut r);
    let st = flood(&mut s, st, &mut |n| {
        signed_at(
            &v,
            &k.tk1,
            Pos::new(0, 1, 1000 + n),
            rand_id(&mut r),
            body.clone(),
            REQ_TIME,
        )
    });
    assert_eq!(all_held(&s, &hon), 20);
    assert_eq!(st.term_key, Some(k.tk2.public()));
    assert!(s.blob_len() <= BOUNDED);
}

/// the outranked keeper of a term floods it: the owner start's keeper's entries held ahead stay
#[test]
fn an_outranked_key_flood_never_drops_held_ahead_entries() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os = owner_start_t(&v, &k.o0, 0, 2, &c.requests, c.genesis.id());
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum, &os] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(os.id()));
    let hon = held_ahead(&v, &Keypair::from_seed(&seq(0xC1)), &os);
    for e in &hon {
        s.insert_checked(&e.encode(), &st).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(51);
    let body = flood_body(&mut r);
    flood(&mut s, st, &mut |_| {
        signed_at(
            &v,
            &k.tk2,
            Pos::new(0, 2, 1),
            rand_id(&mut r),
            body.clone(),
            REQ_TIME + 8 * 3600,
        )
    });
    assert_eq!(all_held(&s, &hon), 20);
    assert!(s.blob_len() <= BOUNDED);
}

/// the old keeper extends its own term past the base with good prevs: real entries of a term not in force,
/// which pressure drops before the in-force keeper's entries held ahead
#[test]
#[cfg_attr(debug_assertions, ignore = "a 62 MB flood; the release suite runs it")]
fn old_keeper_chain_goes_first() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let hon = held_ahead(&v, &k.tk2, &c.quorum);
    for e in &hon {
        s.insert_checked(&e.encode(), &st).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(81);
    let body = flood_body(&mut r);
    let mut prev = c.requests.id();
    let st = flood_n(&mut s, st, 1_950, &mut |n| {
        let e = signed_at(
            &v,
            &k.tk1,
            Pos::new(0, 1, 3 + n),
            prev,
            body.clone(),
            REQ_TIME + 10 + n,
        );
        prev = e.id();
        e
    });
    assert_eq!(all_held(&s, &hon), 20);
    assert_eq!(st.term_key, Some(k.tk2.public()));
    assert!(s.blob_len() <= kryfo_ktk::caps::STATE_BLOB);
}

/// entries the in-force keeper signed off the path become a budget once an owner start outranks its term
#[test]
fn an_outranked_keepers_entries_join_the_budget() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    let mut st = settle(&mut s);
    let mut r = Rng(91);
    let body = flood_body(&mut r);
    for _ in 0..450 {
        let e = signed_at(
            &v,
            &k.tk2,
            Pos::new(0, 2, 1),
            rand_id(&mut r),
            body.clone(),
            REQ_TIME + 8 * 3600,
        );
        let _ = s.insert_checked(&e.encode(), &st);
    }
    st = settle(&mut s);
    assert_eq!(st.term_key, Some(k.tk2.public()));
    assert!(s.blob_len() > 3 * kryfo_ktk::fork::PENDING_BYTES / 2);
    let os = owner_start_t(&v, &k.o0, 0, 2, &c.requests, c.genesis.id());
    s.insert_checked(&os.encode(), &st).unwrap();
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(os.id()));
    assert!(s.blob_len() <= BOUNDED);
}

fn marker_of(v: &V, a: &Entry, b: &Entry) -> Vec<u8> {
    let mut pair = [header_and_sig(a), header_and_sig(b)];
    pair.sort();
    evidence::encode(Kind::Entries, &cid(v), &pair[0], &pair[1])
}

/// a self-signed junk quorum start makes its signer's markers no stronger: they never push out a real one
#[test]
fn junk_start_markers_keep_the_real_one() {
    let v = V::new();
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let real = marker_of(&v, &c.requests, &c.requests_b);
    s.insert_evidence(&real).unwrap();
    let atk = Keypair::from_seed(&seq(0xAB));
    let mut r = Rng(77);
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: atk.public(),
        term_key: atk.public(),
        relay_write_key: [0xE1; 32],
        owner: None,
    };
    let h = StartHeader {
        cid: cid(&v),
        rotations: 0,
        term: 5,
        base: rand_id(&mut r),
        time: REQ_TIME + 9 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    let js = term::build_quorum_start(
        &h,
        &ts,
        &atk,
        Trailer {
            votes: vec![(1, [3u8; 64]), (2, [4u8; 64])],
            ..Default::default()
        },
    );
    s.insert(&js.encode()).unwrap();
    for n in 0..MARKS as u64 {
        let a = signed_at(
            &v,
            &atk,
            Pos::new(0, 5, 1 + n),
            rand_id(&mut r),
            vec![1u8; 40],
            REQ_TIME,
        );
        let b = signed_at(
            &v,
            &atk,
            Pos::new(0, 5, 1 + n),
            rand_id(&mut r),
            vec![2u8; 40],
            REQ_TIME,
        );
        let _ = s.insert_evidence(&marker_of(&v, &a, &b));
    }
    assert!(s.evidence().contains(&real));
    assert_eq!(settle(&mut s).fork_at, Some(2));
    assert!(s.evidence().contains(&real));
}

/// a real marker whose term start is not held yet stays against plain junk markers that came later
#[test]
fn real_marker_of_unheld_term_stays() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let x1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let x2 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![2u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let real = marker_of(&v, &x1, &x2);
    s.insert_evidence(&real).unwrap();
    let atk = Keypair::from_seed(&seq(0xAC));
    let mut r = Rng(61);
    for n in 0..MARKS as u64 {
        let a = signed_at(
            &v,
            &atk,
            Pos::new(0, 6, 1 + n),
            rand_id(&mut r),
            vec![1u8; 40],
            REQ_TIME,
        );
        let b = signed_at(
            &v,
            &atk,
            Pos::new(0, 6, 1 + n),
            rand_id(&mut r),
            vec![2u8; 40],
            REQ_TIME,
        );
        let _ = s.insert_evidence(&marker_of(&v, &a, &b));
    }
    assert!(s.evidence().contains(&real));
    s.insert(&c.quorum.encode()).unwrap();
    assert_eq!(settle(&mut s).fork_at, Some(1));
}

/// markers under an older term's key verify, but a marker of the term in force goes before them
#[test]
fn old_term_markers_yield() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(41);
    for n in 0..MARKS as u64 {
        let a = signed_at(
            &v,
            &k.tk1,
            Pos::new(0, 1, 10 + n),
            rand_id(&mut r),
            vec![1u8; 40],
            REQ_TIME,
        );
        let b = signed_at(
            &v,
            &k.tk1,
            Pos::new(0, 1, 10 + n),
            rand_id(&mut r),
            vec![2u8; 40],
            REQ_TIME,
        );
        s.insert_evidence_checked(&marker_of(&v, &a, &b), &st).unwrap();
    }
    let x1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let x2 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![2u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let real = marker_of(&v, &x1, &x2);
    s.insert_evidence_checked(&real, &st).unwrap();
    assert_eq!(settle(&mut s).fork_at, Some(1));
    assert!(s.evidence().contains(&real));
}

/// a quorum start by a candidate no held owner start lists, on a base nobody holds, at the next term
fn stranger_start(v: &V, r: &mut Rng, term_no: u32) -> Entry {
    let cand = Keypair::from_seed(&rand_id(r));
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: cand.public(),
        term_key: cand.public(),
        relay_write_key: [0xE1; 32],
        owner: None,
    };
    let h = StartHeader {
        cid: cid(v),
        rotations: 0,
        term: term_no,
        base: rand_id(r),
        time: REQ_TIME + 9 * 3600,
        epoch: epoch(v),
        period: 0,
    };
    term::build_quorum_start(
        &h,
        &ts,
        &cand,
        Trailer {
            votes: vec![(1, [3u8; 64]), (2, [4u8; 64])],
            ..Default::default()
        },
    )
}

/// starts by candidates no voter list names rank with keyless junk: an honest start that comes before its
/// base and an honest entry that comes before its start still get a slot in a full pending budget
#[test]
fn stranger_starts_never_hold_the_pending_budget() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(21);
    for _ in 0..PENDING {
        let _ = s.insert_checked(&stranger_start(&v, &mut r, 2).encode(), &st);
    }
    let st = settle(&mut s);
    assert_eq!(s.insert_checked(&c.quorum.encode(), &st), Ok(Inserted::New));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let st = settle(&mut s);
    assert_eq!(s.insert_checked(&e1.encode(), &st), Ok(Inserted::New));
    s.insert_checked(&c.requests.encode(), &st).unwrap();
    let st = settle(&mut s);
    assert_eq!(st.head.id, e1.id());
}

/// an owner start by `signer` at (rot, term) on `base`, pinning `pinned`, with the term key of seed `tk`
fn owner_start_k(v: &V, signer: &Keypair, rot: u16, term_no: u32, base: Id, pinned: Id, tk: u8) -> Entry {
    let k = keys(v);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&seq(tk)).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: pinned,
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let h = StartHeader {
        cid: cid(v),
        rotations: rot,
        term: term_no,
        base,
        time: REQ_TIME + 8 * 3600,
        epoch: epoch(v),
        period: 0,
    };
    term::build_owner_start(&h, &ts, signer)
}

fn shuffle<T>(r: &mut Rng, xs: &mut [T]) {
    for i in (1..xs.len()).rev() {
        let j = (r.next() % (i as u64 + 1)) as usize;
        xs.swap(i, j);
    }
}

type Look = (Vec<Id>, Id, Option<Id>, Option<Id>);

fn look(st: &State) -> Look {
    (
        st.path.clone(),
        st.head.id,
        st.settled.map(|h| h.id),
        st.term_start,
    )
}

/// random orders of checked inserts with a compact after each and a reload midway give the fresh state
fn orders_agree(v: &V, es: &[&Entry], runs: u64, seed: u64) {
    let want = look(&held_state(v, es));
    let mut r = Rng(seed);
    for run in 0..runs {
        let mut ws: Vec<Vec<u8>> = es.iter().map(|e| e.encode()).collect();
        shuffle(&mut r, &mut ws);
        let mut s = Store::new(cid(v));
        let mut again = Vec::new();
        let mid = ws.len() / 2;
        for (i, w) in ws.iter().enumerate() {
            let res = match resolve(&s, NOW) {
                Some(st) => s.insert_checked(w, &st),
                None => s.insert(w),
            };
            match res {
                Err(Error::NotHeld) => again.push(w.clone()),
                x => assert!(x.is_ok(), "run {run}: {x:?}"),
            }
            if let Some(st) = resolve(&s, NOW) {
                s.compact(&st);
            }
            if i == mid {
                s = Store::from_bytes(&s.to_bytes(), &cid(v)).unwrap();
            }
        }
        for w in again {
            let st = resolve(&s, NOW).unwrap();
            s.insert_checked(&w, &st).unwrap();
            let st = resolve(&s, NOW).unwrap();
            s.compact(&st);
        }
        assert_eq!(look(&resolve(&s, NOW).unwrap()), want, "run {run}");
    }
}

/// the device with O_0 and the keeper is stolen, voters take over at term 2, the owner rotates with a void
/// after the takeover and publishes an owner start at count 1. O_0 then signs an owner start below the void
/// position at the takeover's term: the dead-term test applies only at the newest rotation count held
/// (Amendment 22), so that start kills nothing, one term below the owner start or two
#[test]
fn retired_owner_key_cannot_kill_the_chain() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let thief = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC6);
    let base = [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum, &e1];
    // one term below: void at (0,2,2), the count 1 start on the takeover's first entry
    let r1 = rotation_1(&v, 2, 2);
    let os1 = owner_start_k(&v, &o1, 1, 3, e1.id(), r1.id(), 0xC5);
    let mut one_below = base.to_vec();
    one_below.extend([&r1, &os1, &thief]);
    // two terms below: a quorum start at term 3 between, the count 1 start on its entry
    let q3 = quorum_on_q(&v, &e1, 3);
    let q3e = signed_at(
        &v,
        &Keypair::from_seed(&seq(0x77)),
        Pos::new(0, 3, 1),
        q3.id(),
        vec![2u8; 40],
        REQ_TIME + 9 * 3600 + 5,
    );
    let r1d = rotation_1(&v, 3, 2);
    let os1d = owner_start_k(&v, &o1, 1, 4, q3e.id(), r1d.id(), 0xC5);
    let mut two_below = base.to_vec();
    two_below.extend([&q3, &q3e, &r1d, &os1d, &thief]);
    // both sets judged before any assert, so each shows on its own
    let lost: Vec<&str> = [
        ("one term below", &one_below, &os1),
        ("two terms below", &two_below, &os1d),
    ]
    .iter()
    .filter(|(_, es, want)| {
        let st = held_state(&v, es);
        st.term_start != Some(want.id()) || st.head.id != want.id()
    })
    .map(|(name, _, _)| *name)
    .collect();
    assert!(lost.is_empty(), "the owner's count 1 start lost in {lost:?}");
    for (name, es) in [("one term below", &one_below), ("two terms below", &two_below)] {
        let st = held_state(&v, es);
        let mut rev = es.clone();
        rev.reverse();
        assert_eq!(look(&held_state(&v, &rev)), look(&st), "{name} reversed");
        orders_agree(&v, es, if cfg!(debug_assertions) { 4 } else { 40 }, 0x51);
    }
    // with no rotation held, count 0 is the newest: the owner start at the takeover's term kills it
    let mut plain = base.to_vec();
    plain.extend([&q3, &thief]);
    assert_eq!(held_state(&v, &plain).term_start, Some(thief.id()));
}

/// the bytes of a descriptor with the V23a door keys and profile, signed by `tk`
fn descriptor_bytes(v: &V, rotations: Vec<Entry>, starts: Vec<Entry>, tk: &Keypair, n: u64) -> Vec<u8> {
    use kryfo_ktk::descriptor::{Descriptor, DoorKey, Profile};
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

/// in the window of Amendment 16 (rotation 1 held, the start in force at count 0) the keeper's descriptor
/// carries rotation 1 and the reader applies its void position to the starts: an owner start O_0 signs at or
/// after the void position gets no descriptor past the honest one, with rotation 1 or without it (11.2)
#[test]
fn a_descriptor_carries_newer_rotations_and_applies_their_voids() {
    use kryfo_ktk::descriptor::Descriptor;
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let tk = |b: u8| Keypair::from_seed(&seq(b));
    let any = c.requests.id();
    let r1 = rotation_1(&v, 9, 0);
    let honest_start = owner_start_k(&v, &k.o0, 0, 3, any, c.genesis.id(), 0xC1);
    let honest = descriptor_bytes(&v, vec![r1.clone()], vec![honest_start], &tk(0xC1), 5);
    let honest = Descriptor::parse(&honest).expect("a start below the newest rotation carried");
    // the thief's owner start at the void position, by O_0
    let thief_start = owner_start_k(&v, &k.o0, 0, 9, any, c.genesis.id(), 0xC6);
    let with_r1 = descriptor_bytes(&v, vec![r1.clone()], vec![thief_start.clone()], &tk(0xC6), 1);
    assert_eq!(Descriptor::parse(&with_r1), Err(Error::TermStart));
    let without = descriptor_bytes(&v, vec![], vec![thief_start], &tk(0xC6), 1);
    let without = Descriptor::parse(&without).unwrap();
    assert_eq!(without.is_newer_than(&honest), Err(Error::NotNewer));
    // the owner start at count 1, at a term below the window's start, is newer
    let next = owner_start_k(&v, &o1, 1, 2, any, r1.id(), 0xC5);
    let next = Descriptor::parse(&descriptor_bytes(&v, vec![r1.clone()], vec![next], &tk(0xC5), 1)).unwrap();
    assert_eq!(next.is_newer_than(&honest), Ok(()));
    assert_eq!(honest.is_newer_than(&next), Err(Error::NotNewer));
    // a start at a count above the rotations carried, and an owner start pinning another version
    let ahead = owner_start_k(&v, &o1, 1, 2, any, r1.id(), 0xC5);
    let ahead = descriptor_bytes(&v, vec![], vec![ahead], &tk(0xC5), 1);
    assert!(Descriptor::parse(&ahead).is_err());
    let r1b = rotation_1(&v, 9, 1);
    let pin_b = owner_start_k(&v, &o1, 1, 2, any, r1b.id(), 0xC5);
    let pin_b = descriptor_bytes(&v, vec![r1.clone()], vec![pin_b], &tk(0xC5), 1);
    assert!(Descriptor::parse(&pin_b).is_err());
    // an owner-signed lost report is voided at the quorum start's own position; the admin's never
    for (signer, vt, vs, ok) in [(&k.o0, 2, 0, false), (&k.o0, 2, 1, true), (&k.adm[0], 2, 0, true)] {
        let q = lost_takeover(&v, signer);
        let d = descriptor_bytes(
            &v,
            vec![rotation_1(&v, vt, vs)],
            vec![c.owner_start.clone(), q],
            &k.tk2,
            1,
        );
        assert_eq!(Descriptor::parse(&d).is_ok(), ok, "void ({vt}, {vs})");
    }
}

/// owner starts by a rotated-out key, voided by position or backdated below the void on bases nobody
/// holds, count against the pending budget, and the owner's next start still gets in, before its base too
#[test]
fn starts_nobody_can_use_count_against_the_pending_budget() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let r1 = rotation_1(&v, 2, 2);
    let os1 = owner_start_k(&v, &o1, 1, 3, e1.id(), r1.id(), 0xC5);
    let mut s = Store::new(cid(&v));
    for e in [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &e1,
        &r1,
        &os1,
    ] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let held0 = s.len();
    let mut r = Rng(0x5eed);
    let n = PENDING as u64 + if cfg!(debug_assertions) { 200 } else { 600 };
    let st = flood_n(&mut s, st, n, &mut |i| {
        owner_start_k(&v, &k.o0, 0, 3 + i as u32, rand_id(&mut r), c.genesis.id(), 0xC7)
    });
    let mut r = Rng(0x5eef);
    let st = flood_n(&mut s, st, n, &mut |_| {
        owner_start_k(&v, &k.o0, 0, 2, rand_id(&mut r), c.genesis.id(), 0xC8)
    });
    assert!(s.len() <= held0 + PENDING, "{} ids held", s.len());
    assert_eq!(st.term_start, Some(os1.id()));
    // the owner's next start, before its base and then in chain order
    let tk5 = Keypair::from_seed(&seq(0xC5));
    let e2 = signed_at(
        &v,
        &tk5,
        Pos::new(1, 3, 1),
        os1.id(),
        vec![3u8; 40],
        REQ_TIME + 9 * 3600,
    );
    let os5 = owner_start_k(&v, &o1, 1, 5, e2.id(), r1.id(), 0xC9);
    assert!(s.insert_checked(&os5.encode(), &st).is_ok());
    let st = settle(&mut s);
    assert!(s.insert_checked(&e2.encode(), &st).is_ok());
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(os5.id()));
    let mut s2 = Store::from_bytes(&s.to_bytes(), &cid(&v)).unwrap();
    assert_eq!(settle(&mut s2).term_start, Some(os5.id()));
}

/// markers made strong under a start a later rotation voids lose their rank: a real marker of an older
/// term still gets in once they are the only ones left
#[test]
fn markers_lose_their_rank_once_their_start_is_voided() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC1);
    let tko = Keypair::from_seed(&seq(0xC1));
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum, &os] {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(settle(&mut s).term_start, Some(os.id()));
    let mut r = Rng(0x77);
    for n in 0..MARKS as u64 {
        let a = signed_at(
            &v,
            &tko,
            Pos::new(0, 2, 10 + n),
            rand_id(&mut r),
            vec![1u8; 40],
            REQ_TIME + 8 * 3600,
        );
        let b = signed_at(
            &v,
            &tko,
            Pos::new(0, 2, 10 + n),
            rand_id(&mut r),
            vec![2u8; 40],
            REQ_TIME + 8 * 3600,
        );
        s.insert_evidence(&marker_of(&v, &a, &b)).unwrap();
    }
    s.insert(&rotation_1(&v, 2, 0).encode()).unwrap();
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(c.quorum.id()));
    let a = signed_at(
        &v,
        &k.tk1,
        Pos::new(0, 1, 5),
        rand_id(&mut r),
        vec![3u8; 40],
        REQ_TIME,
    );
    let b = signed_at(
        &v,
        &k.tk1,
        Pos::new(0, 1, 5),
        rand_id(&mut r),
        vec![4u8; 40],
        REQ_TIME,
    );
    let real = marker_of(&v, &a, &b);
    assert_eq!(s.insert_evidence_checked(&real, &st), Ok(Inserted::New));
    settle(&mut s);
    assert!(s.evidence().contains(&real));
}

/// two versions of rotation 1 with entries in the owner start's term, and the early void alone: every order of
/// checked inserts, compacts and a reload gives the fresh state, the quorum side at count 0 once rotation 1 is
/// held (Amendment 22)
#[test]
fn two_rotation_versions_give_one_state_in_any_order() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC1);
    let tko = Keypair::from_seed(&seq(0xC1));
    let oe1 = signed_at(
        &v,
        &tko,
        Pos::new(0, 2, 1),
        os.id(),
        vec![7u8; 40],
        REQ_TIME + 8 * 3600 + 1,
    );
    let oe2 = signed_at(
        &v,
        &tko,
        Pos::new(0, 2, 2),
        oe1.id(),
        vec![8u8; 40],
        REQ_TIME + 8 * 3600 + 2,
    );
    let q3 = quorum_on_q(&v, &c.quorum, 3);
    let ra = rotation_1(&v, 2, 0);
    let rb = rotation_1(&v, 2, 1);
    let early = vec![
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &os,
        &oe1,
        &oe2,
        &q3,
        &ra,
    ];
    let mut both = early.clone();
    both.push(&rb);
    let runs = if cfg!(debug_assertions) { 4 } else { 40 };
    for (name, es) in [("both versions", &both), ("early void", &early)] {
        assert_eq!(held_state(&v, es).term_start, Some(q3.id()), "{name}");
        orders_agree(&v, es, runs, 0x77);
    }
}

/// in the window of Amendment 16 (rotation 1 held, the start in force at count 0), owner starts by O_0 that
/// rotation 1 voids take a pending slot from arrival on and rank last: the owner's count 1 start, a quorum
/// start and its entry, held before their base, keep their slots through the flood
#[test]
fn voided_starts_rank_last_in_the_window() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let e2 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 2),
        e1.id(),
        vec![2u8; 40],
        REQ_TIME + 8 * 3600 + 1,
    );
    let r1 = rotation_1(&v, 2, 2);
    let os1 = owner_start_k(&v, &o1, 1, 3, e2.id(), r1.id(), 0xC5);
    let mut s = Store::new(cid(&v));
    for e in [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &e1,
        &r1,
    ] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(c.quorum.id()));
    assert!(s.insert_checked(&os1.encode(), &st).is_ok());
    // a quorum start nobody can check yet, before its base: it outranks the voided starts too
    let q3 = quorum_on_q(&v, &e2, 3);
    assert!(s.insert_checked(&q3.encode(), &st).is_ok());
    let q3e = signed_at(
        &v,
        &Keypair::from_seed(&seq(0x77)),
        Pos::new(0, 3, 1),
        q3.id(),
        vec![2u8; 40],
        REQ_TIME + 9 * 3600 + 5,
    );
    assert!(s.insert_checked(&q3e.encode(), &st).is_ok());
    let st = settle(&mut s);
    let held0 = s.len();
    // with no compact between, the slots they take are the pending budget's
    let mut r = Rng(0x600d);
    let n = PENDING as u64 + 64;
    for i in 0..n {
        let j = owner_start_k(&v, &k.o0, 0, 3 + i as u32, rand_id(&mut r), c.genesis.id(), 0xC7);
        let _ = s.insert_checked(&j.encode(), &st);
    }
    assert!(s.len() <= held0 + PENDING, "{} ids held", s.len());
    let st = flood_n(&mut s, st, n, &mut |i| {
        owner_start_k(&v, &k.o0, 0, 3 + i as u32, rand_id(&mut r), c.genesis.id(), 0xC8)
    });
    assert!(!s.copies(&os1.id()).is_empty(), "the count 1 start was dropped");
    // voided starts at the quorum start's own term: its entry ranks after them by position, before them by use
    let st = flood_n(&mut s, st, n, &mut |_| {
        owner_start_k(&v, &k.o0, 0, 3, rand_id(&mut r), c.genesis.id(), 0xC9)
    });
    assert!(!s.copies(&q3.id()).is_empty(), "the quorum start was dropped");
    assert!(!s.copies(&q3e.id()).is_empty(), "its entry was dropped");
    s.insert_checked(&e2.encode(), &st).unwrap();
    assert_eq!(settle(&mut s).term_start, Some(os1.id()));
}

/// a phone without rotation 1 holds the takeover Q, a quorum start Q3 on Q's term and its entry, and the old
/// owner key's start at Q's term: term 2 is dead there and Q3 counts for nothing yet. A flood that ranks
/// below Q3 never pushes it out, so the state is the fresh store's once rotation 1 and the count 1 start on
/// Q3's entry arrive (Amendment 22)
#[test]
fn a_flood_never_pushes_out_a_start_a_later_rotation_revives() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let q3 = quorum_on_q(&v, &e1, 3);
    let q3e = signed_at(
        &v,
        &Keypair::from_seed(&seq(0x77)),
        Pos::new(0, 3, 1),
        q3.id(),
        vec![2u8; 40],
        REQ_TIME + 9 * 3600 + 5,
    );
    let thief = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC6);
    let r1 = rotation_1(&v, 3, 2);
    let os1 = owner_start_k(&v, &o1, 1, 4, q3e.id(), r1.id(), 0xC5);
    let held = [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &e1,
        &q3,
        &q3e,
        &thief,
    ];
    let mut all = held.to_vec();
    all.extend([&r1, &os1]);
    let want = look(&held_state(&v, &all));
    let mut s = Store::new(cid(&v));
    for e in held {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    assert_eq!(st.term_start, Some(thief.id()));
    let mut r = Rng(0x3131);
    let st = flood_n(&mut s, st, PENDING as u64 + 200, &mut |n| {
        let x = Keypair::from_seed(&rand_id(&mut r));
        signed_at(
            &v,
            &x,
            Pos::new(0, 900, 1 + n),
            rand_id(&mut r),
            vec![5u8; 40],
            REQ_TIME + 9 * 3600,
        )
    });
    assert!(!s.copies(&q3.id()).is_empty(), "the flood pushed out the start");
    let _ = s.insert_checked(&r1.encode(), &st);
    let st = settle(&mut s);
    let _ = s.insert_checked(&os1.encode(), &st);
    assert_eq!(look(&settle(&mut s)), want);
}

/// the phone of the test above: the held objects, then rotation 1, the count 1 start on Q3's entry, Q3 and
/// its entry
fn stale_phone(v: &V) -> (Vec<Entry>, Entry, Entry, Entry, Entry) {
    let k = keys(v);
    let c = chain(v);
    let o1 = Keypair::from_seed(&o1_seed(v));
    let e1 = signed_at(
        v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let q3 = quorum_on_q(v, &e1, 3);
    let q3e = signed_at(
        v,
        &Keypair::from_seed(&seq(0x77)),
        Pos::new(0, 3, 1),
        q3.id(),
        vec![2u8; 40],
        REQ_TIME + 9 * 3600 + 5,
    );
    let thief = owner_start_k(v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC6);
    let r1 = rotation_1(v, 3, 2);
    let os1 = owner_start_k(v, &o1, 1, 4, q3e.id(), r1.id(), 0xC5);
    let held = vec![
        c.genesis.clone(),
        c.owner_start.clone(),
        c.rekey.clone(),
        c.requests.clone(),
        c.quorum.clone(),
        e1,
        q3.clone(),
        q3e.clone(),
        thief,
    ];
    (held, r1, os1, q3, q3e)
}

/// the same phone, flooded past the relieve mark by the old owner key's keeper in force there: relieve keeps
/// Q3 and its entry, so the state is the fresh store's once rotation 1 arrives, and again with the count 1
/// start
#[test]
fn relieve_keeps_a_start_a_later_rotation_revives() {
    let v = V::new();
    let (held, r1, os1, q3, q3e) = stale_phone(&v);
    let tkt = Keypair::from_seed(&seq(0xC6));
    let mut with_r1: Vec<&Entry> = held.iter().collect();
    with_r1.push(&r1);
    let want_r1 = look(&held_state(&v, &with_r1));
    with_r1.push(&os1);
    let want = look(&held_state(&v, &with_r1));
    let mut s = Store::new(cid(&v));
    for e in &held {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(0x4242);
    let st = flood(&mut s, st, &mut |n| {
        signed_at(
            &v,
            &tkt,
            Pos::new(0, 2, 1 + n),
            rand_id(&mut r),
            flood_body(&mut r),
            REQ_TIME + 9 * 3600,
        )
    });
    assert!(!s.copies(&q3.id()).is_empty() && !s.copies(&q3e.id()).is_empty());
    let _ = s.insert_checked(&r1.encode(), &st);
    let st = settle(&mut s);
    assert_eq!(look(&st), want_r1);
    let _ = s.insert_checked(&os1.encode(), &st);
    assert_eq!(look(&settle(&mut s)), want);
}

/// the same phone, where the old owner key, the newest one there, floods owner starts at its own term on
/// bases nobody holds: they outrank Q3 and push it out. Once rotation 1 and the count 1 start arrive the
/// state names what that start's base path lacks, and fetching those ids gives the fresh store's state
#[test]
fn the_state_names_what_a_newest_count_start_lacks() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let (held, r1, os1, q3, _) = stale_phone(&v);
    let mut all: Vec<&Entry> = held.iter().collect();
    all.extend([&r1, &os1]);
    let want = look(&held_state(&v, &all));
    let by_id: std::collections::BTreeMap<Id, &Entry> = all.iter().map(|e| (e.id(), *e)).collect();
    let mut s = Store::new(cid(&v));
    for e in &held {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    assert!(st.wanted.is_empty());
    let mut r = Rng(0x4343);
    let st = flood_n(&mut s, st, PENDING as u64 + 200, &mut |_| {
        owner_start_k(&v, &k.o0, 0, 2, rand_id(&mut r), c.genesis.id(), 0xC8)
    });
    assert!(s.copies(&q3.id()).is_empty(), "the flood left the start held");
    let _ = s.insert_checked(&r1.encode(), &st);
    let st = settle(&mut s);
    let _ = s.insert_checked(&os1.encode(), &st);
    let mut st = settle(&mut s);
    assert!(!st.wanted.is_empty());
    let mut rounds = 0;
    while !st.wanted.is_empty() {
        rounds += 1;
        assert!(rounds <= 4, "still wanted: {} ids", st.wanted.len());
        for id in st.wanted.clone() {
            let e = by_id
                .get(&id)
                .expect("only ids the count 1 start rests on are wanted");
            let _ = s.insert_checked(&e.encode(), &st);
        }
        st = settle(&mut s);
    }
    assert_eq!(look(&st), want);
}

/// Amendment 23 when the newest start of the old count is the owner's own: the void at its position voids it,
/// and with it every entry of its term, so a count 1 start on that term's head is no node, and one on the
/// voided start's base is the state
#[test]
fn a_void_at_the_owners_own_start_takes_its_term() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let r1 = rotation_1(&v, 1, 0);
    let on_head = owner_start_k(&v, &o1, 1, 2, c.requests.id(), r1.id(), 0xC5);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&seq(0xC9)).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: r1.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let h = StartHeader {
        cid: cid(&v),
        rotations: 1,
        term: 1,
        base: c.genesis.id(),
        time: REQ_TIME + 8 * 3600,
        epoch: [0u8; 32],
        period: 0,
    };
    let on_base = term::build_owner_start(&h, &ts, &o1);
    let base = [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &r1];
    let mut a = base.to_vec();
    a.push(&on_head);
    let st = held_state(&v, &a);
    assert_eq!(st.term_start, None);
    assert_eq!(st.head.id, c.genesis.id());
    let mut b = base.to_vec();
    b.push(&on_base);
    let st = held_state(&v, &b);
    assert_eq!(st.term_start, Some(on_base.id()));
    assert!(!st.path.contains(&c.requests.id()));
}

/// starts that would be no node at the next resolve count against the pending budget from arrival on, so
/// checked inserts with no compact between hold no more of them than the budget, with rotation 1 held (owner
/// starts by the retired key below the void position) and without it; an honest start before its base still
/// gets in under a full budget and keeps its slot through junk that names no key
#[test]
fn starts_that_will_not_count_hold_the_budget_between_compacts() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let e2 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 2),
        e1.id(),
        vec![2u8; 40],
        REQ_TIME + 8 * 3600 + 1,
    );
    let r1 = rotation_1(&v, 2, 2);
    let n = PENDING as u64 + if cfg!(debug_assertions) { 100 } else { 400 };
    for with_rotation in [true, false] {
        let mut s = Store::new(cid(&v));
        for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum, &e1] {
            s.insert(&e.encode()).unwrap();
        }
        if with_rotation {
            s.insert(&r1.encode()).unwrap();
        }
        let st = settle(&mut s);
        let held0 = s.len();
        let mut r = Rng(0x4444);
        for i in 0..n {
            let term_no = if with_rotation {
                1 + (i % 2) as u32
            } else {
                3 + i as u32
            };
            let j = owner_start_k(&v, &k.o0, 0, term_no, rand_id(&mut r), c.genesis.id(), 0xC7);
            let _ = s.insert_checked(&j.encode(), &st);
        }
        assert!(
            s.len() <= held0 + PENDING,
            "{} ids held, rotation {with_rotation}",
            s.len()
        );
        assert_eq!(settle(&mut s).term_start, Some(c.quorum.id()));
    }
    // the owner's count 1 start before its base, under a full budget and through junk that names no key
    let os1 = owner_start_k(&v, &o1, 1, 3, e2.id(), r1.id(), 0xC5);
    let mut s = Store::new(cid(&v));
    for e in [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &e1,
        &r1,
    ] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(0x4545);
    let junk = |r: &mut Rng, n: u64| {
        let x = Keypair::from_seed(&rand_id(r));
        signed_at(
            &v,
            &x,
            Pos::new(0, 900, 1 + n),
            rand_id(r),
            vec![5u8; 40],
            REQ_TIME + 9 * 3600,
        )
    };
    let st = flood_n(&mut s, st, PENDING as u64, &mut |i| junk(&mut r, i));
    assert!(s.insert_checked(&os1.encode(), &st).is_ok());
    for i in 0..n {
        let _ = s.insert_checked(&junk(&mut r, PENDING as u64 + i).encode(), &st);
    }
    let st = flood_n(&mut s, st, n, &mut |i| junk(&mut r, 2 * n + i));
    assert!(!s.copies(&os1.id()).is_empty(), "the count 1 start was dropped");
    s.insert_checked(&e2.encode(), &st).unwrap();
    assert_eq!(settle(&mut s).term_start, Some(os1.id()));
}

/// a joiner checks each owner grant in a join packet under the owner key of the count it was made at, and
/// refuses one made at or after the void position of the next rotation the descriptor carries (10.5): an
/// honest grant O_0 made before the void stays good in the window of Amendment 16, the retired key's grant
/// at or after it does not, nor a grant under the wrong count's key or at a count no rotation carried names
#[test]
fn owner_grants_are_checked_at_the_position_they_were_made() {
    use kryfo_ktk::descriptor::Descriptor;
    use kryfo_ktk::request::{Action, Request};
    use kryfo_ktk::types::{Head, Role};
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let o1 = Keypair::from_seed(&o1_seed(&v));
    let r1 = rotation_1(&v, 2, 2);
    let tk = Keypair::from_seed(&seq(0xC1));
    let start = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC1);
    let grant = |signer: &Keypair, pos: Pos| {
        Request::sign(
            signer,
            cid(&v),
            Head {
                pos,
                id: rand_id(&mut Rng(pos.seq + 7)),
            },
            REQ_TIME,
            [3u8; 16],
            Action::Grant {
                target: k.adm[3].public(),
                role: Role::Admin,
                card: [9u8; 32],
            },
        )
    };
    let window = Descriptor::parse(&descriptor_bytes(
        &v,
        vec![r1.clone()],
        vec![start.clone()],
        &tk,
        1,
    ))
    .unwrap();
    let before = Descriptor::parse(&descriptor_bytes(&v, vec![], vec![start], &tk, 1)).unwrap();
    let cases = [
        ("O_0 before the void", &k.o0, Pos::new(0, 2, 1), Ok(()), Ok(())),
        (
            "O_0 at the void",
            &k.o0,
            Pos::new(0, 2, 2),
            Err(Error::Position),
            Ok(()),
        ),
        (
            "O_0 after the void",
            &k.o0,
            Pos::new(0, 3, 0),
            Err(Error::Position),
            Ok(()),
        ),
        (
            "O_1 at count 1",
            &o1,
            Pos::new(1, 3, 1),
            Ok(()),
            Err(Error::Position),
        ),
        (
            "O_1 at count 0",
            &o1,
            Pos::new(0, 2, 1),
            Err(Error::Signer),
            Err(Error::Signer),
        ),
        (
            "O_0 at count 1",
            &k.o0,
            Pos::new(1, 3, 1),
            Err(Error::Signer),
            Err(Error::Position),
        ),
        (
            "at count 2",
            &o1,
            Pos::new(2, 4, 1),
            Err(Error::Position),
            Err(Error::Position),
        ),
    ];
    for (name, signer, pos, in_window, without) in cases {
        let g = grant(signer, pos);
        assert_eq!(
            window.check_owner_request(&g),
            in_window,
            "{name}, rotation 1 carried"
        );
        assert_eq!(
            before.check_owner_request(&g),
            without,
            "{name}, no rotation carried"
        );
    }
}

/// under a full pending budget a checked insert ranks only what it has not ranked under that state yet:
/// each pending copy once per state, not every pending id again on every insert
#[test]
fn a_full_budget_ranks_each_pending_copy_once_per_state() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let e1 = signed_at(
        &v,
        &k.tk2,
        Pos::new(0, 2, 1),
        c.quorum.id(),
        vec![1u8; 40],
        REQ_TIME + 8 * 3600,
    );
    let r1 = rotation_1(&v, 2, 2);
    let mut s = Store::new(cid(&v));
    for e in [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.quorum,
        &e1,
        &r1,
    ] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let mut r = Rng(0x7a7a);
    let mut voided =
        |i: u64| owner_start_k(&v, &k.o0, 0, 3 + i as u32, rand_id(&mut r), c.genesis.id(), 0xC7);
    let st = flood_n(&mut s, st, PENDING as u64 + 64, &mut voided);
    let held = s.len();
    let n = 200u64;
    for i in 0..n {
        let _ = s.insert_checked(&voided(PENDING as u64 + 64 + i).encode(), &st);
    }
    assert_eq!(s.len(), held, "the budget was full");
    assert!(st.ranks_kept() <= PENDING, "{} ranks kept", st.ranks_kept());
    let work = st.rank_work();
    assert!(work <= PENDING + 2 * n as usize, "{work} ranks for {n} inserts");
}

/// owner starts held ahead of the clock count only once the clock reaches them: on arrival they take pending
/// slots, so checked inserts with no compact between hold no more of them than the budget
#[test]
fn starts_held_ahead_hold_the_budget_between_compacts() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests] {
        s.insert(&e.encode()).unwrap();
    }
    let st = settle(&mut s);
    let held0 = s.len();
    let n = PENDING as u32 + 50;
    for i in 0..n {
        let ts = TermStart {
            reason: Reason::Owner,
            keeper_admin: k.adm[0].public(),
            term_key: Keypair::from_seed(&rand_id(&mut Rng(i as u64 + 1))).public(),
            relay_write_key: seq(0xE0),
            owner: Some(OwnerFields {
                pinned_rotation: c.genesis.id(),
                silence_minutes: 360,
                step_minutes: 20,
                vote_wait_seconds: 120,
                voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
            }),
        };
        let h = StartHeader {
            cid: cid(&v),
            rotations: 0,
            term: 2 + i,
            base: c.requests.id(),
            time: NOW + 4 * 3600,
            epoch: epoch(&v),
            period: 0,
        };
        let _ = s.insert_checked(&term::build_owner_start(&h, &ts, &k.o0).encode(), &st);
    }
    assert!(s.len() <= held0 + PENDING, "{} ids held", s.len());
}

/// a dead term past the relieve mark with a quorum start on its tip: relieve drops it last, but drops it,
/// so the owner's term after it is never refused for space
#[test]
fn relieve_drops_a_dead_term_last_not_never() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let mut s = Store::new(cid(&v));
    for e in [&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum] {
        s.insert(&e.encode()).unwrap();
    }
    let mut st = settle(&mut s);
    let mut r = Rng(0x5151);
    let mut prev = c.quorum.id();
    for n in 1..=FLOOD {
        let e = signed_at(
            &v,
            &k.tk2,
            Pos::new(0, 2, n),
            prev,
            flood_body(&mut r),
            REQ_TIME + 8 * 3600,
        );
        prev = e.id();
        s.insert_checked(&e.encode(), &st).unwrap();
        if n % 64 == 0 {
            st = settle(&mut s);
        }
    }
    let tip = s.copies(&prev)[0].clone();
    let q3 = quorum_on_q(&v, &tip, 3);
    let st = settle(&mut s);
    s.insert_checked(&q3.encode(), &st).unwrap();
    let os = owner_start_k(&v, &k.o0, 0, 2, c.requests.id(), c.genesis.id(), 0xC1);
    let st = settle(&mut s);
    s.insert_checked(&os.encode(), &st).unwrap();
    let mut st = settle(&mut s);
    assert_eq!(st.term_start, Some(os.id()));
    let tko = Keypair::from_seed(&seq(0xC1));
    let mut prev = os.id();
    let mut refused = 0;
    for n in 1..=FLOOD {
        let e = signed_at(
            &v,
            &tko,
            Pos::new(0, 2, n),
            prev,
            flood_body(&mut r),
            REQ_TIME + 8 * 3600 + 1,
        );
        prev = e.id();
        if s.insert_checked(&e.encode(), &st).is_err() {
            refused += 1;
        }
        if n % 64 == 0 {
            st = settle(&mut s);
        }
    }
    let st = settle(&mut s);
    assert_eq!(refused, 0);
    assert_eq!(st.head.id, prev);
    assert!(s.blob_len() <= kryfo_ktk::caps::STATE_BLOB);
}
