//! the chain rules on the vector chain: FK-0, FK-1 to FK-4, OW-3, SIG-2, the clock rule.
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer, Trigger};
use kryfo_ktk::evidence::Evidence;
use kryfo_ktk::fork::{Inserted, State, Store, resolve};
use kryfo_ktk::owner;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart, Vote};
use kryfo_ktk::types::{Id, Pos};

const NOW: u64 = 1_796_000_000;

fn store(v: &V, es: &[&Entry]) -> Store {
    let mut s = Store::new(genesis(v).0.cid());
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    s
}

fn ids(es: &[&Entry]) -> Vec<Id> {
    es.iter().map(|e| e.id()).collect()
}

fn term1(c: &Chain) -> Vec<&Entry> {
    let mut v = vec![&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    v.extend(c.later.iter());
    v
}

/// every field of a state, for comparing two
fn view(st: &State) -> String {
    format!(
        "{:?}",
        (
            (
                &st.path,
                st.head,
                st.term_start,
                st.term_key,
                st.keeper_admin,
                &st.voters
            ),
            (
                st.epoch,
                st.period,
                st.settled,
                st.fork_at,
                st.disputed,
                st.update_needed
            ),
            (
                st.held_ahead,
                &st.evidence,
                st.owners.newest,
                &st.owners.voids,
                &st.owners.versions
            ),
        )
    )
}

/// the state of a store; compact and a blob round trip must give the same state again
fn state(v: &V, es: &[&Entry]) -> State {
    let mut s = store(v, es);
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    assert_eq!(
        view(&resolve(&s, NOW).unwrap()),
        view(&st),
        "compact changed the state"
    );
    let back = Store::from_bytes(&s.to_bytes(), s.cid()).unwrap();
    assert_eq!(
        view(&resolve(&back, NOW).unwrap()),
        view(&st),
        "the blob changed the state"
    );
    st
}

/// a quorum start for term 2 on the V10 requests entry, candidate A, votes by the given voter indices
fn quorum_with(v: &V, voters: &[usize], reason: Reason, trigger: Option<Trigger>) -> Entry {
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
    let votes = voters
        .iter()
        .map(|&i| (i as u8, Vote::sign(&k.adm[i + 1], fields.clone()).sig))
        .collect();
    let ts = TermStart {
        reason,
        keeper_admin: k.adm[1].public(),
        term_key: k.tk2.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid,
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
            trigger,
            ..Default::default()
        },
    )
}

fn owner_start_at(
    v: &V,
    signer: &Keypair,
    rotations: u16,
    term_no: u32,
    base: &Entry,
    pinned: Id,
    time: u64,
) -> Entry {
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
        cid: genesis(v).0.cid(),
        rotations,
        term: term_no,
        base: base.id(),
        time,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_owner_start(&h, &ts, signer)
}

#[test]
fn term1_chain_in_order() {
    let v = V::new();
    let c = chain(&v);
    let es = term1(&c);
    let st = state(&v, &es);
    assert_eq!(st.path, ids(&es));
    assert_eq!(st.head.pos, Pos::new(0, 1, 7));
    assert_eq!(st.term_key, Some(keys(&v).tk1.public()));
    assert_eq!(st.epoch, c.rekey.id());
    assert_eq!(st.settled.unwrap().id, c.genesis.id());
    assert_eq!(st.voters.len(), 3);
    assert!(st.evidence.is_empty() && !st.disputed && st.fork_at.is_none());
}

#[test]
fn quorum_start_fences_the_old_term() {
    let v = V::new();
    let c = chain(&v);
    let mut es = term1(&c);
    es.push(&c.quorum);
    let st = state(&v, &es);
    assert_eq!(
        st.path,
        ids(&[&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.quorum])
    );
    assert_eq!(st.term_key, Some(keys(&v).tk2.public()));
    let k = keys(&v);
    assert_eq!(st.voters, vec![k.adm[2].public(), k.adm[3].public()]);
    assert_eq!(st.settled.unwrap().id, c.requests.id());
}

#[test]
fn delivery_order_never_matters() {
    let v = V::new();
    let c = chain(&v);
    let mut es = term1(&c);
    es.push(&c.quorum);
    es.push(&c.requests_b);
    let want = state(&v, &es).path;
    let mut x: u64 = 7;
    for _ in 0..30 {
        let mut o = es.clone();
        for i in (1..o.len()).rev() {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            o.swap(i, (x >> 33) as usize % (i + 1));
        }
        let s = store(&v, &o);
        assert_eq!(resolve(&s, NOW).unwrap().path, want);
        let back = Store::from_bytes(&s.to_bytes(), s.cid()).unwrap();
        assert_eq!(resolve(&back, NOW).unwrap().path, want);
    }
    let other = [9u8; 32];
    assert_eq!(
        Store::from_bytes(&store(&v, &es).to_bytes(), &other).unwrap_err(),
        Error::Blob
    );
}

#[test]
fn two_entries_at_one_position() {
    let v = V::new();
    let c = chain(&v);
    let mut es = term1(&c);
    es.push(&c.requests_b);
    let st = state(&v, &es);
    // the state stops before the fork; neither entry wins
    assert_eq!(st.fork_at, Some(2));
    assert_eq!(st.path, ids(&[&c.genesis, &c.owner_start, &c.rekey]));
    let ev = Evidence::parse(&st.evidence[0]).unwrap();
    assert!(ev.check_entries(&keys(&v).tk1.public()).is_ok());
    let want = Evidence::parse(&hx(&v.two("fork_evidence_entries")["bytes"])).unwrap();
    let mut a = [ev.a.clone(), ev.b.clone()];
    let mut b = [want.a.clone(), want.b.clone()];
    a.sort();
    b.sort();
    assert_eq!(a, b);
    // below the base of a newer unique start the fork changes nothing (FK-3)
    es.push(&c.quorum);
    let st = state(&v, &es);
    assert_eq!(st.fork_at, None);
    assert_eq!(*st.path.last().unwrap(), c.quorum.id());
}

#[test]
fn second_signature_is_the_same_entry() {
    let v = V::new();
    let c = chain(&v);
    let es = term1(&c);
    let mut s = store(&v, &es);
    let mut e2 = c.owner_start.clone();
    e2.sig = a64(&v.two("same_entry_two_signatures")["signature 2"]);
    assert_eq!(s.insert(&e2.encode()).unwrap(), Inserted::Copy);
    assert_eq!(s.insert(&e2.encode()).unwrap(), Inserted::Duplicate);
    let st = resolve(&s, NOW).unwrap();
    assert_eq!(st.path, ids(&es));
    assert!(st.evidence.is_empty());
    // a quorum start with a third vote is the same entry too
    let three = quorum_with(&v, &[0, 1, 2], Reason::Silence, None);
    assert_eq!(three.id(), c.quorum.id());
    s.insert(&c.quorum.encode()).unwrap();
    assert_eq!(s.insert(&three.encode()).unwrap(), Inserted::Copy);
    assert!(!resolve(&s, NOW).unwrap().disputed);
}

#[test]
fn quorum_needs_a_strict_majority() {
    let v = V::new();
    let c = chain(&v);
    let one = quorum_with(&v, &[1], Reason::Silence, None);
    let mut es = term1(&c);
    es.push(&one);
    assert_eq!(state(&v, &es).term_key, Some(keys(&v).tk1.public()));
    // reason 3 and 4 need their trigger proof
    let no_proof = quorum_with(&v, &[1, 2], Reason::HandOff, None);
    let mut s = store(&v, &term1(&c));
    assert_eq!(s.insert(&no_proof.encode()), Err(Error::Trigger));
    assert_eq!(resolve(&s, NOW).unwrap().term_key, Some(keys(&v).tk1.public()));
}

#[test]
fn hand_off_and_lost_report() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let cid = genesis(&v).0.cid();
    let m = term::hand_off_fields(&cid, 0, 1, &c.requests.id(), &k.adm[1].public(), &k.tk2.public());
    let ho = Trigger::HandOff {
        sig: k.tk1.sign("hand-off", &m),
    };
    let q = quorum_with(&v, &[1, 2], Reason::HandOff, Some(ho));
    let mut es = term1(&c);
    es.push(&q);
    assert_eq!(state(&v, &es).term_key, Some(k.tk2.public()));
    // a hand-off signed by anyone but the old term key is refused
    let bad = Trigger::HandOff {
        sig: k.tk2.sign("hand-off", &m),
    };
    let q = quorum_with(&v, &[1, 2], Reason::HandOff, Some(bad));
    let mut es = term1(&c);
    es.push(&q);
    assert_eq!(state(&v, &es).term_key, Some(k.tk1.public()));
    // lost report by the owner key
    let l = term::LostReport::sign(&k.o0, cid, 0, 1, REQ_TIME + 3600);
    let tr = Trigger::LostReport {
        signer: l.signer,
        time: l.time,
        sig: l.sig,
    };
    let q = quorum_with(&v, &[1, 2], Reason::KeeperLost, Some(tr));
    let mut es = term1(&c);
    es.push(&q);
    assert_eq!(state(&v, &es).term_key, Some(k.tk2.public()));
}

#[test]
fn rotation_voids_and_rotations_win() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let rot = Entry::parse(&hx(&v.two("owner_rotation_1")["wire"])).unwrap();
    let mut es = term1(&c);
    es.push(&c.quorum);
    es.push(&rot);
    let st = state(&v, &es);
    assert_eq!(st.owners.newest, 1);
    assert_eq!(*st.path.last().unwrap(), c.quorum.id());
    // O_0 signs a term 3 start after the void position (0, 1, 2): void
    let t3_old = owner_start_at(&v, &k.o0, 0, 3, &c.quorum, c.genesis.id(), REQ_TIME + 8 * 3600);
    let mut es2 = es.clone();
    es2.push(&t3_old);
    assert_eq!(*state(&v, &es2).path.last().unwrap(), c.quorum.id());
    // without the rotation the same start counts
    let mut es3 = term1(&c);
    es3.push(&c.quorum);
    es3.push(&t3_old);
    assert_eq!(*state(&v, &es3).path.last().unwrap(), t3_old.id());
    // O_1 starts a term at rotations 1: more rotations win whatever the term (CH-1)
    let oc = v.two("owner_chain");
    let s1 = owner::owner_seed(
        &a32(&oc["S"]),
        &hx(&oc["genesis salt"]).try_into().unwrap(),
        &a32(&oc["O_0"]),
        1,
    );
    let o1 = Keypair::from_seed(&s1);
    let r1 = owner_start_at(&v, &o1, 1, 3, &c.quorum, rot.id(), REQ_TIME + 8 * 3600);
    let mut es4 = es.clone();
    es4.push(&r1);
    let st = state(&v, &es4);
    assert_eq!(*st.path.last().unwrap(), r1.id());
    assert_eq!(st.head.pos, Pos::new(1, 3, 0));
    // pinning the genesis while rotation 1 is held is refused
    let r1_bad = owner_start_at(&v, &o1, 1, 3, &c.quorum, c.genesis.id(), REQ_TIME + 8 * 3600);
    let mut es5 = es.clone();
    es5.push(&r1_bad);
    assert_eq!(*state(&v, &es5).path.last().unwrap(), c.quorum.id());
}

#[test]
fn two_starts_at_one_term_void_both() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    // two quorum starts at term 2: candidate A on the requests entry, candidate C on a later entry
    let qc = quorum_on(
        &v,
        2,
        &c.later[0],
        &k.adm[3],
        &[(1, &k.adm[2]), (2, &k.adm[3])],
        Reason::Silence,
        None,
        REQ_TIME + 8 * 3600,
    );
    let mut es = term1(&c);
    es.push(&c.quorum);
    es.push(&qc);
    let st = state(&v, &es);
    assert!(st.disputed);
    // the common prefix of their bases: the old keeper's later entries do not come back
    assert_eq!(st.path, ids(&[&c.genesis, &c.owner_start, &c.rekey, &c.requests]));
    assert_eq!(st.evidence.len(), 1);
    assert!(Evidence::parse(&st.evidence[0]).unwrap().start_pair().is_ok());
}

/// an owner start outranks quorum starts at its term; two owner starts at one term are a dispute
#[test]
fn owner_start_outranks_quorum() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let os2 = owner_start_at(&v, &k.o0, 0, 2, &c.later[0], c.genesis.id(), REQ_TIME + 8 * 3600);
    let mut es = term1(&c);
    es.push(&c.quorum);
    es.push(&os2);
    let st = state(&v, &es);
    assert!(!st.disputed);
    assert_eq!(st.term_start, Some(os2.id()));
    assert_eq!(
        st.path,
        ids(&[
            &c.genesis,
            &c.owner_start,
            &c.rekey,
            &c.requests,
            &c.later[0],
            &os2
        ])
    );
    assert!(st.evidence.is_empty());
    // an owner start and a quorum start at one term are no fork evidence
    let mut pair = [c.quorum.encode(), os2.encode()];
    pair.sort();
    let mixed = kryfo_ktk::evidence::encode(
        kryfo_ktk::evidence::Kind::Entries,
        &genesis(&v).0.cid(),
        &pair[0],
        &pair[1],
    );
    assert_eq!(
        Evidence::parse(&mixed).unwrap().start_pair(),
        Err(Error::Evidence)
    );
    let os2b = owner_start_at(
        &v,
        &k.o0,
        0,
        2,
        &c.requests,
        c.genesis.id(),
        REQ_TIME + 8 * 3600 + 1,
    );
    es.push(&os2b);
    let st = state(&v, &es);
    assert!(st.disputed);
    assert_eq!(st.path, ids(&[&c.genesis, &c.owner_start, &c.rekey, &c.requests]));
}

#[test]
fn owner_start_term_jump_is_capped() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let far = owner_start_at(
        &v,
        &k.o0,
        0,
        1002,
        &c.requests,
        c.genesis.id(),
        REQ_TIME + 8 * 3600,
    );
    let ok = owner_start_at(
        &v,
        &k.o0,
        0,
        1001,
        &c.requests,
        c.genesis.id(),
        REQ_TIME + 8 * 3600,
    );
    let mut es = term1(&c);
    es.push(&far);
    assert_eq!(state(&v, &es).head.pos.term, 1);
    es.push(&ok);
    assert_eq!(state(&v, &es).head.pos, Pos::new(0, 1001, 0));
}

#[test]
fn entries_far_ahead_are_held() {
    let v = V::new();
    let c = chain(&v);
    let mut es = term1(&c);
    es.push(&c.quorum);
    let s = store(&v, &es);
    // the quorum start is 7 h after the requests entry; a clock 3 h behind it holds it back
    let st = resolve(&s, REQ_TIME + 4 * 3600 - 1).unwrap();
    assert_eq!(st.held_ahead, 1);
    assert_eq!(st.term_key, Some(keys(&v).tk1.public()));
    assert_eq!(resolve(&s, REQ_TIME + 4 * 3600 + 5).unwrap().head.pos.term, 2);
}

fn term1_entry(v: &V, etype: u8, seq_no: u64, prev: &Entry, body: Vec<u8>, epoch: Id) -> Entry {
    let p = Prefix {
        etype,
        flags: 0,
        cid: genesis(v).0.cid(),
        pos: Pos::new(0, 1, seq_no),
        prev: prev.id(),
        time: REQ_TIME + 100,
        epoch,
        period: 0,
        signer: keys(v).tk1.kid(),
    };
    entry::build(p, body, &keys(v).tk1, Trailer::default())
}

#[test]
fn unknown_and_refused_types() {
    let v = V::new();
    let c = chain(&v);
    let e1 = c.rekey.id();
    let unknown = term1_entry(&v, 0x09, 3, &c.requests, vec![1, 2, 3], e1);
    let st = state(&v, &[&c.genesis, &c.owner_start, &c.rekey, &c.requests, &unknown]);
    assert!(st.update_needed);
    assert_eq!(*st.path.last().unwrap(), c.requests.id());
    let skip = term1_entry(&v, 0x80, 3, &c.requests, vec![1, 2, 3], e1);
    let st = state(&v, &[&c.genesis, &c.owner_start, &c.rekey, &c.requests, &skip]);
    assert!(!st.update_needed);
    assert_eq!(*st.path.last().unwrap(), skip.id());
    let refused = term1_entry(&v, 0x0D, 3, &c.requests, vec![], e1);
    let mut s = store(&v, &[&c.genesis]);
    assert_eq!(s.insert(&refused.encode()).unwrap_err(), Error::RefusedType);
    // the epoch must be the one in force after prev
    let wrong_epoch = term1_entry(&v, 0x80, 3, &c.requests, vec![], [0u8; 32]);
    let st = state(
        &v,
        &[&c.genesis, &c.owner_start, &c.rekey, &c.requests, &wrong_epoch],
    );
    assert_eq!(*st.path.last().unwrap(), c.requests.id());
    // signed by another key: not on the chain
    let mut forged = skip.clone();
    forged.sig = keys(&v).tk2.sign("entry sig", &forged.header.encode());
    let st = state(&v, &[&c.genesis, &c.owner_start, &c.rekey, &c.requests, &forged]);
    assert_eq!(*st.path.last().unwrap(), c.requests.id());
}

#[test]
fn parser_refusals() {
    let v = V::new();
    let c = chain(&v);
    let w = c.quorum.encode();
    assert!(Entry::parse(&w).is_ok());
    let mut extra = w.clone();
    extra.push(0);
    assert_eq!(Entry::parse(&extra).unwrap_err(), Error::Trailing);
    assert_eq!(Entry::parse(&w[..w.len() - 1]).unwrap_err(), Error::Truncated);
    let mut flags = w.clone();
    flags[2] = 2;
    assert_eq!(Entry::parse(&flags).unwrap_err(), Error::Reserved);
    let mut body = w.clone();
    body[169] ^= 1;
    assert_eq!(Entry::parse(&body).unwrap_err(), Error::Body);
    let mut cap = w.clone();
    cap[133..137].copy_from_slice(&(40_000u32).to_be_bytes());
    assert_eq!(Entry::parse(&cap).unwrap_err(), Error::Cap);
    // votes out of index order
    let mut t = c.quorum.clone();
    t.trailer.votes.reverse();
    assert_eq!(Entry::parse(&t.encode()).unwrap_err(), Error::Order);
    // unknown trailer tag
    let mut u = c.owner_start.encode();
    let n = u.len();
    u[n - 2..].copy_from_slice(&[0, 3]);
    u.extend_from_slice(&[9, 0, 0]);
    assert_eq!(Entry::parse(&u).unwrap_err(), Error::Tag);
}

/// a quorum start of any term on any base, candidate and votes by device keys
#[allow(clippy::too_many_arguments)]
fn quorum_on(
    v: &V,
    term_no: u32,
    base: &Entry,
    cand: &Keypair,
    voters: &[(u8, &Keypair)],
    reason: Reason,
    trigger: Option<Trigger>,
    time: u64,
) -> Entry {
    let cid = genesis(v).0.cid();
    let tk = Keypair::from_seed(&seq(0xB7));
    let fields = term::vote_fields(&cid, 0, term_no, &cand.public(), &tk.public(), &base.id(), reason);
    let votes = voters
        .iter()
        .map(|(i, k)| (*i, Vote::sign(k, fields.clone()).sig))
        .collect();
    let ts = TermStart {
        reason,
        keeper_admin: cand.public(),
        term_key: tk.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid,
        rotations: 0,
        term: term_no,
        base: base.id(),
        time,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_quorum_start(
        &h,
        &ts,
        cand,
        Trailer {
            votes,
            trigger,
            ..Default::default()
        },
    )
}

#[test]
fn quorum_claims_only_the_next_term() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let skip = quorum_on(
        &v,
        3,
        &c.requests,
        &k.adm[1],
        &[(1, &k.adm[2]), (2, &k.adm[3])],
        Reason::Silence,
        None,
        REQ_TIME + 7 * 3600,
    );
    let mut es = term1(&c);
    es.push(&skip);
    assert_eq!(state(&v, &es).head.pos.term, 1);
}

#[test]
fn replaced_voters_lose_to_the_owner() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    // the owner starts term 3 with a new voter set on the term 2 quorum start
    let new_voters: Vec<Keypair> = (0..3)
        .map(|i| Keypair::from_seed(&seq(0xD1 + 0x10 * i)))
        .collect();
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: k.tk1.public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: c.genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: new_voters.iter().map(|x| x.public()).collect(),
        }),
    };
    let h = StartHeader {
        cid: genesis(&v).0.cid(),
        rotations: 0,
        term: 3,
        base: c.quorum.id(),
        time: REQ_TIME + 8 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    let os3 = term::build_owner_start(&h, &ts, &k.o0);
    // the old voters B and C claim term 4 on the owner's term: not in the set, refused
    let stale = quorum_on(
        &v,
        4,
        &os3,
        &k.adm[2],
        &[(0, &k.adm[2]), (1, &k.adm[3])],
        Reason::Silence,
        None,
        REQ_TIME + 9 * 3600,
    );
    // and the term right after an old base, which the owner's newer term outranks
    let old = quorum_on(
        &v,
        2,
        &c.requests,
        &k.adm[2],
        &[(0, &k.adm[1]), (2, &k.adm[3])],
        Reason::Silence,
        None,
        REQ_TIME + 9 * 3600,
    );
    let mut es = term1(&c);
    es.extend([&c.quorum, &os3, &stale, &old]);
    let st = state(&v, &es);
    assert_eq!(*st.path.last().unwrap(), os3.id());
    assert_eq!(
        st.voters,
        new_voters.iter().map(|x| x.public()).collect::<Vec<_>>()
    );
}

#[test]
fn lost_report_by_the_keepers_admin_key() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let cid = genesis(&v).0.cid();
    let l = term::LostReport::sign(&k.adm[0], cid, 0, 1, REQ_TIME + 3600);
    let tr = Trigger::LostReport {
        signer: l.signer,
        time: l.time,
        sig: l.sig,
    };
    let q = quorum_with(&v, &[1, 2], Reason::KeeperLost, Some(tr));
    let mut es = term1(&c);
    es.push(&q);
    assert_eq!(state(&v, &es).term_key, Some(k.tk2.public()));
    // a voter cannot sign it
    let l = term::LostReport::sign(&k.adm[2], cid, 0, 1, REQ_TIME + 3600);
    let tr = Trigger::LostReport {
        signer: l.signer,
        time: l.time,
        sig: l.sig,
    };
    let q = quorum_with(&v, &[1, 2], Reason::KeeperLost, Some(tr));
    let mut es = term1(&c);
    es.push(&q);
    assert_eq!(state(&v, &es).term_key, Some(k.tk1.public()));
}

#[test]
fn two_versions_of_the_newest_rotation() {
    let v = V::new();
    let c = chain(&v);
    let oc = v.two("owner_chain");
    let s1 = owner::owner_seed(
        &a32(&oc["S"]),
        &hx(&oc["genesis salt"]).try_into().unwrap(),
        &a32(&oc["O_0"]),
        1,
    );
    let o1 = Keypair::from_seed(&s1);
    let r1 = Entry::parse(&hx(&v.two("owner_rotation_1")["wire"])).unwrap();
    let mut body = owner::Rotation::parse(&r1.body).unwrap();
    body.void_term = 3;
    body.void_seq = 0;
    let r1b = owner::build_rotation(&genesis(&v).0.cid(), 1, &body, 1_795_500_100, &s1);
    let mut es = term1(&c);
    es.extend([&r1, &r1b]);
    let st = state(&v, &es);
    assert_eq!(st.owners.versions[1].len(), 2);
    // the later void position counts until a start pins one
    assert_eq!(st.owners.voids[1], Some(Pos::new(0, 3, 0)));
    let pin = owner_start_at(&v, &o1, 1, 3, &c.requests, r1.id(), REQ_TIME + 8 * 3600);
    es.push(&pin);
    let st = state(&v, &es);
    assert_eq!(st.owners.voids[1], Some(Pos::new(0, 1, 2)));
    assert_eq!(*st.path.last().unwrap(), pin.id());
    // a copy of a rotation with a bad signature is refused at insert
    let mut junk = r1b.clone();
    junk.sig = c.owner_start.sig;
    let mut s = store(&v, &[&c.genesis]);
    assert_eq!(s.insert(&junk.encode()).unwrap_err(), Error::Signature);
}

#[test]
fn history_off_periods() {
    let v = V::new();
    let k = keys(&v);
    let g =
        owner::Genesis::parse(&hx(&v.three("V28_missed_epoch_list")["history-off genesis body"])).unwrap();
    let ge = owner::build_genesis(&g, &k.o0);
    let cid = g.cid();
    let t0 = T1_TIME;
    let mut ts = owner_start_fields(&v);
    ts.owner.as_mut().unwrap().pinned_rotation = ge.id();
    let h = StartHeader {
        cid,
        rotations: 0,
        term: 1,
        base: ge.id(),
        time: t0,
        epoch: [0u8; 32],
        period: (t0 / 900) as u32,
    };
    let os = term::build_owner_start(&h, &ts, &k.o0);
    let at = |s: u64, prev: &Entry, time: u64, period: u32| {
        let p = Prefix {
            etype: 0x80,
            flags: 0,
            cid,
            pos: Pos::new(0, 1, s),
            prev: prev.id(),
            time,
            epoch: [0u8; 32],
            period,
            signer: k.tk1.kid(),
        };
        entry::build(p, vec![s as u8], &k.tk1, Trailer::default())
    };
    let good = at(1, &os, t0 + 1800, ((t0 + 1800) / 900) as u32);
    let wrong = at(1, &os, t0 + 1800, ((t0 + 1800) / 900) as u32 + 1);
    let back = at(2, &good, t0 + 1800, ((t0 + 1800) / 900) as u32);
    let mut s = Store::new(cid);
    for e in [&ge, &os, &good, &back] {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(
        resolve(&s, NOW).unwrap().path,
        vec![ge.id(), os.id(), good.id(), back.id()]
    );
    let mut s = Store::new(cid);
    for e in [&ge, &os, &wrong] {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(resolve(&s, NOW).unwrap().path, vec![ge.id(), os.id()]);
    // a period below the one before is refused
    let late = at(1, &os, t0 + 3600, ((t0 + 3600) / 900) as u32);
    // across a start too, so a signer whose clock is behind stamps the start forward to the base's period
    let slow = t0 + 60;
    let behind = StartHeader {
        term: 2,
        base: late.id(),
        time: slow,
        period: (slow / 900) as u32,
        ..h
    };
    let refused = term::build_owner_start(&behind, &ts, &k.o0);
    let time = g.start_time(slow, late.header.prefix.period);
    assert_eq!(time, 900 * late.header.prefix.period as u64);
    let stamped = StartHeader {
        term: 2,
        base: late.id(),
        time,
        period: g.period_of(time),
        ..h
    };
    let taken = term::build_owner_start(&stamped, &ts, &k.o0);
    for (start, ok) in [(&refused, false), (&taken, true)] {
        let mut s = Store::new(cid);
        for e in [&ge, &os, &late, start] {
            s.insert(&e.encode()).unwrap();
        }
        assert_eq!(resolve(&s, NOW).unwrap().term_start == Some(start.id()), ok);
    }
    // the new keeper, its clock still behind, stamps its later entries in the term forward the same way
    let after = |time: u64| {
        let p = Prefix {
            etype: 0x80,
            flags: 0,
            cid,
            pos: Pos::new(0, 2, 1),
            prev: taken.id(),
            time,
            epoch: [0u8; 32],
            period: g.period_of(time),
            signer: k.tk1.kid(),
        };
        entry::build(p, vec![9], &k.tk1, Trailer::default())
    };
    let next = after(g.start_time(slow + 60, taken.header.prefix.period));
    assert_eq!(next.header.prefix.period, taken.header.prefix.period);
    for (e, ok) in [(&after(slow + 60), false), (&next, true)] {
        let mut s = Store::new(cid);
        for x in [&ge, &os, &late, &taken, e] {
            s.insert(&x.encode()).unwrap();
        }
        assert_eq!(resolve(&s, NOW).unwrap().path.last() == Some(&e.id()), ok);
    }
    assert_eq!(g.start_time(t0 + 7200, late.header.prefix.period), t0 + 7200);
    let early = at(2, &late, t0, (t0 / 900) as u32);
    let mut s = Store::new(cid);
    for e in [&ge, &os, &late, &early] {
        s.insert(&e.encode()).unwrap();
    }
    assert_eq!(resolve(&s, NOW).unwrap().path, vec![ge.id(), os.id(), late.id()]);
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for i in 0..=p.len() {
            let mut q = p.clone();
            q.insert(i, n - 1);
            out.push(q);
        }
    }
    out
}

#[test]
fn every_order_of_a_small_fork_set() {
    let v = V::new();
    let c = chain(&v);
    let es = [
        &c.genesis,
        &c.owner_start,
        &c.rekey,
        &c.requests,
        &c.requests_b,
        &c.quorum,
    ];
    let want = state(&v, &es).path;
    assert_eq!(*want.last().unwrap(), c.quorum.id());
    let perms = permutations(es.len());
    assert_eq!(perms.len(), 720);
    for (n, p) in perms.iter().enumerate() {
        let o: Vec<&Entry> = p.iter().map(|&i| es[i]).collect();
        assert_eq!(resolve(&store(&v, &o), NOW).unwrap().path, want);
        if n % 12 != 0 {
            continue;
        }
        assert_eq!(state(&v, &o).path, want);
        // and with a compact after every insert
        let mut s = Store::new(genesis(&v).0.cid());
        for e in &o {
            s.insert(&e.encode()).unwrap();
            if let Some(st) = resolve(&s, NOW) {
                s.compact(&st);
            }
        }
        assert_eq!(resolve(&s, NOW).unwrap().path, want);
    }
}

/// section 12 kind 1 at seq 0 is read at the newest count held: after a rotation, two quorum starts at an
/// older count can both be valid with no voter in both trailers (the dead-term test of Amendment 22 no longer
/// applies there), so the pair blames nobody. They still stall the device (neither counts) until the start at
/// the new count outranks both, but they are no evidence (the model's [17] trace after a rotation)
#[test]
fn quorum_starts_below_the_newest_count_are_no_evidence() {
    let v = V::new();
    let k = keys(&v);
    let c = chain(&v);
    let d = Keypair::from_seed(&seq(0xD7));
    // O_0 starts term 2 naming the voter set {D}: it outranks the term 2 quorum start
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&seq(0xC1)).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: c.genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![d.public()],
        }),
    };
    let h = StartHeader {
        cid: genesis(&v).0.cid(),
        rotations: 0,
        term: 2,
        base: c.requests.id(),
        time: REQ_TIME + 7 * 3600,
        epoch: c.rekey.id(),
        period: 0,
    };
    let o2 = term::build_owner_start(&h, &ts, &k.o0);
    // B and C take over term 3 on the quorum start; D alone takes term 3 on the owner start
    let q3b = quorum_on(
        &v,
        3,
        &c.quorum,
        &k.adm[2],
        &[(1, &k.adm[2]), (2, &k.adm[3])],
        Reason::Silence,
        None,
        REQ_TIME + 9 * 3600,
    );
    let q3d = quorum_on(
        &v,
        3,
        &o2,
        &d,
        &[(0, &d)],
        Reason::Silence,
        None,
        REQ_TIME + 9 * 3600,
    );
    let mut es = term1(&c);
    es.extend([&c.quorum, &o2, &q3b, &q3d]);
    // count 0 is the newest: the quorum start's term is dead, D's start counts
    let st = state(&v, &es);
    assert!(!st.disputed);
    assert_eq!(*st.path.last().unwrap(), q3d.id());
    assert!(st.evidence.is_empty());
    // rotation 1 with its void position above both owner starts: count 0 is no longer the newest
    let r1 = Entry::parse(&hx(&v.two("owner_rotation_1")["wire"])).unwrap();
    let mut body = owner::Rotation::parse(&r1.body).unwrap();
    body.void_term = 3;
    body.void_seq = 1;
    let oc = v.two("owner_chain");
    let s1 = owner::owner_seed(
        &a32(&oc["S"]),
        &hx(&oc["genesis salt"]).try_into().unwrap(),
        &a32(&oc["O_0"]),
        1,
    );
    let rot = owner::build_rotation(&genesis(&v).0.cid(), 1, &body, 1_795_500_100, &s1);
    es.push(&rot);
    let st = state(&v, &es);
    assert_eq!(st.owners.newest, 1);
    // both valid at (0, 3), no voter in both: the device waits, and holds no evidence
    assert!(st.disputed);
    assert_eq!(st.dispute.len(), 2);
    assert!(st.dispute.contains(&q3b.id()) && st.dispute.contains(&q3d.id()));
    assert!(st.evidence.is_empty());
    // the start at the new count outranks both
    let o1 = Keypair::from_seed(&s1);
    let n1 = owner_start_at(&v, &o1, 1, 3, &c.requests, rot.id(), REQ_TIME + 10 * 3600);
    es.push(&n1);
    let st = state(&v, &es);
    assert!(!st.disputed);
    assert_eq!(*st.path.last().unwrap(), n1.id());
    assert!(st.evidence.is_empty());
}
