//! is an entry on the resolved chain (State::on_chain), the door's take again after a void (FK-5, Amendment
//! 43) and the rollover's live-key check (10.3)
mod common;

use common::fixture::*;
use common::*;
use kryfo_ktk::Error;
use kryfo_ktk::bans::{self, Bans, LeafOut};
use kryfo_ktk::door::{self, Rollover, take_again};
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer};
use kryfo_ktk::fork::{OnChain, State, Store, resolve};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart, Vote};
use kryfo_ktk::types::{Head, Id, Pos};
use zeroize::Zeroizing;

const NOW: u64 = 1_796_000_000;

fn store(v: &V, es: &[&Entry]) -> Store {
    let mut s = Store::new(genesis(v).0.cid());
    for e in es {
        s.insert(&e.encode()).unwrap();
    }
    s
}

/// resolved, compacted, and resolved again from the blob, as the app holds it
fn state(v: &V, es: &[&Entry]) -> State {
    let mut s = store(v, es);
    let st = resolve(&s, NOW).unwrap();
    s.compact(&st);
    resolve(&Store::from_bytes(&s.to_bytes(), s.cid()).unwrap(), NOW).unwrap()
}

fn term1(c: &Chain) -> Vec<&Entry> {
    let mut v = vec![&c.genesis, &c.owner_start, &c.rekey, &c.requests];
    v.extend(c.later.iter());
    v
}

fn at(e: &Entry) -> Head {
    Head {
        pos: e.pos(),
        id: e.id(),
    }
}

fn on(st: &State, e: &Entry) -> OnChain {
    st.on_chain(e.pos(), &e.id()).unwrap()
}

fn owner_start_at(v: &V, term_no: u32, base: &Entry, time: u64) -> Entry {
    let k = keys(v);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: Keypair::from_seed(&seq(0xC1)).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: genesis(v).1.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let h = StartHeader {
        cid: genesis(v).0.cid(),
        rotations: 0,
        term: term_no,
        base: base.id(),
        time,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_owner_start(&h, &ts, &k.o0)
}

/// a quorum start for term 2 on `base`, candidate C, votes by A and C (as chain.rs's two_starts test)
fn quorum_on(v: &V, base: &Entry) -> Entry {
    let k = keys(v);
    let cid = genesis(v).0.cid();
    let tk = Keypair::from_seed(&seq(0xB7));
    let cand = &k.adm[3];
    let fields = term::vote_fields(
        &cid,
        0,
        2,
        &cand.public(),
        &tk.public(),
        &base.id(),
        Reason::Silence,
    );
    let votes = [(1u8, &k.adm[2]), (2, &k.adm[3])]
        .iter()
        .map(|(i, kp)| (*i, Vote::sign(kp, fields.clone()).sig))
        .collect();
    let ts = TermStart {
        reason: Reason::Silence,
        keeper_admin: cand.public(),
        term_key: tk.public(),
        relay_write_key: seq(0xE0),
        owner: None,
    };
    let h = StartHeader {
        cid,
        rotations: 0,
        term: 2,
        base: base.id(),
        time: REQ_TIME + 8 * 3600,
        epoch: chain(v).rekey.id(),
        period: 0,
    };
    term::build_quorum_start(
        &h,
        &ts,
        cand,
        Trailer {
            votes,
            ..Default::default()
        },
    )
}

/// the next entry of the term 2 quorum start of the fixture, signed by term key 2 (a skippable type)
fn term2_entry(v: &V, prev: &Entry) -> Entry {
    let k = keys(v);
    let p = Prefix {
        etype: 0x80,
        flags: 0,
        cid: genesis(v).0.cid(),
        pos: Pos::new(0, 2, 1),
        prev: prev.id(),
        time: REQ_TIME + 7 * 3600 + 100,
        epoch: chain(v).rekey.id(),
        period: 0,
        signer: k.tk2.kid(),
    };
    entry::build(p, vec![1, 2, 3], &k.tk2, Trailer::default())
}

#[test]
fn on_the_chain_settled_and_above_the_head() {
    let v = V::new();
    let c = chain(&v);
    let st = state(&v, &term1(&c));
    assert_eq!(on(&st, &c.genesis), OnChain::Settled);
    for e in term1(&c).iter().skip(1) {
        assert_eq!(on(&st, e), OnChain::On);
    }
    // above the head, or a term not started: nothing proven
    let above = term2_entry(&v, &c.quorum);
    assert_eq!(on(&st, &above), OnChain::Unresolved);
    assert_eq!(st.on_chain(Pos::new(0, 1, 8), &[9; 32]), Ok(OnChain::Unresolved));
    // a held id asked at another position is the caller's mistake
    assert_eq!(
        st.on_chain(Pos::new(0, 1, 9), &c.later[0].id()),
        Err(Error::Value)
    );
}

/// the gap the settled line leaves: the new term's base sits above the entry in its own term, on another
/// branch. read from the settled line alone the entry looks safe; the path proves it off
#[test]
fn a_base_above_the_entry_on_another_branch_is_off() {
    let v = V::new();
    let c = chain(&v);
    // requests_b is the other entry at (0, 1, 2); quorum C rests on later[0] at (0, 1, 3) above it, on the
    // branch of requests
    let qc = quorum_on(&v, &c.later[0]);
    let mut es = vec![&c.genesis, &c.owner_start, &c.rekey, &c.requests, &c.later[0]];
    es.extend([&c.requests_b, &qc]);
    let st = state(&v, &es);
    assert_eq!(*st.path.last().unwrap(), qc.id());
    let settled = st.settled.unwrap();
    assert_eq!(settled.id, c.later[0].id());
    assert!(c.requests_b.pos() < settled.pos, "below the settled line");
    assert_eq!(on(&st, &c.requests_b), OnChain::Off);
    // and the other way: the entry that is on the chain at that position is not read as off
    assert_eq!(on(&st, &c.requests), OnChain::Settled);
    assert_eq!(on(&st, &c.later[0]), OnChain::Settled);
    // the same position under an id the store never held: off as well
    assert_eq!(st.on_chain(c.requests_b.pos(), &[0x77; 32]), Ok(OnChain::Off));
}

#[test]
fn a_later_term_voids_what_its_base_left_out() {
    let v = V::new();
    let c = chain(&v);
    let mut es = term1(&c);
    es.push(&c.quorum);
    let st = state(&v, &es);
    assert_eq!(on(&st, &c.requests), OnChain::Settled);
    for e in &c.later {
        assert_eq!(on(&st, e), OnChain::Off, "voided by the term 2 start");
    }
    assert_eq!(on(&st, &c.quorum), OnChain::On);
}

/// nothing is proven off while the newest term is disputed or before a fork
#[test]
fn disputes_and_forks_prove_nothing() {
    let v = V::new();
    let c = chain(&v);
    let qc = quorum_on(&v, &c.later[0]);
    let mut es = term1(&c);
    es.extend([&c.quorum, &qc, &c.requests_b]);
    let st = state(&v, &es);
    assert!(st.disputed);
    assert_eq!(on(&st, &c.requests), OnChain::On, "the common prefix stands");
    assert_eq!(on(&st, &c.requests_b), OnChain::Unresolved);
    assert_eq!(on(&st, &c.later[1]), OnChain::Unresolved);
    // two entries at (0, 1, 2) by term key 1: the path stops before them, neither is off
    let mut es = term1(&c);
    es.push(&c.requests_b);
    let st = state(&v, &es);
    assert_eq!(st.fork_at, Some(2));
    assert_eq!(on(&st, &c.requests), OnChain::Unresolved);
    assert_eq!(on(&st, &c.requests_b), OnChain::Unresolved);
    assert_eq!(on(&st, &c.rekey), OnChain::On);
}

fn rollover(old: &Keypair, new: &Keypair) -> Rollover {
    let r = door::Request::Rollover(
        Rollover {
            cid: genesis(&V::new()).0.cid(),
            old_mc: [0; 32],
            rk: [0; 32],
            new_mc: [0; 32],
            new_rollover_commitment: [7; 32],
            new_mention_commitment: [8; 32],
            xwing_public: kryfo_ktk::xwing::public_key(&[3; 32]).unwrap(),
            reply_secret: Zeroizing::new([10; 32]),
            last_head: Head {
                pos: Pos::new(0, 1, 5),
                id: [11; 32],
            },
            time: 1_790_000_100,
            nonce: [4; 16],
            sigs: [[0; 64]; 3],
        }
        .sign(old, &Keypair::from_seed(&[0x52; 32]), new),
    );
    let door::Request::Rollover(r) = r else {
        unreachable!()
    };
    r
}

/// the door's row for one rollover hash across two voids: a plain replay is dropped, each void lets the same
/// bytes in once, and the row's applying entry moves with every take
#[test]
fn the_same_rollover_once_per_void() {
    let v = V::new();
    let c = chain(&v);
    // the keeper took the rollover in term 1: its continuity entry is later[2] (V30)
    let a = at(&c.later[2]);
    let mut es = term1(&c);
    let st = state(&v, &es);
    assert!(!take_again(Some(&st), Some(a)).unwrap(), "plain replay");
    assert!(!take_again(None, Some(a)).unwrap(), "no state");
    // the first void: term 2 rests on the requests entry, below the continuity entry
    es.push(&c.quorum);
    let st = state(&v, &es);
    assert!(take_again(Some(&st), Some(a)).unwrap(), "voided: taken again");
    // taken: until the new applying entry is stored the row holds none, and a replay is dropped
    assert!(!take_again(Some(&st), None).unwrap());
    // the new keeper applies it again in term 2; the row now holds that entry
    let b_entry = term2_entry(&v, &c.quorum);
    es.push(&b_entry);
    let st = state(&v, &es);
    assert_eq!(on(&st, &b_entry), OnChain::On);
    let b = at(&b_entry);
    assert!(!take_again(Some(&st), Some(b)).unwrap(), "replay after the take");
    // a row left on the old entry would take it again on every replay: the row must move to b
    assert!(take_again(Some(&st), Some(a)).unwrap());
    // the second void: the owner starts term 3 on the quorum start, below b
    let s3 = owner_start_at(&v, 3, &c.quorum, REQ_TIME + 9 * 3600);
    es.push(&s3);
    let st = state(&v, &es);
    assert_eq!(on(&st, &b_entry), OnChain::Off);
    assert!(
        take_again(Some(&st), Some(b)).unwrap(),
        "voided again: taken once more"
    );
}

/// the old answer back on the chain and the new one voided: the hash is taken again, and the live-key check
/// refuses it, because the line's live key on the chain is the new key again
#[test]
fn an_old_answer_back_on_the_chain_is_refused_by_the_live_check() {
    let v = V::new();
    let c = chain(&v);
    let a = at(&c.later[2]);
    let b_entry = term2_entry(&v, &c.quorum);
    // term 3 by the owner rests on later[4]: term 1's branch with a is back, term 2 with b is gone
    let s3 = owner_start_at(&v, 3, &c.later[4], REQ_TIME + 9 * 3600);
    let mut es = term1(&c);
    es.extend([&c.quorum, &b_entry, &s3]);
    let st = state(&v, &es);
    assert_eq!(on(&st, &c.later[2]), OnChain::Settled);
    assert_eq!(on(&st, &b_entry), OnChain::Off);
    assert!(take_again(Some(&st), Some(at(&b_entry))).unwrap());
    assert!(!take_again(Some(&st), Some(a)).unwrap());
    let (head, old, new) = (
        Keypair::from_seed(&[0x50; 32]),
        Keypair::from_seed(&[0x51; 32]),
        Keypair::from_seed(&[0x53; 32]),
    );
    let r = rollover(&old, &new);
    let none = Bans::default();
    // the rollover a carries is applied: the line's live key is the new one
    let check =
        |live: &Keypair| bans::rollover_check(&r, &none, &head.public(), &live.public(), LeafOut::Member);
    assert_eq!(check(&new), Err(Error::Value));
    assert_eq!(check(&old), Ok(()));
}

/// the leaf codes and the removed set (9.2 kind 4, Amendment 43)
#[test]
fn only_removals_and_bans_count_as_removed() {
    assert!(!LeafOut::Member.in_removed_set());
    assert!(LeafOut::Removed.in_removed_set());
    assert!(LeafOut::Banned.in_removed_set());
    assert!(!LeafOut::RolledVoid.in_removed_set());
    for c in 0..4 {
        assert_eq!(LeafOut::from_code(c).unwrap() as u32, c);
    }
    assert_eq!(LeafOut::from_code(4), Err(Error::Value));
    let _: Id = [0; 32];
}

/// an entry under a quorum start an owner start outranks at the same term sits above the new head until the
/// new term writes past its seq; it is off at once, through its own term start
#[test]
fn an_entry_under_an_outranked_start_is_off_at_once() {
    let v = V::new();
    let c = chain(&v);
    let b = term2_entry(&v, &c.quorum);
    let os2 = owner_start_at(&v, 2, &c.requests, REQ_TIME + 9 * 3600);
    let mut es = term1(&c);
    es.extend([&c.quorum, &b]);
    let st = state(&v, &es);
    assert_eq!(on(&st, &b), OnChain::On);
    es.push(&os2);
    let st = state(&v, &es);
    assert_eq!(*st.path.last().unwrap(), os2.id());
    assert!(b.pos() > st.head.pos);
    assert_eq!(on(&st, &c.quorum), OnChain::Off);
    assert_eq!(on(&st, &b), OnChain::Off);
    assert!(take_again(Some(&st), Some(at(&b))).unwrap());
    // an id the state does not hold above the head proves nothing
    assert_eq!(st.on_chain(b.pos(), &[0x66; 32]), Ok(OnChain::Unresolved));
}
