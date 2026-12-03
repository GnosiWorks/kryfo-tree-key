//! stage 1 on the core: the stand-in's scenario set and seed scan run on `kryfo_ktk` through the
//! adapter, plus the lost report proof the adapter attaches.

mod scenarios;

use kryfo_ktk::entry::{Entry, Trigger};
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::term::LostReport;
use kryfo_ktk_sim::chain::{Chain, Id, Proposal, Reason};
use kryfo_ktk_sim::real::{Pair, Real};

/// seeds per test run on the core (about 6 s a seed in release); the ignored `scan` runs more
const SEEDS: u64 = 48;
/// seeds per fixed scenario, `KTK_RUNS` for more
fn runs() -> u64 {
    std::env::var("KTK_RUNS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(4)
}

/// one seed on the core next to the stand-in: an invariant failure on the core, or the first state
/// where the two differ
fn paired(seed: u64) -> scenarios::Outcome {
    let p = Pair::new();
    let diffs = p.diffs.clone();
    let (fail, flags) = scenarios::outcome(seed, p);
    let d = diffs.borrow();
    let diff = d
        .first()
        .map(|x| format!("{} states differ from the stand-in, first: {x}", d.len()));
    (fail.or(diff), flags)
}

#[test]
fn replay_is_byte_identical() {
    scenarios::replay_is_byte_identical(Real::new);
}

#[test]
fn core_clean_next_to_the_stand_in() {
    let (bad, flags) = scenarios::scan(paired, (0, SEEDS));
    assert!(bad.is_empty(), "{} failing seeds:\n{}", bad.len(), bad.join("\n"));
    scenarios::assert_faults_seen(&flags);
}

#[test]
fn takeover_after_keeper_loss() {
    scenarios::takeover_after_keeper_loss(Real::new, runs());
}

#[test]
fn stolen_keeper_is_fenced_after_the_lost_report() {
    scenarios::stolen_keeper_is_fenced_after_the_lost_report(Real::new, runs());
}

#[test]
fn false_takeover_heals() {
    scenarios::false_takeover_heals(Real::new, runs());
}

#[test]
fn partition_alone_is_no_silence() {
    scenarios::partition_alone_is_no_silence(Real::new, runs());
}

#[test]
fn relays_withholding_heartbeats_never_start_a_vote() {
    scenarios::relays_withholding_heartbeats_never_start_a_vote(Real::new, runs());
}

/// longer runs: `KTK_SEEDS=0..2000 cargo test --release --test real -- --ignored scan`
#[test]
#[ignore]
fn scan() {
    let (bad, _) = scenarios::scan(paired, scenarios::seeds("0..500"));
    assert!(bad.is_empty(), "{} failing seeds:\n{}", bad.len(), bad.join("\n"));
}

const T: u64 = 1_800_000_000;

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

/// genesis, a term 1 owner start (keeper 1, voters 2 to 4) and two entries
struct Small {
    c: Real,
    wires: Vec<Vec<u8>>,
    start: Id,
    head: Id,
}

fn small() -> Small {
    let mut c = Real::new();
    for a in 1..=4 {
        c.admin_key(a, seed(a));
    }
    let g = c.genesis(seed(9), T);
    let gid = c.id(&g);
    let s = c.owner_start(1, &gid, 1, &[2, 3, 4], seed(10), T);
    let start = c.id(&s);
    let e1 = c.entry(&start, 1, &start, T + 60, [1; 16]);
    let id1 = c.id(&e1);
    let e2 = c.entry(&start, 2, &id1, T + 120, [2; 16]);
    let head = c.id(&e2);
    Small {
        c,
        wires: vec![g, s, e1, e2],
        start,
        head,
    }
}

fn lost(base: Id) -> Proposal {
    Proposal {
        candidate: 2,
        term: 2,
        base,
        reason: Reason::Lost,
        term_key: seed(11),
    }
}

fn state_with(s: &Small, extra: &[u8]) -> Option<Id> {
    let mut held: Vec<&[u8]> = s.wires.iter().map(|w| w.as_slice()).collect();
    held.push(extra);
    s.c.resolve(&held, T + 3600).and_then(|v| v.term_start)
}

fn quorum(s: &mut Small, p: &Proposal) -> Vec<u8> {
    let votes: Vec<(u8, Vec<u8>)> = [2u8, 3].iter().map(|a| (*a, s.c.vote(*a, p))).collect();
    s.c.quorum_start(p, &votes, T + 3600)
}

fn with_trigger(wire: &[u8], t: Option<Trigger>) -> Vec<u8> {
    let mut e = Entry::parse(wire).unwrap();
    e.trailer.trigger = t;
    e.encode()
}

#[test]
fn lost_report_proof_makes_the_reason_3_start() {
    let mut s = small();
    let p = lost(s.head);
    let w = quorum(&mut s, &p);
    let id = s.c.id(&w);
    assert_eq!(
        state_with(&s, &w),
        Some(id),
        "the start with the owner's report counts"
    );

    // the trailer value is bytes 39 to 118 of the owner's standalone report (6.6)
    let e = Entry::parse(&w).unwrap();
    let cid = e.header.prefix.cid;
    let report = LostReport::sign(&Keypair::from_seed(&seed(9)), cid, 0, 1, T + 3600);
    let t = e.trailer.encode();
    assert_eq!(&t[t.len() - 84..t.len() - 80], &[3, 0, 81, 2]);
    assert_eq!(&t[t.len() - 80..], &report.encode()[39..119]);

    // the same start without the proof is refused at insert, so it is not held; or with a proof the
    // owner did not sign for the base's term
    let bare = with_trigger(&w, None);
    assert_eq!(
        Store::new(cid).insert(&bare),
        Err(kryfo_ktk::error::Error::Trigger)
    );
    assert_eq!(state_with(&s, &bare), Some(s.start));
    let stranger = Keypair::from_seed(&seed(3));
    for l in [
        LostReport::sign(&stranger, cid, 0, 1, T),
        LostReport::sign(&Keypair::from_seed(&seed(9)), cid, 0, 2, T),
    ] {
        let t = Trigger::LostReport {
            signer: l.signer,
            time: l.time,
            sig: l.sig,
        };
        assert_eq!(state_with(&s, &with_trigger(&w, Some(t))), Some(s.start));
    }
    // the keeper's own admin key may report its keeper lost (SPEC 6.6)
    let l = LostReport::sign(&Keypair::from_seed(&seed(1)), cid, 0, 1, T);
    let t = Trigger::LostReport {
        signer: l.signer,
        time: l.time,
        sig: l.sig,
    };
    assert_eq!(state_with(&s, &with_trigger(&w, Some(t))), Some(id));
}

#[test]
fn silence_start_carries_no_proof() {
    let mut s = small();
    let mut p = lost(s.head);
    p.reason = Reason::Silence;
    let w = quorum(&mut s, &p);
    assert!(Entry::parse(&w).unwrap().trailer.trigger.is_none());
    assert_eq!(state_with(&s, &w), Some(s.c.id(&w)));
}

fn store_of(s: &Small, wires: &[&[u8]]) -> Store {
    let cid = Entry::parse(&s.wires[1]).unwrap().header.prefix.cid;
    let mut st = Store::new(cid);
    for w in wires {
        // a fixed core may refuse the junk copies at insert; only the state counts
        let _ = st.insert(w);
    }
    st
}

/// a relay adds a trailer to a held plain entry: the id and the signature still match, and the state
/// must not depend on which copy came first (FK-2)
#[test]
fn trailer_on_a_plain_entry_copy_must_not_decide() {
    let s = small();
    let mut e = Entry::parse(&s.wires[3]).unwrap();
    e.trailer.cosig = Some(([7; 8], [7; 64]));
    let junk = e.encode();
    let w: Vec<&[u8]> = s.wires.iter().map(|x| x.as_slice()).collect();
    let honest_first = store_of(&s, &[w[0], w[1], w[2], w[3], &junk]);
    let junk_first = store_of(&s, &[w[0], w[1], w[2], &junk, w[3]]);
    let a = resolve(&honest_first, T + 3600).unwrap();
    let b = resolve(&junk_first, T + 3600).unwrap();
    assert_eq!(a.path.last(), Some(&s.head));
    assert_eq!(b.path, a.path, "arrival order of two copies changed the state");
}

/// four copies of a quorum start with votes nobody signed fill the copy slots: the real copy is only a
/// fetch hint on a plain insert (never a refusal for good), and a client that checks it against its last
/// state, or compacts first, keeps it
#[test]
fn junk_vote_copies_must_not_lock_out_the_real_start() {
    let mut s = small();
    let p = lost(s.head);
    let w = quorum(&mut s, &p);
    let mut held: Vec<Vec<u8>> = s.wires.clone();
    for n in 0..4u8 {
        let mut e = Entry::parse(&w).unwrap();
        e.trailer.votes = vec![(0, [n; 64]), (1, [n; 64])];
        held.push(e.encode());
    }
    let refs: Vec<&[u8]> = held.iter().map(|x| x.as_slice()).collect();
    let mut st = store_of(&s, &refs);
    assert_eq!(
        st.insert(&w),
        Err(kryfo_ktk::error::Error::NotHeld),
        "a full slot is a fetch hint"
    );
    let last = resolve(&st, T + 3600).unwrap();
    let mut compacted = st.clone();
    assert!(
        st.insert_checked(&w, &last).is_ok(),
        "the validly voted copy was refused"
    );
    assert_eq!(resolve(&st, T + 3600).unwrap().term_start, Some(s.c.id(&w)));
    compacted.compact(&last);
    assert!(
        compacted.insert(&w).is_ok(),
        "compact left the junk copies in the slot"
    );
    assert_eq!(
        resolve(&compacted, T + 3600).unwrap().term_start,
        Some(s.c.id(&w))
    );
}
