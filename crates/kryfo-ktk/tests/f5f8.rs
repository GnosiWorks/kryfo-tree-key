//! the chain model's round 2 (Amendments 41 to 44), each on the model's minimal trace: the repair's
//! period, a lifted ban as a pending removal, a voided rollover sent again, and a newcomer banned in its own
//! voided branch at the door

use kryfo_ktk::Error;
use kryfo_ktk::bans::{self, Bans, KIND_BAN, KIND_FROZEN};
use kryfo_ktk::caps::CLOCK_AHEAD;
use kryfo_ktk::door::{self, JoinRequest, Rollover};
use kryfo_ktk::epoch::Key;
use kryfo_ktk::keeper::{self, Tick};
use kryfo_ktk::label::h;
use kryfo_ktk::request::{Action, Request};
use kryfo_ktk::sets::{SetKind, set_root};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::tree::{History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput};
use kryfo_ktk::types::{Head, Pos};
use kryfo_ktk::xwing;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const CID: [u8; 32] = [9u8; 32];
const P: u16 = 300;

fn key(i: u64) -> Key {
    h(&[b"f5f8", &i.to_be_bytes()])
}

fn keys(from: u64, n: usize) -> Vec<Key> {
    (0..n as u64).map(|i| key(from + i)).collect()
}

fn input(i: u64, prev: [u8; 32], period: u32) -> RekeyInput<'static> {
    RekeyInput {
        salt: key(i)[..16].try_into().unwrap(),
        prev,
        period,
        back: None,
    }
}

fn kp(name: &str) -> Keypair {
    Keypair::from_seed(&h(&[b"f5f8 key", name.as_bytes()]))
}

/// base members 0 to 2 at period 0, history off, private, depth 2
fn base() -> (KeeperTree, BTreeMap<u32, MemberPath>) {
    let leaves = [0u32, 1, 2];
    let (k, r0) = KeeperTree::first_keying(
        CID,
        Mode::Private,
        History::Off,
        2,
        &leaves,
        &keys(100, 7),
        &input(1, key(900), 0),
    )
    .unwrap();
    let held = leaves
        .iter()
        .map(|&j| {
            let m = MemberPath::from_first_keying(
                CID,
                History::Off,
                &r0.reference(),
                j,
                &k.leaf_key(j).unwrap(),
                &r0.wraps,
            )
            .unwrap();
            (j, m)
        })
        .collect();
    (k, held)
}

/// a voided path rekey on the base that removes these leaves at this period
fn voided_removal(base: &KeeperTree, leaves: &[u32], period: u32, i: u64) -> (KeeperTree, Rekey) {
    let mut k = base.clone();
    let n = k.remove_nodes(leaves).unwrap().len();
    let r = k
        .remove(leaves, &keys(200 + 50 * i, n), &input(10 + i, key(901), period))
        .unwrap();
    (k, r)
}

fn repair(base: &KeeperTree, states: &[&KeeperTree], removed: &[u32], period: u32) -> Result<Rekey, Error> {
    let mut k = base.clone();
    let n = k.repair_nodes(states, removed, &[], period)?.len();
    k.repair(
        states,
        removed,
        &[],
        &keys(600, n),
        &input(30, key(901), period),
        &[],
    )
}

fn opens(m: &MemberPath, r: &Rekey) -> bool {
    m.apply_repair(&r.reference(), &r.repair_wraps)
        .is_ok_and(|x| x.root() == &*r.root)
}

/// a voided rekey at period 1 from a keeper whose clock ran ahead within D, applied
/// by members 1 and 2; the new keeper's clock is in period 0. stamped as 5.6 stamps its entries (the start's
/// period 0) the repair is refused, and below members 1 and 2 forever; stamped at the voided period they open it
#[test]
fn f5_the_repair_is_stamped_at_the_voided_rekeys_period() {
    let (base, held) = base();
    let (ka, ra) = voided_removal(&base, &[0], 1, 0);
    let at1: BTreeMap<u32, MemberPath> = [1, 2]
        .iter()
        .map(|j| (*j, held[j].apply(&ra.reference(), &ra.wraps).unwrap()))
        .collect();
    let now = 100;
    // the old stamp: the keeper loop's period, the clock forward to the start's period
    let tick = Tick {
        now,
        p: P,
        in_force: true,
        start_period: 0,
        ..Tick::default()
    };
    let old = keeper::plan(0, false, &tick).period;
    assert_eq!(old, 0);
    assert_eq!(repair(&base, &[&ka], &[0], old).err(), Some(Error::Period));

    // a second branch whose first rekey is more than D ahead: no member applied it or what follows it
    let (kf, _) = voided_removal(&base, &[2], 40, 1);
    let far = now + CLOCK_AHEAD + 1;
    let st = keeper::repair_stamp(now, P, 0, &[vec![(350, 1)], vec![(far, 40), (now, 2)]]);
    assert_eq!(st.period, 1);
    assert_eq!(st.time, 300);
    assert_eq!(st.kept, [1, 0]);
    // the far state left out: planned from it, the repair would wait until period 40
    assert_eq!(
        repair(&base, &[&ka, &kf], &[0], st.period).err(),
        Some(Error::Period)
    );
    // kept cuts only the states: a newcomer of the dropped branch (leaf 3) is still named, without its state
    assert!(base.repair_nodes(&[&ka], &[0], &[3], st.period).is_ok());
    let r = repair(&base, &[&ka], &[0], st.period).unwrap();
    for j in [1, 2] {
        assert!(opens(&at1[&j], &r), "member {j} after the voided rekey");
        assert!(opens(&held[&j], &r), "member {j} at the base");
    }
    assert!(!opens(&held[&0], &r));

    // a repair below a member's period: Period (20), and stepping never helps (the entry is below it)
    let (kb, _) = voided_removal(&base, &[0], 0, 2);
    let low = repair(&base, &[&kb], &[0], 0).unwrap();
    assert!(low.period < at1[&1].period());
    assert_eq!(
        at1[&1].apply_repair(&low.reference(), &low.repair_wraps).err(),
        Some(Error::Period)
    );

    // history on: every period is 0 and the time is the clock
    let on = keeper::repair_stamp(now, 0, 0, &[vec![(now, 0)]]);
    assert_eq!((on.period, on.time, on.kept), (0, now, vec![1]));
}

fn request(action: Action, seq: u64) -> Request {
    let made_at = Head {
        pos: Pos::new(0, 1, seq),
        id: key(seq),
    };
    Request::sign(
        &kp("admin"),
        CID,
        made_at,
        1_790_000_000 + seq,
        [seq as u8; 16],
        action,
    )
}

fn ban(heads: &[PublicKey], seq: u64) -> Request {
    let mut heads = heads.to_vec();
    heads.sort_unstable();
    request(
        Action::Ban {
            delete_all: false,
            heads,
        },
        seq,
    )
}

fn lift(heads: &[PublicKey], seq: u64) -> Request {
    request(
        Action::LiftBan {
            heads: heads.to_vec(),
        },
        seq,
    )
}

/// the line of leaf 1 banned and lifted inside its window at or below the base, its
/// rekey only in a voided branch. read from the ban set at the base the line is no pending removal and leaf 1
/// opens the repair; derived from the chain it is, and leaf 1 opens nothing
#[test]
fn f6_a_ban_lifted_in_its_window_is_a_pending_removal() {
    let (base, held) = base();
    let line: BTreeMap<PublicKey, u32> = (0..3).map(|j| (kp(&format!("L{j}")).public(), j)).collect();
    let l1 = kp("L1").public();
    let chain = [ban(&[l1], 1), lift(&[l1], 2)];
    // the keeper record of the old keeper holds the line; a new keeper reads the checkpoint's set
    let mut old_keeper = Bans::default();
    for r in &chain {
        old_keeper.apply(&r.action).unwrap();
    }
    assert_eq!(old_keeper.named(), [l1]);
    let at_base = Bans::new(&[]).unwrap();
    let (ka, _) = voided_removal(&base, &[1], 1, 0);

    // the old reading: pending from the ban set alone
    let from_set: Vec<u32> = line
        .iter()
        .filter(|(h, _)| at_base.is_banned(h))
        .map(|(_, j)| *j)
        .collect();
    let loose = repair(&base, &[&ka], &base.repair_removals(&[], &from_set).unwrap(), 1).unwrap();
    assert!(
        opens(&held[&1], &loose),
        "the finding: the lifted line is a member again"
    );

    let named = bans::named_at_base(&chain);
    assert_eq!(named.lines, [l1]);
    assert!(named.keys.is_empty() && named.leavers.is_empty());
    let pending: Vec<u32> = named.lines.iter().map(|h| line[h]).collect();
    let removed = base.repair_removals(&[], &pending).unwrap();
    assert_eq!(removed, [1]);
    let r = repair(&base, &[&ka], &removed, 1).unwrap();
    assert!(!opens(&held[&1], &r));
    for w in &r.repair_wraps {
        for u in held[&1].keys() {
            assert!(w.open(u, &r.salt, &CID, &r.prev).is_err());
        }
    }
    for j in [0, 2] {
        assert!(opens(&held[&j], &r));
    }
    // its live key ends in the removed set
    let out = bans::restate_bans(&at_base, &named.lines, &[], &[], |h| {
        line.contains_key(h).then_some(*h)
    });
    assert_eq!(out.removed, [l1]);
    assert!(!out.bans.is_banned(&l1));

    // a removal and a leave at or below the base are named too
    let gone = kp("L2").public();
    let more = [
        request(Action::Remove { keys: vec![gone] }, 3),
        Request::sign(&kp("L0"), CID, chain[0].made_at, 5, [5; 16], Action::Leave),
    ];
    let named = bans::named_at_base(&more);
    assert_eq!(named.keys, [gone]);
    assert_eq!(named.leavers, [kp("L0").kid()]);
}

fn rollover(old: &Keypair, n: u8) -> door::Request {
    door::Request::Rollover(
        Rollover {
            cid: CID,
            old_mc: [0; 32],
            rk: [0; 32],
            new_mc: [0; 32],
            new_rollover_commitment: [7; 32],
            new_mention_commitment: [8; 32],
            xwing_public: xwing::public_key(&[n; 32]).unwrap(),
            reply_secret: Zeroizing::new([10; 32]),
            last_head: Head {
                pos: Pos::new(0, 1, 40),
                id: [11; 32],
            },
            time: 1_790_000_100,
            nonce: [n; 16],
            sigs: [[0; 64]; 3],
        }
        .sign(old, &kp("rk"), &kp(&format!("new {n}"))),
    )
}

fn join(mc: &Keypair) -> door::Request {
    door::Request::Join(
        JoinRequest {
            cid: CID,
            invite_token: [1; 32],
            mc: [0; 32],
            rollover_commitment: door::rollover_commitment(&kp("rk").public()),
            mention_commitment: [3; 32],
            xwing_public: xwing::public_key(&[2; 32]).unwrap(),
            reply_secret: Zeroizing::new([4; 32]),
            name: [0; 64],
            avatar_seed: [5; 16],
            time: 1_790_000_000,
            nonce: [6; 16],
            note: Vec::new(),
            sig: [0; 64],
        }
        .sign(mc)
        .unwrap(),
    )
}

/// a line that rolled over in a voided branch sends the same rollover
/// again. an innocent line's old key is not in the removed set and the rollover is taken; a line banned in
/// that branch has its live key there, and its rollover is refused
#[test]
fn f7_a_voided_rollover_is_sent_again_and_only_a_ban_keeps_it_out() {
    let (a, b) = (kp("L1"), kp("L2"));
    let base_lines = [a.public(), b.public()];
    let live = |h: &PublicKey| base_lines.contains(h).then_some(*h);
    let at_base = Bans::new(&[]).unwrap();
    let pos = Pos::new(0, 2, 1);

    // innocent: branch B only rolls L1 over; the restate has no request for it
    let rolled = [a.public()];
    let out = bans::restate_bans(&at_base, &[], &rolled, &[vec![]], live);
    // its old leaf goes, its old key stays out of the removed set
    assert_eq!(out.shut_out, rolled);
    assert!(out.removed.is_empty());
    let again = rollover(&a, 1);
    let removed = |k: &PublicKey| out.removed.contains(k);
    assert_eq!(bans::door_check(&again, &out.bans, removed), Ok(()));

    // banned: branch B bans L1, then L1 rolls over there
    let br = vec![vec![(pos, vec![ban(&[a.public()], 1)])]];
    let out = bans::restate_bans(&at_base, &[], &rolled, &br, live);
    assert_eq!(out.removed, [a.public()]);
    let removed = |k: &PublicKey| out.removed.contains(k);
    assert_eq!(bans::door_check(&again, &out.bans, removed), Err(Error::Value));
    // banned and lifted in the branch: the lift clears the record, the rekey still removes the line
    let br = vec![vec![(pos, vec![ban(&[a.public()], 1), lift(&[a.public()], 2)])]];
    let out = bans::restate_bans(&at_base, &[], &rolled, &br, live);
    assert!(!out.bans.is_banned(&a.public()));
    let removed = |k: &PublicKey| out.removed.contains(k);
    assert_eq!(bans::door_check(&again, &out.bans, removed), Err(Error::Value));
    // L2 untouched either way
    assert_eq!(bans::door_check(&rollover(&b, 2), &out.bans, removed), Ok(()));
}

/// a newcomer joins in a voided branch and is banned there. the
/// restated ban puts its join key in the ban set as a kind 1 line head, and the same join sent again is refused
/// at the door; a join under a kind 2 line head is refused too
#[test]
fn f8_a_newcomer_banned_in_its_branch_stays_out_at_the_door() {
    let nb = kp("NB");
    let base_lines = [kp("L1").public()];
    let live = |h: &PublicKey| base_lines.contains(h).then_some(*h);
    let at_base = Bans::new(&[]).unwrap();
    let br = vec![vec![(Pos::new(0, 2, 2), vec![ban(&[nb.public()], 1)])]];
    let out = bans::restate_bans(&at_base, &[], &[], &br, live);
    assert_eq!(out.bans.items(), {
        let mut x = [0u8; 33];
        x[..32].copy_from_slice(&nb.public());
        x[32] = KIND_BAN;
        vec![x]
    });
    assert!(out.refused.is_empty());
    // a newcomer has no live key at the base: nothing for the removed set
    assert!(out.removed.is_empty());
    let none = |_: &PublicKey| false;
    assert_eq!(bans::door_check(&join(&nb), &out.bans, none), Err(Error::Value));
    // public or ask to join: one check; a stranger is let through
    assert_eq!(bans::door_check(&join(&kp("other")), &out.bans, none), Ok(()));
    // a frozen line head (kind 2) is refused as well
    let frozen = Bans::new(&[(kp("F").public(), KIND_FROZEN)]).unwrap();
    assert_eq!(
        bans::door_check(&join(&kp("F")), &frozen, none),
        Err(Error::Value)
    );
    assert_eq!(
        bans::door_check(&rollover(&kp("F"), 3), &frozen, none),
        Err(Error::Value)
    );
}

fn vectors() -> serde_json::Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/f5f8/f5f8.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(v: &serde_json::Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

/// the restated requests of voided branch B at the vector's position
fn branch_b(b: &serde_json::Value) -> Vec<Vec<(Pos, Vec<Request>)>> {
    let p = b["position"].as_array().unwrap();
    let pos = Pos::new(
        p[0].as_u64().unwrap() as u16,
        p[1].as_u64().unwrap() as u32,
        p[2].as_u64().unwrap(),
    );
    let reqs: Vec<Request> = b["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Request::parse(&hx(r)).unwrap())
        .collect();
    vec![vec![(pos, reqs)]]
}

fn verdict(r: Result<(), Error>) -> &'static str {
    if r.is_ok() { "taken" } else { "refused" }
}

fn removed_root(keys: &[PublicKey]) -> Vec<u8> {
    let items: Vec<&[u8]> = keys.iter().map(|x| x.as_slice()).collect();
    set_root(SetKind::Removed, &items).to_vec()
}

/// V77 (vectors/f5f8, Amendment 43): an innocent voided rollover sent again is taken, a banned line's refused
#[test]
fn v77_voided_rollover() {
    let v = &vectors()["V77_voided_rollover"]["value"];
    let lines = [a32(&v["line heads"]["L1"]), a32(&v["line heads"]["L2"])];
    let seeds = [a32(&v["line seeds"]["L1"]), a32(&v["line seeds"]["L2"])];
    let live = |h: &PublicKey| lines.contains(h).then_some(*h);
    for c in v["cases"].as_array().unwrap() {
        let out = bans::restate_bans(
            &Bans::new(&[]).unwrap(),
            &[],
            &lines[..1],
            &branch_b(&c["branch B"]),
            live,
        );
        assert_eq!(out.bans.root().to_vec(), hx(&c["ban set root"]));
        let removed: Vec<PublicKey> = c["removed set"].as_array().unwrap().iter().map(a32).collect();
        assert_eq!(out.removed, removed);
        assert!(out.shut_out.contains(&lines[0]));
        assert_eq!(removed_root(&out.removed), hx(&c["removed set root"]));
        let rows = c["restate"].as_array().unwrap();
        assert_eq!(
            rows.iter().filter(|x| x["verdict"] != "applied").count(),
            out.refused.len()
        );
        let is_removed = |k: &PublicKey| out.removed.contains(k);
        for (i, name) in ["rollover of L1 sent again", "rollover of L2"].iter().enumerate() {
            let kp = Keypair::from_seed(&seeds[i]);
            assert_eq!(kp.public(), lines[i]);
            let got = verdict(bans::door_check(
                &rollover(&kp, 20 + i as u8),
                &out.bans,
                is_removed,
            ));
            assert_eq!(got, c[*name].as_str().unwrap(), "{} {name}", c["name"]);
            // the door's rollover check, its leaf code read from the same restate, agrees
            let door::Request::Rollover(ro) = rollover(&kp, 20 + i as u8) else {
                unreachable!()
            };
            let live = bans::rollover_check(&ro, &out.bans, &lines[i], &lines[i], out.leaf_out(&lines[i]));
            assert_eq!(verdict(live), got, "{} {name} live", c["name"]);
        }
    }
}

/// V78 (vectors/f5f8, Amendment 44): the newcomer's restated ban in the ban set, its join sent again refused at
/// the door, public and ask to join alike; a kind 2 line head refused, a stranger taken
#[test]
fn v78_newcomer_ban_door() {
    let v = &vectors()["V78_newcomer_ban_door"]["value"];
    let nb = Keypair::from_seed(&a32(&v["newcomer"]["seed"]));
    assert_eq!(nb.public(), a32(&v["newcomer"]["key"]));
    let out = bans::restate_bans(
        &Bans::new(&[]).unwrap(),
        &[],
        &[],
        &branch_b(&v["branch B"]),
        |_| None,
    );
    let items: Vec<Vec<u8>> = out.bans.items().iter().map(|x| x.to_vec()).collect();
    let want: Vec<Vec<u8>> = v["ban set"].as_array().unwrap().iter().map(hx).collect();
    assert_eq!(items, want);
    assert_eq!(out.bans.root().to_vec(), hx(&v["ban set root"]));
    assert!(out.removed.is_empty() && out.refused.is_empty());
    let d = &v["door"];
    let none = |_: &PublicKey| false;
    for name in [
        "same join sent again, public",
        "same join sent again, ask to join",
    ] {
        assert_eq!(
            verdict(bans::door_check(&join(&nb), &out.bans, none)),
            d[name].as_str().unwrap()
        );
    }
    let x = Keypair::from_seed(&a32(&d["stranger"]["seed"]));
    assert_eq!(
        verdict(bans::door_check(&join(&x), &out.bans, none)),
        d["stranger"]["verdict"].as_str().unwrap()
    );
    let k2 = &d["kind 2 line head"];
    let f = Keypair::from_seed(&a32(&k2["seed"]));
    let item = hx(&k2["ban set"][0]);
    assert_eq!(item[32], KIND_FROZEN);
    let frozen = Bans::new(&[(item[..32].try_into().unwrap(), item[32])]).unwrap();
    assert_eq!(
        verdict(bans::door_check(&join(&f), &frozen, none)),
        k2["join"].as_str().unwrap()
    );
    assert_eq!(
        verdict(bans::door_check(&rollover(&f, 30), &frozen, none)),
        k2["rollover"].as_str().unwrap()
    );
}
