//! the repair walk end to end (FK-6): a fork after E1, both branches voided, the repair rekey from the base.
//! every remaining member opens it from any version it holds, the removed members and a branch joiner open
//! nothing, and a joiner at the repair walks back through the voided epochs by their link items

use kryfo_ktk::Error;
use kryfo_ktk::epoch::{Key, fresh_key, history_secret, open_history_link, open_voided_link};
use kryfo_ktk::label::{h, hl};
use kryfo_ktk::rekey::KIND_REPAIR;
use kryfo_ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput, Voided};
use kryfo_ktk::types::Id;
use kryfo_ktk::wrap::KIND_REKEY;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const CID: [u8; 32] = [7u8; 32];
const DEPTH: u8 = 4;

type Pair = (Zeroizing<Key>, Zeroizing<Key>);

fn key(i: u64) -> Key {
    h(&[b"repair", &i.to_be_bytes()])
}

fn keys(from: u64, n: usize) -> Vec<Key> {
    (0..n as u64).map(|i| key(from + i)).collect()
}

fn epoch(i: u64) -> Id {
    key(10_000 + i)
}

fn input(i: u64, prev: Id, period: u32, back: Option<&Pair>) -> RekeyInput<'_> {
    RekeyInput {
        salt: key(i)[..16].try_into().unwrap(),
        prev,
        period,
        back: back.map(|b| Back { ck: &b.0, hs: &b.1 }),
    }
}

fn applied(ms: &BTreeMap<u32, MemberPath>, skip: u32, r: &Rekey) -> BTreeMap<u32, MemberPath> {
    ms.iter()
        .filter(|(j, _)| **j != skip)
        .map(|(&j, m)| (j, m.apply(&r.reference(), &r.wraps).unwrap()))
        .collect()
}

struct Fork {
    history: History,
    p: u32,
    e1: Id,
    first: BTreeMap<u32, MemberPath>,
    base: KeeperTree,
    at_base: BTreeMap<u32, MemberPath>,
    states: Vec<KeeperTree>,
    /// members' paths after E1, A1, A2, B1, B2
    held: Vec<BTreeMap<u32, MemberPath>>,
    joiner_a: Vec<MemberPath>,
    /// entry id, rekey, back keys
    rekeys: BTreeMap<Id, (Rekey, Option<Pair>)>,
    b1: Option<Pair>,
    b0: Option<Pair>,
    r1: Rekey,
}

/// depth 4, leaves 0 to 11. E1 removes 11. branch A: A1 removes 0, a public join at 13, A2 removes 6.
/// branch B: B1 removes 9, B2 removes 3. leaf 0 stays in B, 9 in A and 6 until A2, and each applies what it saw
fn fork(history: History) -> Fork {
    let on = history == History::On;
    let per = |p: u32| if on { 0 } else { p };
    let back = |r: &Rekey, id: Id| on.then(|| r.back_keys(&CID, id));
    let leaves: Vec<u32> = (0..12).collect();
    let (mut k, r0) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        history,
        DEPTH,
        &leaves,
        &keys(100, 31),
        &input(1, key(900), 0, None),
    )
    .unwrap();
    let e0 = epoch(0);
    let first: BTreeMap<u32, MemberPath> = leaves
        .iter()
        .map(|&j| {
            let m = MemberPath::from_first_keying(
                CID,
                history,
                &r0.reference(),
                j,
                &k.leaf_key(j).unwrap(),
                &r0.wraps,
            )
            .unwrap();
            (j, m)
        })
        .collect();
    let b0 = back(&r0, e0);
    let n = k.remove_nodes(&[11]).unwrap().len();
    let r1 = k
        .remove(&[11], &keys(200, n), &input(2, e0, per(1), b0.as_ref()))
        .unwrap();
    let e1 = epoch(1);
    let b1 = back(&r1, e1);
    let at_base = applied(&first, 11, &r1);
    let base = k.clone();
    let mut rekeys = BTreeMap::new();

    let mut ka = base.clone();
    let n = ka.remove_nodes(&[0]).unwrap().len();
    let ra1 = ka
        .remove(&[0], &keys(300, n), &input(3, e1, per(2), b1.as_ref()))
        .unwrap();
    let ea1 = epoch(2);
    let ma1 = applied(&at_base, 0, &ra1);
    let sa1 = ka.clone();
    // history off: a plain public join after A1 waits for the next period (join_needs_rekey)
    let path = ka.join(13, &key(500), per(3)).unwrap();
    let ja = MemberPath::from_join(CID, history, DEPTH, 13, per(3), &path).unwrap();
    let saj = ka.clone();
    let ba1 = back(&ra1, ea1);
    let n = ka.remove_nodes(&[6]).unwrap().len();
    let ra2 = ka
        .remove(&[6], &keys(400, n), &input(4, ea1, per(3), ba1.as_ref()))
        .unwrap();
    let ea2 = epoch(3);
    let ma2 = applied(&ma1, 6, &ra2);
    let ja2 = ja.apply(&ra2.reference(), &ra2.wraps).unwrap();
    let sa2 = ka.clone();

    let mut kb = base.clone();
    let n = kb.remove_nodes(&[9]).unwrap().len();
    let rb1 = kb
        .remove(&[9], &keys(450, n), &input(5, e1, per(2), b1.as_ref()))
        .unwrap();
    let eb1 = epoch(4);
    let mb1 = applied(&at_base, 9, &rb1);
    let sb1 = kb.clone();
    // B2's removal of 3 is not restated (FK-5: it no longer holds), so 3 stays and node 9 has two versions
    let bb1 = back(&rb1, eb1);
    let n = kb.remove_nodes(&[3]).unwrap().len();
    let rb2 = kb
        .remove(&[3], &keys(480, n), &input(9, eb1, per(3), bb1.as_ref()))
        .unwrap();
    let eb2 = epoch(5);
    let mb2 = applied(&mb1, 3, &rb2);

    let ba2 = back(&ra2, ea2);
    let bb2 = back(&rb2, eb2);
    rekeys.insert(ea1, (ra1, ba1));
    rekeys.insert(ea2, (ra2, ba2));
    rekeys.insert(eb1, (rb1, bb1));
    rekeys.insert(eb2, (rb2, bb2));
    Fork {
        history,
        p: per(4),
        e1,
        first,
        base,
        at_base: at_base.clone(),
        states: vec![sa1, saj, sa2, sb1, kb],
        held: vec![at_base, ma1, ma2, mb1, mb2],
        joiner_a: vec![ja, ja2],
        rekeys,
        b1,
        b0,
        r1,
    }
}

const REMOVED: [u32; 3] = [0, 6, 9];
/// the branch joiner of A, named to the repair: it is shut out
const JOINED: [u32; 1] = [13];
const STAY: [u32; 8] = [1, 2, 3, 4, 5, 7, 8, 10];

fn repaired(f: &Fork) -> (KeeperTree, Rekey) {
    let mut k = f.base.clone();
    let states: Vec<&KeeperTree> = f.states.iter().collect();
    let n = k.repair_nodes(&states, &REMOVED, &JOINED, f.p).unwrap().len();
    let voided: Vec<Voided> = f
        .rekeys
        .iter()
        .filter_map(|(id, (_, b))| {
            b.as_ref().map(|b| Voided {
                epoch: *id,
                ck: &b.0,
                hs: &b.1,
            })
        })
        .collect();
    let r = k
        .repair(
            &states,
            &REMOVED,
            &JOINED,
            &keys(600, n),
            &input(6, f.e1, f.p, f.b1.as_ref()),
            &voided,
        )
        .unwrap();
    (k, r)
}

#[test]
fn every_remaining_member_opens_the_repair() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let (mut k, r) = repaired(&f);
        let rr = r.reference();
        assert_eq!(rr.kind, KIND_REPAIR);
        assert!(r.wraps.is_empty() && r.parts.is_empty());
        assert_eq!(r.header(5, [0u8; 32]).wrap_count as usize, r.repair_wraps.len());
        // node 9 is wrapped under its base and its B2 version
        assert_eq!(r.repair_wraps.iter().filter(|w| w.child == 9).count(), 2);
        let mut after = BTreeMap::new();
        for j in STAY {
            for held in &f.held {
                let Some(m) = held.get(&j) else { continue };
                let m = m.apply_repair(&rr, &r.repair_wraps).unwrap();
                assert_eq!(m.root(), &*r.root);
                assert_eq!(m.keys(), &k.path_keys(j, f.p).unwrap()[..]);
                after.insert(j, m);
            }
        }
        // the keeper and the members agree after the repair: the next path rekey opens for all
        let n = k.remove_nodes(&[1]).unwrap().len();
        let back = (history == History::On).then(|| r.back_keys(&CID, epoch(6)));
        let r5 = k
            .remove(&[1], &keys(700, n), &input(7, epoch(6), f.p, back.as_ref()))
            .unwrap();
        for (j, m) in &after {
            let got = m.apply(&r5.reference(), &r5.wraps);
            if *j == 1 {
                assert!(got.is_err());
            } else {
                assert_eq!(got.unwrap().root(), &*r5.root);
            }
        }
    }
}

#[test]
fn removed_members_and_the_branch_joiner_open_nothing() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let (mut k, r) = repaired(&f);
        let rr = r.reference();
        let node_keys = |k: &KeeperTree| -> Vec<Key> {
            (1..32)
                .filter_map(|v| k.key_at(v, f.p).ok().map(|x| *x))
                .filter(|x| x != &[0u8; 32])
                .collect()
        };
        let mut tree_keys = node_keys(&k);
        let n = k.remove_nodes(&[1]).unwrap().len();
        let back = (history == History::On).then(|| r.back_keys(&CID, epoch(6)));
        let r5 = k
            .remove(&[1], &keys(700, n), &input(7, epoch(6), f.p, back.as_ref()))
            .unwrap();
        // every path a removed member or the branch joiner ever held, before and after the fork
        let mut paths: Vec<&MemberPath> = f.joiner_a.iter().collect();
        for j in REMOVED {
            paths.push(&f.first[&j]);
            for held in f.held.iter() {
                if let Some(m) = held.get(&j) {
                    paths.push(m);
                }
            }
        }
        // each removed leaf applied the rekeys of the branch it stayed in
        for (j, i) in [(0u32, 3usize), (6, 1), (9, 1), (9, 2)] {
            assert!(f.held[i][&j].root() != f.at_base[&j].root());
        }
        let mut held: Vec<Key> = Vec::new();
        for m in &paths {
            assert!(m.apply_repair(&rr, &r.repair_wraps).is_err());
            held.extend_from_slice(m.keys());
            held.extend_from_slice(m.advance(f.p).unwrap().keys());
        }
        tree_keys.extend(node_keys(&k));
        for u in &held {
            for w in &r.repair_wraps {
                assert!(w.open(u, &r.salt, &CID, &r.prev).is_err());
            }
            for w in &r5.wraps {
                assert!(w.open(u, &r5.salt, &CID, KIND_REKEY, &r5.prev).is_err());
            }
            for s in [&r.root, &r.history_secret, &r.read_auth_seed, &r5.root] {
                assert_ne!(u, &**s);
            }
            assert!(!tree_keys.contains(u));
            if let Some(link) = r.history_link {
                let hs = history_secret(u, &r.salt, &CID, &f.e1);
                assert!(open_history_link(&hs, &CID, &f.e1, &link).is_err());
                assert!(open_history_link(u, &CID, &f.e1, &link).is_err());
            }
            for item in &r.voided {
                assert!(open_voided_link(u, &r.salt, &CID, item).is_err());
            }
        }
    }
}

#[test]
fn a_joiner_at_the_repair_walks_back_through_the_voided_epochs() {
    let f = fork(History::On);
    let (mut k, r) = repaired(&f);
    let path = k.join(14, &key(800), f.p).unwrap();
    let j = MemberPath::from_join(CID, f.history, DEPTH, 14, 0, &path).unwrap();
    assert_eq!(j.root(), &*r.root);
    let hs = history_secret(j.root(), &r.salt, &CID, &f.e1);
    assert_eq!(*hs, *r.history_secret);
    // the repair's link carries E1, the entry under the void
    let b1 = f.b1.as_ref().unwrap();
    let (ck, h1) = open_history_link(&hs, &CID, &f.e1, &r.history_link.unwrap()).unwrap();
    assert_eq!((*ck, *h1), (*b1.0, *b1.1));
    let ids: Vec<Id> = f.rekeys.keys().copied().collect();
    assert_eq!(r.voided.len(), ids.len());
    for (item, want) in r.voided.iter().zip(&ids) {
        let (id, ck, hs) = open_voided_link(&r.history_secret, &r.salt, &CID, item).unwrap();
        assert_eq!(&id, want);
        let (rk, b) = &f.rekeys[&id];
        let b = b.as_ref().unwrap();
        assert_eq!((*ck, *hs), (*b.0, *b.1));
        // and walks on from the voided epoch to the one it rested on, then down to E0
        let (pck, phs) = open_history_link(&hs, &CID, &rk.prev, &rk.history_link.unwrap()).unwrap();
        let want = if rk.prev == f.e1 {
            b1
        } else {
            f.rekeys[&rk.prev].1.as_ref().unwrap()
        };
        assert_eq!((*pck, *phs), (*want.0, *want.1));
    }
    let b0 = f.b0.as_ref().unwrap();
    let (ck, h0) = open_history_link(&b1.1, &CID, &epoch(0), &f.r1.history_link.unwrap()).unwrap();
    assert_eq!((*ck, *h0), (*b0.0, *b0.1));
    // A2 rests on A1: the walk from A2 gives A1's keys, the item's own
    assert!(f.rekeys.values().any(|(rk, _)| rk.prev != f.e1));
}

/// states, removed, joined, fresh count, voided, the refusal
type Case<'a> = (
    Vec<&'a KeeperTree>,
    Vec<u32>,
    Vec<u32>,
    usize,
    &'a [Voided<'a>],
    Error,
);

#[test]
fn repair_refusals_change_nothing() {
    let f = fork(History::On);
    let states: Vec<&KeeperTree> = f.states.iter().collect();
    let k = f.base.clone();
    let n = k.repair_nodes(&states, &REMOVED, &JOINED, 0).unwrap().len();
    let b1 = f.b1.as_ref().unwrap();
    let one = [Voided {
        epoch: epoch(2),
        ck: &b1.0,
        hs: &b1.1,
    }];
    let twice = [one[0], one[0]];
    let inp = input(6, f.e1, 0, f.b1.as_ref());
    let mut grown = f.base.clone();
    let g = grown.grow_fresh_count();
    grown
        .grow(&keys(900, g), &input(8, f.e1, 0, f.b1.as_ref()))
        .unwrap();
    let j = JOINED.to_vec();
    let cases: Vec<Case> = vec![
        (vec![], REMOVED.to_vec(), j.clone(), n, &one[..], Error::Value),
        (states.clone(), vec![11], j.clone(), n, &one[..], Error::NotHeld),
        (states.clone(), vec![6, 0], j.clone(), n, &one[..], Error::Order),
        (
            states.clone(),
            REMOVED.to_vec(),
            j.clone(),
            n - 1,
            &one[..],
            Error::Value,
        ),
        (
            states.clone(),
            REMOVED.to_vec(),
            j.clone(),
            n,
            &[][..],
            Error::Value,
        ),
        (
            states.clone(),
            REMOVED.to_vec(),
            j.clone(),
            n,
            &twice[..],
            Error::Order,
        ),
        (
            vec![&grown],
            REMOVED.to_vec(),
            j.clone(),
            n,
            &one[..],
            Error::Unsupported,
        ),
        // every branch joiner a state holds is named, and only leaves free at the base are
        (
            states.clone(),
            REMOVED.to_vec(),
            vec![],
            n,
            &one[..],
            Error::Value,
        ),
        (
            states.clone(),
            REMOVED.to_vec(),
            vec![1, 13],
            n,
            &one[..],
            Error::Value,
        ),
        (
            states.clone(),
            REMOVED.to_vec(),
            vec![13, 13],
            n,
            &one[..],
            Error::Order,
        ),
        (
            states.clone(),
            REMOVED.to_vec(),
            vec![13, 16],
            n,
            &one[..],
            Error::Value,
        ),
    ];
    // the joined guards on their own, before any count
    for (jn, want) in [
        (vec![1, 13], Error::Value),
        (vec![13, 16], Error::Value),
        (vec![13, 13], Error::Order),
    ] {
        assert_eq!(k.repair_nodes(&states, &REMOVED, &jn, 0).err(), Some(want));
    }
    for (st, rm, jn, nf, vd, want) in cases {
        let mut c = k.clone();
        let got = c.repair(&st, &rm, &jn, &keys(600, nf), &inp, vd).err();
        assert_eq!(got, Some(want));
        assert_eq!(*c.to_bytes(), *k.to_bytes());
    }
    // history off takes no voided items
    let off = fork(History::Off);
    let st: Vec<&KeeperTree> = off.states.iter().collect();
    let mut c = off.base.clone();
    let n = c.repair_nodes(&st, &REMOVED, &JOINED, off.p).unwrap().len();
    let got = c.repair(
        &st,
        &REMOVED,
        &JOINED,
        &keys(600, n),
        &input(6, off.e1, off.p, None),
        &one,
    );
    assert_eq!(got.err(), Some(Error::Value));
    // a member takes a repair only as kind 2, its wraps sorted
    let (_, r) = repaired(&f);
    let m = &f.held[0][&1];
    let mut rr = r.reference();
    rr.kind = 1;
    assert_eq!(m.apply_repair(&rr, &r.repair_wraps).err(), Some(Error::Value));
    let mut ws = r.repair_wraps.clone();
    ws.reverse();
    assert_eq!(m.apply_repair(&r.reference(), &ws).err(), Some(Error::Order));
    assert_eq!(m.apply(&r.reference(), &r.wraps).err(), Some(Error::Unsupported));
}

fn voided(f: &Fork) -> Vec<Voided<'_>> {
    f.rekeys
        .iter()
        .filter_map(|(id, (_, b))| {
            b.as_ref().map(|b| Voided {
                epoch: *id,
                ck: &b.0,
                hs: &b.1,
            })
        })
        .collect()
}

fn repair_view(f: &Fork, states: &[&KeeperTree], joined: &[u32]) -> (KeeperTree, Rekey) {
    let mut k = f.base.clone();
    let n = k.repair_nodes(states, &REMOVED, joined, f.p).unwrap().len();
    let r = k
        .repair(
            states,
            &REMOVED,
            joined,
            &keys(600, n),
            &input(6, f.e1, f.p, f.b1.as_ref()),
            &voided(f),
        )
        .unwrap();
    (k, r)
}

/// kind 2: one replayed draw at one base with one removal set, under other views of the branches,
/// gives other keys at every node, so no wrap key seals two parent keys, and a joiner one view left out
/// holds nothing of the other
#[test]
fn a_replayed_draw_under_another_view_gives_another_repair() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let s = &f.states;
        // every state, branch A only, the join states lost
        let views: [Vec<&KeeperTree>; 3] = [
            s.iter().collect(),
            vec![&s[0], &s[1], &s[2]],
            vec![&s[0], &s[3], &s[4]],
        ];
        // the view that lost the join states does not know the joiner: the keeper names none
        let joined: [&[u32]; 3] = [&JOINED, &JOINED, &[]];
        let out: Vec<(KeeperTree, Rekey)> = views
            .iter()
            .zip(joined)
            .map(|(v, j)| repair_view(&f, v, j))
            .collect();
        for i in 0..out.len() {
            for j in i + 1..out.len() {
                let ((ka, ra), (kb, rb)) = (&out[i], &out[j]);
                assert_ne!(*ra.root, *rb.root, "{history:?} views {i} {j}");
                assert_ne!(ra.salt, rb.salt);
                assert_ne!(*ra.history_secret, *rb.history_secret);
                let fa = f.base.repair_nodes(&views[i], &REMOVED, joined[i], f.p).unwrap();
                let fb = f.base.repair_nodes(&views[j], &REMOVED, joined[j], f.p).unwrap();
                for v in fa.iter().filter(|v| fb.contains(v)) {
                    assert_ne!(*ka.key_at(*v, f.p).unwrap(), *kb.key_at(*v, f.p).unwrap());
                }
                for w in &ra.repair_wraps {
                    assert!(rb.repair_wraps.iter().all(|x| x.ct != w.ct));
                }
            }
        }
        // the branch joiner is in no view's repair. the view that lost its join state may let it in, but
        // never to the root of the view that knew it
        let (full, lost) = (&out[0].1, &out[2].1);
        for ja in &f.joiner_a {
            assert!(ja.apply_repair(&full.reference(), &full.repair_wraps).is_err());
            if let Ok(m) = ja.apply_repair(&lost.reference(), &lost.repair_wraps) {
                assert_ne!(m.root(), &*full.root);
            }
        }
        // one view and one draw still give one repair
        let again = repair_view(&f, &views[0], &JOINED).1;
        assert_eq!((*again.root, again.salt), (*full.root, full.salt));
        assert_eq!(again.repair_wraps, full.repair_wraps);
    }
}

/// the versions a repair wraps under, read from FK-6: for each fresh node, each child with a member after the
/// repair and no leaf under it that held keys and is no member after, every distinct key that child had in
/// the base or in a state with a member under it, at the repair's period; by child, then key
fn held_by_hand(f: &Fork, states: &[&KeeperTree], fresh: &[u32]) -> Vec<(u32, Key)> {
    let cap = f.base.capacity();
    let under = |c: u32| {
        let l = u32::from(DEPTH) - c.ilog2();
        (c << l) - cap..((c + 1) << l) - cap
    };
    let after = |j: u32| f.base.is_member(j) && !REMOVED.contains(&j);
    let all: Vec<&KeeperTree> = core::iter::once(&f.base).chain(states.iter().copied()).collect();
    let mut held = Vec::new();
    for &v in fresh {
        for c in [2 * v, 2 * v + 1] {
            let hot = under(c).any(|j| !after(j) && all.iter().any(|t| t.is_member(j)));
            if hot || !under(c).any(after) {
                continue;
            }
            let mut vs: Vec<Key> = all
                .iter()
                .filter(|t| under(c).any(|j| t.is_member(j)))
                .map(|t| *t.key_at(c, f.p).unwrap())
                .collect();
            vs.sort_unstable();
            vs.dedup();
            held.extend(vs.into_iter().map(|k| (c, k)));
        }
    }
    held.sort_unstable();
    held
}

/// kind 2 op: the rekey op over the base (depth, taken leaves, removed, no joins, period, held), then the
/// fresh node count and nodes. each fresh key is HKDF(draw, caller salt, LBL("fresh key") || cid || 2 ||
/// prev || v || op)
#[test]
fn repair_fresh_keys_bind_the_versions_and_the_nodes() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let states: Vec<&KeeperTree> = f.states.iter().collect();
        let (k, r) = repaired(&f);
        let fresh = f.base.repair_nodes(&states, &REMOVED, &JOINED, f.p).unwrap();
        assert_eq!(fresh[0], 1);
        let held = held_by_hand(&f, &states, &fresh);
        // node 9 is held in its base and B2 versions, so the key order counts
        assert_eq!(held.iter().filter(|x| x.0 == 9).count(), 2);
        let mut taken = [0u8; 2];
        for j in (0..16).filter(|&j| f.base.is_member(j)) {
            taken[j as usize / 8] |= 1 << (j % 8);
        }
        let mut b = vec![DEPTH];
        b.extend_from_slice(&taken);
        b.extend_from_slice(&(REMOVED.len() as u32).to_be_bytes());
        for j in REMOVED {
            b.extend_from_slice(&j.to_be_bytes());
        }
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&f.p.to_be_bytes());
        b.extend_from_slice(&(held.len() as u32).to_be_bytes());
        for (c, u) in &held {
            b.extend_from_slice(&c.to_be_bytes());
            b.extend_from_slice(u);
        }
        b.extend_from_slice(&(fresh.len() as u32).to_be_bytes());
        for v in &fresh {
            b.extend_from_slice(&v.to_be_bytes());
        }
        let op = hl("rekey op", &[&b]);
        let inp = input(6, f.e1, f.p, f.b1.as_ref());
        let draws = keys(600, fresh.len());
        for (d, &v) in draws.iter().zip(&fresh) {
            let want = fresh_key(d, &inp.salt, &CID, KIND_REPAIR, &f.e1, v, &op);
            assert_eq!(*k.key_at(v, f.p).unwrap(), want, "{history:?} node {v}");
        }
        assert_eq!(*r.root, *k.key_at(1, f.p).unwrap());
    }
}

/// node 1 comes first and is the root, also for a state where one inner node alone changed (a flipped blob
/// byte): its ancestors are fresh with it
#[test]
fn a_lone_changed_node_takes_its_ancestors() {
    let f = fork(History::On);
    let mut b = f.base.to_bytes().to_vec();
    // 39 B head, the 2 B taken map, then per node its period u32 and key
    b[41 + 36 * (9 - 1) + 4] ^= 1;
    let odd = KeeperTree::from_bytes(&CID, Mode::Public, History::On, &b).unwrap();
    let mut k = f.base.clone();
    let nodes = k.repair_nodes(&[&odd], &[], &[], 0).unwrap();
    assert_eq!(nodes, [1, 2, 4, 9]);
    let r = k
        .repair(
            &[&odd],
            &[],
            &[],
            &keys(600, nodes.len()),
            &input(6, f.e1, 0, f.b1.as_ref()),
            &voided(&f),
        )
        .unwrap();
    assert_eq!(*k.key_at(1, 0).unwrap(), *r.root);
}

/// a repair is its period's rekey: with history off a public join in that period goes into a path rekey, so
/// the joiner opens nothing the repair wrapped
#[test]
fn a_repair_counts_as_its_periods_rekey() {
    let f = fork(History::Off);
    assert!(!f.base.join_needs_rekey(14, f.p));
    let (mut k, _) = repaired(&f);
    assert!(k.join_needs_rekey(14, f.p));
    assert_eq!(k.join(14, &key(800), f.p).err(), Some(Error::Value));
    k.join(14, &key(800), f.p + 1).unwrap();
}

/// random forks, both modes and history settings, depth 3 and 4, 1 to 3 removals or joins per branch, a
/// random subset of the branch removals restated: every remaining member opens the repair from every path
/// version it held from the base on and gets the keeper's path, and no key a removed member or a branch
/// joiner ever held opens a repair wrap or is a key of the repaired tree
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_forks_let_members_in_and_outsiders_out() {
    let mut runs = 0;
    for seed in 1..=400u64 {
        let mut rng = Rng(seed * 0x9E37_79B9_7F4A_7C15);
        let mode = if rng.below(2) == 0 {
            Mode::Public
        } else {
            Mode::Private
        };
        let history = if rng.below(2) == 0 {
            History::On
        } else {
            History::Off
        };
        let on = history == History::On;
        let depth = 3 + rng.below(2) as u8;
        let cap = 1u32 << depth;
        let mut leaves: Vec<u32> = (0..cap).filter(|_| rng.below(3) != 0).collect();
        if leaves.len() < 3 {
            leaves = vec![0, 1, cap - 1];
        }
        let mut ctr = 1000 * seed;
        let mut nk = || {
            ctr += 1;
            key(ctr)
        };
        let nodes = 2 * cap as usize - 1;
        let fresh0: Vec<Key> = (0..nodes).map(|_| nk()).collect();
        let (mut k, r0) = KeeperTree::first_keying(
            CID,
            mode,
            history,
            depth,
            &leaves,
            &fresh0,
            &input(seed, key(1), 0, None),
        )
        .unwrap();
        // held[leaf] = every path version that leaf ever held
        let mut held: BTreeMap<u32, Vec<MemberPath>> = BTreeMap::new();
        let mut pre: BTreeMap<u32, Vec<MemberPath>> = BTreeMap::new();
        let mut cur: BTreeMap<u32, MemberPath> = BTreeMap::new();
        for &j in &leaves {
            let m = MemberPath::from_first_keying(
                CID,
                history,
                &r0.reference(),
                j,
                &k.leaf_key(j).unwrap(),
                &r0.wraps,
            )
            .unwrap();
            pre.entry(j).or_default().push(m.clone());
            cur.insert(j, m);
        }
        let mut eid = 100 * seed;
        let mut back = on.then(|| r0.back_keys(&CID, epoch(eid)));
        let mut prev = epoch(eid);
        // one rekey before the fork: the base
        let mut p = 0u32;
        let step = |k: &mut KeeperTree,
                    cur: &mut BTreeMap<u32, MemberPath>,
                    rm: &[u32],
                    jn: Option<(u32, Key)>,
                    p: u32,
                    prev: Id,
                    back: &Option<Pair>,
                    salt: u64,
                    nk: &mut dyn FnMut() -> Key|
         -> Rekey {
            let joined: Vec<(u32, Key)> = jn.into_iter().collect();
            let jl: Vec<u32> = joined.iter().map(|x| x.0).collect();
            let n = k.path_nodes(rm, &jl).unwrap().len();
            let fr: Vec<Key> = (0..n).map(|_| nk()).collect();
            let r = k
                .path_rekey(rm, &joined, &fr, &input(salt, prev, p, back.as_ref()))
                .unwrap();
            let mut next = BTreeMap::new();
            for (&j, m) in cur.iter() {
                if rm.contains(&j) {
                    assert!(m.apply(&r.reference(), &r.wraps).is_err());
                    continue;
                }
                next.insert(j, m.apply(&r.reference(), &r.wraps).unwrap());
            }
            for &j in &jl {
                let path = k.path_keys(j, p).unwrap();
                next.insert(
                    j,
                    MemberPath::from_join(CID, history, depth, j, p, &path).unwrap(),
                );
            }
            *cur = next;
            r
        };
        let base_free: Vec<u32> = (0..cap).filter(|j| !leaves.contains(j)).collect();
        {
            let rm = [leaves[rng.below(leaves.len() as u64) as usize]];
            if !on {
                p += 1;
            }
            let r = step(&mut k, &mut cur, &rm, None, p, prev, &back, seed + 7, &mut nk);
            eid += 1;
            prev = epoch(eid);
            back = on.then(|| r.back_keys(&CID, prev));
        }
        for (j, m) in &cur {
            held.entry(*j).or_default().push(m.clone());
        }
        let base = k.clone();
        let base_cur = cur.clone();
        let base_prev = prev;
        let base_back = back.clone();
        let base_p = p;
        let mut states: Vec<KeeperTree> = Vec::new();
        let mut voided: Vec<(Id, Pair)> = Vec::new();
        let mut branch_removed: BTreeSet<u32> = BTreeSet::new();
        let mut maxp = base_p;
        for br in 0..2u64 {
            let mut kb = base.clone();
            let mut cb = base_cur.clone();
            let mut prevb = base_prev;
            let mut backb = base_back.clone();
            let mut pb = base_p;
            let ops = 1 + rng.below(3);
            for o in 0..ops {
                if !on {
                    pb += rng.below(2) as u32;
                }
                let members: Vec<u32> = cb.keys().copied().filter(|j| base_cur.contains_key(j)).collect();
                let free: Vec<u32> = base_free.iter().copied().filter(|j| !kb.is_member(*j)).collect();
                let want_join = !free.is_empty() && rng.below(3) == 0;
                let jn = want_join.then(|| (free[rng.below(free.len() as u64) as usize], nk()));
                let rm: Vec<u32> = if members.len() > 2 && (jn.is_none() || rng.below(2) == 0) {
                    vec![members[rng.below(members.len() as u64) as usize]]
                } else {
                    vec![]
                };
                if rm.is_empty() && jn.is_none() {
                    continue;
                }
                branch_removed.extend(rm.iter().copied());
                let salt = seed * 31 + br * 7 + o;
                // a plain public join, unless its period already had a rekey with history off
                let plain = jn.filter(|(jl, _)| mode == Mode::Public && !kb.join_needs_rekey(*jl, pb));
                if let Some((jl, jk)) = plain {
                    let path = kb.join(jl, &jk, pb).unwrap();
                    cb.insert(
                        jl,
                        MemberPath::from_join(CID, history, depth, jl, pb, &path).unwrap(),
                    );
                    states.push(kb.clone());
                    held.entry(jl).or_default().push(cb[&jl].clone());
                    if rm.is_empty() {
                        continue;
                    }
                    let r = step(&mut kb, &mut cb, &rm, None, pb, prevb, &backb, salt, &mut nk);
                    eid += 1;
                    prevb = epoch(eid);
                    backb = on.then(|| r.back_keys(&CID, prevb));
                    if let Some(b) = &backb {
                        voided.push((prevb, b.clone()));
                    }
                } else {
                    let r = step(&mut kb, &mut cb, &rm, jn, pb, prevb, &backb, salt, &mut nk);
                    eid += 1;
                    prevb = epoch(eid);
                    backb = on.then(|| r.back_keys(&CID, prevb));
                    if let Some(b) = &backb {
                        voided.push((prevb, b.clone()));
                    }
                }
                states.push(kb.clone());
                for (j, m) in &cb {
                    held.entry(*j).or_default().push(m.clone());
                }
            }
            maxp = maxp.max(pb);
        }
        if states.is_empty() {
            continue;
        }
        let restated: Vec<u32> = branch_removed
            .iter()
            .copied()
            .filter(|_| rng.below(2) == 0)
            .collect();
        let rp = if on { 0 } else { maxp + rng.below(2) as u32 };
        let refs: Vec<&KeeperTree> = states.iter().collect();
        // every leaf free at the base that a branch let in, named to the repair
        let joined: Vec<u32> = base_free
            .iter()
            .copied()
            .filter(|j| states.iter().any(|s| s.is_member(*j)))
            .collect();
        let mut kr = base.clone();
        let n = match kr.repair_nodes(&refs, &restated, &joined, rp) {
            Ok(v) => v.len(),
            Err(_) => {
                continue;
            }
        };
        let vd: Vec<Voided> = voided
            .iter()
            .map(|(id, b)| Voided {
                epoch: *id,
                ck: &b.0,
                hs: &b.1,
            })
            .collect();
        if on && vd.is_empty() {
            continue;
        }
        let fr: Vec<Key> = (0..n).map(|_| nk()).collect();
        let r = match kr.repair(
            &refs,
            &restated,
            &joined,
            &fr,
            &input(seed + 99, base_prev, rp, base_back.as_ref()),
            &vd,
        ) {
            Ok(r) => r,
            Err(_) => {
                continue;
            }
        };
        runs += 1;
        let after: BTreeSet<u32> = base_cur
            .keys()
            .copied()
            .filter(|j| !restated.contains(j))
            .collect();
        let rr = r.reference();
        let mut outsider_keys: Vec<Key> = Vec::new();
        for (j, vs) in &held {
            for m in vs {
                let got = m.apply_repair(&rr, &r.repair_wraps);
                if after.contains(j) {
                    let mm =
                        got.unwrap_or_else(|e| panic!("seed {seed} leaf {j} {e:?} {mode:?} {history:?}"));
                    assert_eq!(mm.keys(), &kr.path_keys(*j, rp).unwrap()[..], "seed {seed}");
                } else {
                    assert!(got.is_err(), "seed {seed} outsider {j} opened");
                    outsider_keys.extend_from_slice(m.keys());
                    outsider_keys.extend_from_slice(m.advance(rp).unwrap().keys());
                }
            }
        }
        // pre-base paths of outsiders: their keys too (a member must apply the base first)
        for (j, vs) in &pre {
            if !after.contains(j) {
                for m in vs {
                    outsider_keys.extend_from_slice(m.keys());
                }
            }
        }
        let tree: Vec<Key> = (1..2 * cap)
            .filter_map(|v| kr.key_at(v, rp).ok().map(|x| *x))
            .filter(|x| x != &[0u8; 32])
            .collect();
        for u in &outsider_keys {
            for w in &r.repair_wraps {
                assert!(w.open(u, &r.salt, &CID, &r.prev).is_err(), "seed {seed}");
            }
            assert!(!tree.contains(u), "seed {seed} outsider key in the repaired tree");
            assert_ne!(u, &*r.root);
        }
    }
    assert!(runs > 100);
}

/// a member who joins after the next rekey gets the repair epoch's CK and hs from the history chain, never its
/// root, and still opens every voided epoch's item: the items are keyed from the repair's history secret
#[test]
fn a_joiner_after_the_next_rekey_reads_the_voided_epochs() {
    let f = fork(History::On);
    let (mut k, r) = repaired(&f);
    let erep = epoch(6);
    let back = r.back_keys(&CID, erep);
    let n = k.remove_nodes(&[1]).unwrap().len();
    let r5 = k
        .remove(&[1], &keys(700, n), &input(7, erep, f.p, Some(&back)))
        .unwrap();
    let path = k.join(15, &key(801), f.p).unwrap();
    let j = MemberPath::from_join(CID, History::On, DEPTH, 15, f.p, &path).unwrap();
    assert_eq!(j.root(), &*r5.root);
    let hs5 = history_secret(j.root(), &r5.salt, &CID, &erep);
    let (ck_rep, hs_rep) = open_history_link(&hs5, &CID, &erep, &r5.history_link.unwrap()).unwrap();
    assert_eq!((*ck_rep, *hs_rep), (*back.0, *back.1));
    assert_eq!(*hs_rep, *r.history_secret);
    let ids: Vec<Id> = f.rekeys.keys().copied().collect();
    assert_eq!(r.voided.len(), ids.len());
    for (item, want) in r.voided.iter().zip(&ids) {
        let (id, ck, hs) = open_voided_link(&hs_rep, &r.salt, &CID, item).unwrap();
        assert_eq!(&id, want);
        let b = f.rekeys[&id].1.as_ref().unwrap();
        assert_eq!((*ck, *hs), (*b.0, *b.1));
        // the content key alone opens none, nor the root
        assert!(open_voided_link(&ck_rep, &r.salt, &CID, item).is_err());
        assert!(open_voided_link(&r.root, &r.salt, &CID, item).is_err());
    }
}

/// a newcomer that joined only in a voided branch is shut out when the keeper names it, even where no state
/// it passes shows the join. Leaf 11 sits beside member 10, so its join hands it node 13, a key the repair wraps
/// node 6 under: left unnamed it opens the repair, which is why a keeper that lacks a branch's joins rebuilds (7.4)
#[test]
fn a_named_branch_joiner_is_shut_out_without_its_state() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let p = if history == History::On { 0 } else { f.p };
        let mut kc = f.base.clone();
        let path = kc.join(11, &key(970), p).unwrap();
        let jc = MemberPath::from_join(CID, history, DEPTH, 11, p, &path).unwrap();
        let states: Vec<&KeeperTree> = f.states.iter().collect();
        let (_, unnamed) = repair_view(&f, &states, &JOINED);
        assert!(
            jc.apply_repair(&unnamed.reference(), &unnamed.repair_wraps)
                .is_ok()
        );
        let (_, named) = repair_view(&f, &states, &[11, 13]);
        for m in f.joiner_a.iter().chain([&jc]) {
            assert!(m.apply_repair(&named.reference(), &named.repair_wraps).is_err());
            for w in &named.repair_wraps {
                for u in m.keys().iter().chain(m.advance(f.p).unwrap().keys()) {
                    assert!(w.open(u, &named.salt, &CID, &named.prev).is_err());
                }
            }
        }
        for j in STAY {
            let m = f.held[0][&j]
                .apply_repair(&named.reference(), &named.repair_wraps)
                .unwrap();
            assert_eq!(m.root(), &*named.root);
        }
        // the joiner's state, once passed, must be named
        let mut with = states.clone();
        with.push(&kc);
        assert_eq!(
            f.base.repair_nodes(&with, &REMOVED, &JOINED, f.p).err(),
            Some(Error::Value)
        );
        f.base.repair_nodes(&with, &REMOVED, &[11, 13], f.p).unwrap();
    }
}

/// gap 2: a rollover in a voided branch is restated as the removal of its old leaf, and its new leaf is a branch
/// joiner: the old device and the new one both open nothing, the new device asks again through the door
#[test]
fn a_voided_rollover_shuts_out_both_leaves() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let on = history == History::On;
        // branch C: leaf 4 rolls over to leaf 12, a path rekey that removes 4 and joins 12
        let mut kc = f.base.clone();
        let n = kc.path_nodes(&[4], &[12]).unwrap().len();
        let p = if on { 0 } else { f.p };
        let rc = kc
            .path_rekey(
                &[4],
                &[(12, key(990))],
                &keys(950, n),
                &input(12, f.e1, p, f.b1.as_ref()),
            )
            .unwrap();
        let new_leaf =
            MemberPath::from_join(CID, history, DEPTH, 12, p, &kc.path_keys(12, p).unwrap()).unwrap();
        let old_leaf = f.at_base[&4].clone();
        let mut states: Vec<&KeeperTree> = f.states.iter().collect();
        states.push(&kc);
        let removed = [0, 4, 6, 9];
        let joined = [12, 13];
        let mut k = f.base.clone();
        let nn = k.repair_nodes(&states, &removed, &joined, f.p).unwrap().len();
        let mut vd = voided(&f);
        let bc = on.then(|| rc.back_keys(&CID, epoch(7)));
        if let Some(b) = &bc {
            vd.push(Voided {
                epoch: epoch(7),
                ck: &b.0,
                hs: &b.1,
            });
        }
        let r = k
            .repair(
                &states,
                &removed,
                &joined,
                &keys(600, nn),
                &input(6, f.e1, f.p, f.b1.as_ref()),
                &vd,
            )
            .unwrap();
        let rr = r.reference();
        let mut out: Vec<&MemberPath> = vec![&old_leaf, &new_leaf];
        out.extend(f.held.iter().filter_map(|h| h.get(&4)));
        for m in out {
            assert!(m.apply_repair(&rr, &r.repair_wraps).is_err());
            for u in m.keys() {
                for w in &r.repair_wraps {
                    assert!(w.open(u, &r.salt, &CID, &r.prev).is_err());
                }
            }
        }
        for j in STAY.iter().filter(|j| **j != 4) {
            let m = f.held[0][j].apply_repair(&rr, &r.repair_wraps).unwrap();
            assert_eq!(m.root(), &*r.root);
        }
    }
}

struct OneRekey(Id, kryfo_ktk::rekey::RekeyHeader, kryfo_ktk::sig::PublicKey);

impl kryfo_ktk::part::Held for OneRekey {
    fn rekey(&self, id: &Id) -> Option<(kryfo_ktk::rekey::RekeyHeader, kryfo_ktk::sig::PublicKey)> {
        (*id == self.0).then(|| (self.1.clone(), self.2))
    }
    fn term_key(&self, _: u16, _: u32, _: &[u8; 8]) -> Option<kryfo_ktk::sig::PublicKey> {
        None
    }
}

/// a repair that leaves no member wraps nothing and its parts could never check: refused before the tree
/// changes, the keeper rebuilds
#[test]
fn a_repair_with_no_member_left_is_refused() {
    for history in [History::On, History::Off] {
        let f = fork(history);
        let states: Vec<&KeeperTree> = f.states.iter().collect();
        let all: Vec<u32> = (0..11).collect();
        let mut k = f.base.clone();
        let before = k.to_bytes();
        let got = k.repair_nodes(&states, &all, &JOINED, f.p);
        assert_eq!(got.as_ref().err(), Some(&Error::Value), "{history:?}");
        let n = got.map_or(1, |v| v.len());
        let r = k.repair(
            &states,
            &all,
            &JOINED,
            &keys(600, n),
            &input(6, f.e1, f.p, f.b1.as_ref()),
            &voided(&f),
        );
        assert_eq!(r.err(), Some(Error::Value));
        assert_eq!(*k.to_bytes(), *before);
    }
}

/// kind 2 counts (8.1): at least one wrap, and one to wrap count + 1 parts (the type 7 part holds no wrap)
#[test]
fn a_repair_header_counts_its_parts() {
    use kryfo_ktk::rekey::RekeyHeader;
    let (_, r) = repaired(&fork(History::On));
    let hd = r.header(5, [0u8; 32]);
    for (w, p, ok) in [
        (0, 0, false),
        (1, 0, false),
        (0, 1, false),
        (1, 1, true),
        (1, 2, true),
        (1, 3, false),
        (3, 4, true),
        (3, 5, false),
        (300, 1, true),
    ] {
        let mut x = hd.clone();
        x.wrap_count = w;
        x.part_count = p;
        assert_eq!(RekeyHeader::parse(&x.encode()).is_ok(), ok, "wraps {w} parts {p}");
    }
}

/// a lone kind 2 part is taken only under a header that counts one part
#[test]
fn a_lone_repair_part_needs_a_count_of_one() {
    use kryfo_ktk::part;
    let f = fork(History::Off);
    let (_, r) = repaired(&f);
    let bodies = part::rekey_bodies(&r).unwrap();
    assert_eq!(bodies.len(), 1);
    let tk = kryfo_ktk::sig::Keypair::from_seed(&[0x31; 32]);
    let id = key(77_777);
    let parts = part::build_all(&CID, &id, 0, &bodies, &[], &tk).unwrap();
    let hd = r.header(5, [0u8; 32]);
    assert_eq!(hd.part_count, 1);
    let ok = OneRekey(id, hd.clone(), tk.public());
    assert!(part::check(&parts[0], None, &CID, &ok).unwrap().full().is_some());
    let mut zero = hd;
    zero.part_count = 0;
    let held = OneRekey(id, zero, tk.public());
    assert_eq!(
        part::check(&parts[0], None, &CID, &held).err(),
        Some(Error::Value)
    );
}

/// the part count is the one repair() made, whatever the fields say later
#[test]
fn the_header_keeps_the_part_count_the_repair_made() {
    use kryfo_ktk::epoch::VOIDED_LEN;
    for history in [History::On, History::Off] {
        let (_, r) = repaired(&fork(history));
        let want = kryfo_ktk::part::rekey_bodies(&r).unwrap().len();
        assert_eq!(usize::from(r.header(5, [0u8; 32]).part_count), want);
        let mut x = r.clone();
        x.voided = vec![[0u8; VOIDED_LEN]; 65];
        assert_eq!(
            usize::from(x.header(5, [0u8; 32]).part_count),
            want,
            "{history:?}"
        );
    }
}

/// a member takes no more wraps than the header counts
#[test]
fn a_member_takes_no_more_wraps_than_the_header_counts() {
    use kryfo_ktk::wrap::RepairWrap;
    for history in [History::On, History::Off] {
        let f = fork(history);
        let (_, r) = repaired(&f);
        let m = &f.held[0][&1];
        assert!(m.apply_repair(&r.reference(), &r.repair_wraps).is_ok());
        let mut ws = r.repair_wraps.clone();
        ws.push(RepairWrap {
            child: u32::MAX,
            hint: [0; 4],
            ct: [0; 48],
        });
        assert_eq!(
            m.apply_repair(&r.reference(), &ws).err(),
            Some(Error::Cap),
            "{history:?}"
        );
    }
}

/// wraps of one child under two versions with one key hint go by their ciphertext (8.3): two keys with one
/// hint from a birthday search, set as node 2 in the base and in a voided state through the keeper blob
#[test]
fn a_hint_tie_goes_by_ciphertext() {
    use kryfo_ktk::wrap::key_hint;
    let mut seen: std::collections::HashMap<[u8; 4], Key> = std::collections::HashMap::new();
    let mut ties = Vec::new();
    let mut i = 0u64;
    while ties.len() < 16 {
        let k = key(1_000_000 + i);
        i += 1;
        if let Some(o) = seen.insert(key_hint(&k), k) {
            ties.push((o, k));
        }
    }
    let (k0, _) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::Off,
        2,
        &[0, 1, 2, 3],
        &keys(100, 3 + 4),
        &input(1, key(900), 0, None),
    )
    .unwrap();
    // blob: version, cid, type, depth, period, the leaf map (1 B), then per node its period and key
    let with = |v: &Key| {
        let mut b = k0.to_bytes().to_vec();
        let at = 40 + 36 + 4;
        b[at..at + 32].copy_from_slice(v);
        KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &b).unwrap()
    };
    let mut told = 0;
    for (a, b) in &ties {
        let base = with(a);
        let state = with(b);
        let mut k = base.clone();
        let n = k.repair_nodes(&[&state], &[], &[], 0).unwrap();
        assert_eq!(n, [1, 2]);
        let r = k
            .repair(
                &[&state],
                &[],
                &[],
                &keys(600, 2),
                &input(6, key(901), 0, None),
                &[],
            )
            .unwrap();
        let enc: Vec<_> = r.repair_wraps.iter().map(|w| w.encode()).collect();
        assert!(enc.windows(2).all(|w| w[0] < w[1]));
        let two: Vec<_> = r.repair_wraps.iter().filter(|w| w.child == 2).collect();
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].hint, two[1].hint);
        // the tie where key order and ciphertext order differ
        let lo = if a < b { a } else { b };
        let first_is_lo = two[0].open(lo, &r.salt, &CID, &r.prev).is_ok();
        if !first_is_lo {
            told += 1;
        }
        // a member holding either version opens it
        for v in [a, b] {
            let t = with(v);
            let m = MemberPath::from_join(CID, History::Off, 2, 0, 0, &t.path_keys(0, 0).unwrap()).unwrap();
            assert_eq!(
                m.apply_repair(&r.reference(), &r.repair_wraps).unwrap().root(),
                &*r.root
            );
        }
    }
    assert!(told > 0);
}

/// FK-6 and 8.2: a removal at or below the base whose path rekey went out only in a voided branch is pending,
/// not restated. the repair names it too, so the removed member opens no fresh key; named by the restated
/// removals alone it would be a member again and open the repair with the leaf key it held (the model's
/// restated-only trace: 4 leaves, members 0 to 2, branch A removes leaf 0)
#[test]
fn a_pending_removal_is_shut_out_by_the_repair() {
    for history in [History::On, History::Off] {
        let on = history == History::On;
        let per = |p: u32| if on { 0 } else { p };
        let leaves = [0u32, 1, 2];
        let (base, r0) = KeeperTree::first_keying(
            CID,
            Mode::Private,
            history,
            2,
            &leaves,
            &keys(1_100, 7),
            &input(1, key(905), 0, None),
        )
        .unwrap();
        let e0 = epoch(20);
        let b0 = on.then(|| r0.back_keys(&CID, e0));
        let held: BTreeMap<u32, MemberPath> = leaves
            .iter()
            .map(|&j| {
                let leaf = base.leaf_key(j).unwrap();
                let m = MemberPath::from_first_keying(CID, history, &r0.reference(), j, &leaf, &r0.wraps)
                    .unwrap();
                (j, m)
            })
            .collect();
        let mut ka = base.clone();
        let n = ka.remove_nodes(&[0]).unwrap().len();
        let ra = ka
            .remove(&[0], &keys(1_200, n), &input(2, e0, per(1), b0.as_ref()))
            .unwrap();
        let ba = on.then(|| ra.back_keys(&CID, epoch(21)));
        let vd: Vec<Voided> = ba
            .iter()
            .map(|b| Voided {
                epoch: epoch(21),
                ck: &b.0,
                hs: &b.1,
            })
            .collect();
        let states = [&ka];
        let repair = |removed: &[u32]| {
            let mut k = base.clone();
            let n = k.repair_nodes(&states, removed, &[], per(2)).unwrap().len();
            k.repair(
                &states,
                removed,
                &[],
                &keys(1_300, n),
                &input(3, e0, per(2), b0.as_ref()),
                &vd,
            )
            .unwrap()
        };
        // restated only: leaf 0 is no restated removal, so it is a member again (the finding)
        let loose = repair(&[]);
        assert_eq!(
            held[&0]
                .apply_repair(&loose.reference(), &loose.repair_wraps)
                .unwrap()
                .root(),
            &*loose.root
        );
        // restated and pending: shut out
        let removed = base.repair_removals(&[], &[0]).unwrap();
        assert_eq!(removed, [0]);
        let r = repair(&removed);
        let rr = r.reference();
        let m0 = &held[&0];
        assert!(m0.apply_repair(&rr, &r.repair_wraps).is_err());
        for w in &r.repair_wraps {
            for u in m0.keys().iter().chain(m0.advance(per(2)).unwrap().keys()) {
                assert!(w.open(u, &r.salt, &CID, &r.prev).is_err());
            }
        }
        for j in [1, 2] {
            let m = held[&j].apply_repair(&rr, &r.repair_wraps).unwrap();
            assert_eq!(m.root(), &*r.root);
        }
    }
}

/// the repair's removals: the restated ones and the pending ones, ascending, once each. a pending leaf a
/// rekey on the base line already removed is out and left aside; a restated one that is no member is refused
#[test]
fn repair_removals_join_the_restated_and_the_pending() {
    let f = fork(History::Off);
    assert_eq!(f.base.repair_removals(&[9, 6], &[0, 6]).unwrap(), [0, 6, 9]);
    assert_eq!(f.base.repair_removals(&[], &[11, 3]).unwrap(), [3]);
    assert_eq!(f.base.repair_removals(&[11], &[]).err(), Some(Error::NotHeld));
    assert_eq!(f.base.repair_removals(&[], &[]).unwrap(), Vec::<u32>::new());
}
