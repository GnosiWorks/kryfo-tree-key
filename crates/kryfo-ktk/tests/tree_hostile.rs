//! hostile bytes and misuse at the tree's boundary: refusals by code, no panics, no state change on error.

use kryfo_ktk::Error;
use kryfo_ktk::epoch::{Key, MAX_PATH_TICKS, MAX_TICKS};
use kryfo_ktk::label::h;
use kryfo_ktk::rekey::RekeyHeader;
use kryfo_ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput, RekeyRef};
use kryfo_ktk::wrap::{self, Wrap};

const CID: [u8; 32] = [9u8; 32];

fn key(i: u64) -> Key {
    h(&[b"hostile", &i.to_be_bytes()])
}

fn keys(from: u64, n: usize) -> Vec<Key> {
    (0..n as u64).map(|i| key(from + i)).collect()
}

fn input(i: u64, period: u32) -> RekeyInput<'static> {
    RekeyInput {
        salt: key(i)[..16].try_into().unwrap(),
        prev: key(i + 1),
        period,
        back: None,
    }
}

/// depth 3, leaves 0 to 5 taken; members built from the first keying
fn setup() -> (KeeperTree, Rekey, Vec<MemberPath>) {
    let leaves = [0u32, 1, 2, 3, 4, 5];
    let (k, r) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::Off,
        3,
        &leaves,
        &keys(100, 15),
        &input(1, 0),
    )
    .unwrap();
    let ms = leaves
        .iter()
        .map(|&j| {
            MemberPath::from_first_keying(
                CID,
                History::Off,
                &r.reference(),
                j,
                &k.leaf_key(j).unwrap(),
                &r.wraps,
            )
            .unwrap()
        })
        .collect();
    (k, r, ms)
}

fn flips(b: &[u8], mut f: impl FnMut(&[u8])) {
    for n in 0..b.len() {
        f(&b[..n]);
    }
    let mut c = b.to_vec();
    for i in 0..c.len() {
        for bit in [0x01u8, 0x80] {
            c[i] ^= bit;
            f(&c);
            c[i] ^= bit;
        }
    }
    let mut longer = b.to_vec();
    longer.push(0);
    f(&longer);
}

#[test]
fn rekey_header_bytes() {
    let (mut k, _, _) = setup();
    let r = k.remove(&[2], &keys(200, 3), &input(3, 0)).unwrap();
    for link in [None, Some([5u8; 80])] {
        let mut hd = r.header(7, [1; 32]);
        hd.history_link = link;
        let body = hd.encode();
        assert_eq!(RekeyHeader::parse(&body).unwrap(), hd);
        flips(&body, |b| {
            if let Ok(p) = RekeyHeader::parse(b) {
                assert_eq!(p.encode(), b);
            }
        });
    }
    let mut hd = r.header(1, [0; 32]);
    for (kind, ok) in [
        (0u8, false),
        (1, true),
        (2, true),
        (3, true),
        (4, false),
        (5, false),
    ] {
        hd.kind = kind;
        assert_eq!(RekeyHeader::parse(&hd.encode()).is_ok(), ok, "kind {kind}");
    }
    hd.kind = 1;
    for (depth, ok) in [(0u8, false), (1, true), (18, true), (19, false)] {
        hd.depth = depth;
        assert_eq!(RekeyHeader::parse(&hd.encode()).is_ok(), ok, "depth {depth}");
    }
    hd.depth = 3;
    hd.part_count = 0;
    assert_eq!(RekeyHeader::parse(&hd.encode()), Err(Error::Value));
    let mut b = r.header(1, [0; 32]).encode();
    b[108] = 47;
    assert!(RekeyHeader::parse(&b).is_err());
}

#[test]
fn wrap_items_bytes() {
    let w = |c: u32| Wrap {
        child: c,
        ct: [3; 48],
    };
    let enc = |ws: &[Wrap]| ws.iter().flat_map(|x| x.encode()).collect::<Vec<u8>>();
    assert_eq!(wrap::parse_items(&enc(&[w(2), w(3), w(15)]), 3).unwrap().len(), 3);
    assert_eq!(
        wrap::parse_items(&enc(&[w(3), w(2)]), 3).err(),
        Some(Error::Order)
    );
    assert_eq!(
        wrap::parse_items(&enc(&[w(2), w(2)]), 3).err(),
        Some(Error::Order)
    );
    assert_eq!(wrap::parse_items(&enc(&[w(1)]), 3).err(), Some(Error::Value));
    assert_eq!(wrap::parse_items(&enc(&[w(0)]), 3).err(), Some(Error::Value));
    assert_eq!(wrap::parse_items(&enc(&[w(16)]), 3).err(), Some(Error::Value));
    assert_eq!(wrap::parse_items(&enc(&[w(2)]), 19).err(), Some(Error::Value));
    assert_eq!(wrap::parse_items(&[0; 51], 3).err(), Some(Error::Truncated));
    assert_eq!(wrap::parse_items(&vec![0; 65_537], 3).err(), Some(Error::Cap));
    assert!(wrap::parse_items(&[], 3).unwrap().is_empty());
    for c in [0u32, 1, 2, 63, 64, 127, 128, u32::MAX] {
        let _ = wrap::bucket(c);
    }
    assert_eq!(wrap::bucket(127), 0xFF);
    assert_eq!(wrap::bucket(128), 0);
    assert_eq!(wrap::bucket(255), 63);
    assert_eq!(wrap::bucket(511), 63);
}

#[test]
fn blobs() {
    let (k, _, ms) = setup();
    let kb = k.to_bytes();
    assert_eq!(
        KeeperTree::from_bytes(&[8; 32], Mode::Public, History::Off, &kb).err(),
        Some(Error::Blob)
    );
    flips(&kb, |b| {
        if let Ok(t) = KeeperTree::from_bytes(&CID, Mode::Public, History::Off, b) {
            assert_eq!(&t.to_bytes()[..], b);
            // a blob that loads keeps who is a member
            assert_eq!(t.members(), k.members());
            for j in 0..k.capacity() {
                assert_eq!(t.is_member(j), k.is_member(j), "leaf {j}");
                // a free leaf holds no key
                if !t.is_member(j) {
                    assert_eq!(*t.key_at(k.capacity() + j, 0).unwrap(), [0; 32]);
                }
            }
        }
    });
    // depth 2: four leaves, so the leaf map byte after the 39 B head has four spare bits
    let (k2, _) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::Off,
        2,
        &[1, 2],
        &keys(500, 7),
        &input(1, 0),
    )
    .unwrap();
    let b2 = k2.to_bytes();
    assert_eq!(b2[39], 0b0110);
    for bit in 4..8 {
        let mut x = b2.to_vec();
        x[39] |= 1 << bit;
        assert_eq!(
            KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &x).err(),
            Some(Error::Reserved)
        );
    }
    let mb = ms[0].to_bytes();
    assert_eq!(
        MemberPath::from_bytes(&[8; 32], History::Off, &mb).err(),
        Some(Error::Blob)
    );
    flips(&mb, |b| {
        if let Ok(m) = MemberPath::from_bytes(&CID, History::Off, b) {
            assert_eq!(&m.to_bytes()[..], b);
        }
    });
    let mut bad = mb.to_vec();
    bad[34] = 19;
    assert!(MemberPath::from_bytes(&CID, History::Off, &bad).is_err());
}

/// a received period more than MAX_PATH_TICKS ahead of the member's is Period before any tick (2.4); the
/// keeper's own keys tick past it, and the member gets there in steps, then takes the rekey
#[test]
fn a_path_moves_at_most_the_path_cap_per_call() {
    let (mut k, _, ms) = setup();
    let m = &ms[0];
    let far = 2 * MAX_PATH_TICKS + 5;
    let r = k.remove(&[2], &keys(500, 3), &input(11, far)).unwrap();
    let rr = r.reference();
    assert_eq!(m.advance(MAX_PATH_TICKS + 1).err(), Some(Error::Period));
    assert_eq!(m.apply(&rr, &r.wraps).err(), Some(Error::Period));
    assert_eq!(
        m.apply_digest(3, MAX_PATH_TICKS + 1, &[0; 16], &[0; 32], &[0; 16], &[])
            .err(),
        Some(Error::Period)
    );
    let a = m.advance(MAX_PATH_TICKS).unwrap();
    assert_eq!(a.apply(&rr, &r.wraps).err(), Some(Error::Period));
    let b = a.advance(2 * MAX_PATH_TICKS).unwrap();
    let c = b.apply(&rr, &r.wraps).unwrap();
    assert_eq!(c.period(), far);
    assert_eq!(c.root(), &*k.key_at(1, far).unwrap());
}

#[test]
fn member_refuses_bad_rekeys() {
    let (mut k, _, ms) = setup();
    let r = k.remove(&[2], &keys(300, 3), &input(5, 0)).unwrap();
    let m = &ms[0];
    let rr = r.reference();
    assert!(m.apply(&rr, &r.wraps).is_ok());
    // every single byte of every wrap
    for i in 0..r.wraps.len() {
        for j in 0..48 {
            let mut ws = r.wraps.clone();
            ws[i].ct[j] ^= 1;
            let on_path = m.nodes().contains(&ws[i].child);
            assert_eq!(m.apply(&rr, &ws).is_ok(), !on_path);
        }
    }
    let mut dup = r.wraps.clone();
    dup.push(r.wraps[0].clone());
    assert_eq!(m.apply(&rr, &dup).err(), Some(Error::Order));
    assert!(m.apply(&rr, &[]).is_err());
    let mut x = rr;
    x.kcv[0] ^= 1;
    assert_eq!(m.apply(&x, &r.wraps).err(), Some(Error::Kcv));
    for kind in [0u8, 2, 3, 5, 255] {
        let mut x = rr;
        x.kind = kind;
        assert!(m.apply(&x, &r.wraps).is_err());
    }
    for depth in [0u8, 2, 4, 18, 19, 255] {
        let mut x = rr;
        x.depth = depth;
        assert!(m.apply(&x, &r.wraps).is_err());
    }
    let mut x = rr;
    x.prev[0] ^= 1;
    assert_eq!(m.apply(&x, &r.wraps).err(), Some(Error::Aead));
    let mut x = rr;
    x.salt[0] ^= 1;
    assert_eq!(m.apply(&x, &r.wraps).err(), Some(Error::Aead));
    // a period jump past the tick cap, and a period before the member's
    let later = m.advance(5).unwrap();
    assert_eq!(later.apply(&rr, &r.wraps).err(), Some(Error::Period));
    let mut x = rr;
    x.period = MAX_TICKS + 1;
    assert_eq!(m.apply(&x, &r.wraps).err(), Some(Error::Period));
    assert_eq!(m.advance(MAX_TICKS + 1).err(), Some(Error::Period));
    // the removed member sees its sibling's wrap and nothing for itself
    assert_eq!(ms[2].apply(&rr, &r.wraps).err(), Some(Error::NotHeld));
    // a grow with the wrong depth or no wrap for node 2
    let g = k.grow(&keys(400, 16), &input(7, 0)).unwrap();
    let mut x = g.reference();
    assert!(ms[1].apply(&x, &[]).is_err());
    x.depth = 5;
    assert_eq!(ms[1].apply(&x, &g.wraps).err(), Some(Error::Value));
}

#[test]
fn rebuild_entry_refusals() {
    let (k, r, _) = setup();
    let rr = r.reference();
    let lk = k.leaf_key(1).unwrap();
    assert!(MemberPath::from_first_keying(CID, History::Off, &rr, 1, &lk, &r.wraps).is_ok());
    assert_eq!(
        MemberPath::from_first_keying(CID, History::Off, &rr, 1, &key(1), &r.wraps).err(),
        Some(Error::Aead)
    );
    assert_eq!(
        MemberPath::from_first_keying(CID, History::Off, &rr, 8, &lk, &r.wraps).err(),
        Some(Error::Value)
    );
    assert_eq!(
        MemberPath::from_first_keying(CID, History::Off, &rr, 1, &lk, &r.wraps[..3]).err(),
        Some(Error::NotHeld)
    );
    let mut x = rr;
    x.kind = 1;
    assert_eq!(
        MemberPath::from_first_keying(CID, History::Off, &x, 1, &lk, &r.wraps).err(),
        Some(Error::Value)
    );
    let mut x: RekeyRef = rr;
    x.depth = 19;
    assert!(MemberPath::from_first_keying(CID, History::Off, &x, 1, &lk, &r.wraps).is_err());
    assert!(MemberPath::from_join(CID, History::Off, 3, 8, 0, &keys(0, 4)).is_err());
    assert!(MemberPath::from_join(CID, History::Off, 3, 7, 0, &keys(0, 3)).is_err());
    assert!(MemberPath::from_join(CID, History::Off, 0, 0, 0, &keys(0, 1)).is_err());
    assert!(MemberPath::from_join(CID, History::Off, 19, 0, 0, &keys(0, 20)).is_err());
}

#[test]
fn keeper_misuse_changes_nothing() {
    let (mut k, _, _) = setup();
    k.advance(4).unwrap();
    let before = k.to_bytes();
    let same = |k: &KeeperTree| assert_eq!(&k.to_bytes()[..], &before[..]);
    assert_eq!(
        k.remove(&[3, 2], &keys(0, 3), &input(9, 4)).err(),
        Some(Error::Order)
    );
    assert_eq!(
        k.remove(&[2, 2], &keys(0, 3), &input(9, 4)).err(),
        Some(Error::Order)
    );
    assert_eq!(k.remove(&[], &[], &input(9, 4)).err(), Some(Error::Order));
    assert_eq!(
        k.remove(&[6], &keys(0, 3), &input(9, 4)).err(),
        Some(Error::NotHeld)
    );
    assert_eq!(
        k.remove(&[99], &keys(0, 3), &input(9, 4)).err(),
        Some(Error::NotHeld)
    );
    assert_eq!(
        k.remove(&[2], &keys(0, 2), &input(9, 4)).err(),
        Some(Error::Value)
    );
    assert_eq!(
        k.remove(&[2], &keys(0, 3), &input(9, 3)).err(),
        Some(Error::Period)
    );
    assert_eq!(
        k.remove(&[2], &keys(0, 3), &input(9, MAX_TICKS + 5)).err(),
        Some(Error::Period)
    );
    assert_eq!(k.join(2, &key(1), 4).err(), Some(Error::Value));
    assert_eq!(k.join(8, &key(1), 4).err(), Some(Error::Value));
    assert_eq!(k.join(6, &[0; 32], 4).err(), Some(Error::Value));
    assert_eq!(k.join(6, &key(1), 3).err(), Some(Error::Period));
    assert_eq!(k.grow(&keys(0, 15), &input(9, 4)).err(), Some(Error::Value));
    assert_eq!(k.grow(&keys(0, 16), &input(9, 3)).err(), Some(Error::Period));
    assert_eq!(k.rebuild(&keys(0, 14), &input(9, 4)).err(), Some(Error::Value));
    assert_eq!(k.advance(3).err(), Some(Error::Period));
    assert_eq!(k.path_keys(6, 4).err(), Some(Error::NotHeld));
    assert_eq!(k.leaf_key(7).err(), Some(Error::NotHeld));
    assert!(k.key_at(0, 4).is_err());
    assert!(k.key_at(16, 4).is_err());
    // path rekeys with joins: a member, an unsorted or repeated list, out of range, a zero key, a short
    // fresh list, an old period
    let pr = |k: &mut KeeperTree, rm: &[u32], j: &[(u32, Key)], n: usize, p: u32| {
        k.path_rekey(rm, j, &keys(0, n), &input(9, p)).err()
    };
    assert_eq!(pr(&mut k, &[], &[], 0, 4), Some(Error::Order));
    assert_eq!(pr(&mut k, &[], &[(2, key(1))], 3, 4), Some(Error::Value));
    assert_eq!(pr(&mut k, &[], &[(8, key(1))], 3, 4), Some(Error::Value));
    assert_eq!(
        pr(&mut k, &[], &[(7, key(1)), (6, key(2))], 4, 4),
        Some(Error::Order)
    );
    assert_eq!(
        pr(&mut k, &[], &[(6, key(1)), (6, key(2))], 3, 4),
        Some(Error::Order)
    );
    assert_eq!(pr(&mut k, &[], &[(6, [0; 32])], 3, 4), Some(Error::Value));
    assert_eq!(pr(&mut k, &[2], &[(6, key(1))], 4, 4), Some(Error::Value));
    assert_eq!(pr(&mut k, &[2], &[(2, key(1))], 3, 4), Some(Error::Value));
    assert_eq!(pr(&mut k, &[6], &[(7, key(1))], 3, 4), Some(Error::NotHeld));
    assert_eq!(pr(&mut k, &[], &[(6, key(1))], 3, 3), Some(Error::Period));
    assert_eq!(k.path_nodes(&[2], &[6]).unwrap(), [1, 2, 3, 5, 7]);
    same(&k);
    assert!(
        KeeperTree::first_keying(
            CID,
            Mode::Public,
            History::Off,
            3,
            &[1, 0],
            &keys(0, 15),
            &input(1, 0)
        )
        .is_err()
    );
    assert!(
        KeeperTree::first_keying(
            CID,
            Mode::Public,
            History::Off,
            3,
            &[8],
            &keys(0, 15),
            &input(1, 0)
        )
        .is_err()
    );
    assert!(KeeperTree::first_keying(CID, Mode::Public, History::Off, 19, &[0], &[], &input(1, 0)).is_err());
    assert!(
        KeeperTree::first_keying(
            CID,
            Mode::Public,
            History::Off,
            3,
            &[0],
            &keys(0, 14),
            &input(1, 0)
        )
        .is_err()
    );
    // a private tree takes joiners only in a path rekey
    let (mut pk, _) = KeeperTree::first_keying(
        CID,
        Mode::Private,
        History::Off,
        3,
        &[0, 5],
        &keys(0, 15),
        &input(1, 0),
    )
    .unwrap();
    let pb = pk.to_bytes();
    assert_eq!(pk.join(6, &key(1), 0).err(), Some(Error::Value));
    assert_eq!(&pk.to_bytes()[..], &pb[..]);
    assert_eq!(pk.mode(), Mode::Private);
    assert_eq!(
        KeeperTree::from_bytes(&CID, Mode::Private, History::Off, &pb)
            .unwrap()
            .mode(),
        Mode::Private
    );
    assert_eq!(Mode::from_community_type(1), Ok(Mode::Private));
    assert_eq!(Mode::from_community_type(2), Ok(Mode::Public));
    assert_eq!(Mode::from_community_type(3), Ok(Mode::Public));
    for t in [0u8, 4, 0xff] {
        assert_eq!(Mode::from_community_type(t), Err(Error::Value));
    }
    // a full tree has no free leaf
    let (mut f, _) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::Off,
        1,
        &[0, 1],
        &keys(0, 3),
        &input(1, 0),
    )
    .unwrap();
    assert_eq!(f.free_leaf(0).err(), Some(Error::Cap));
    let r = f.remove(&[0, 1], &keys(0, 1), &input(2, 0)).unwrap();
    assert!(r.wraps.is_empty());
    assert_eq!(f.members(), 0);
    assert!([0, 1].contains(&f.free_leaf(12345).unwrap()));
}

/// an occupied leaf never takes a zero fresh key: a blob would read it back as a free leaf
#[test]
fn zero_leaf_key_refused_at_rebuild() {
    let mut f = keys(100, 15);
    f[8 + 2 - 1] = [0; 32];
    assert_eq!(
        KeeperTree::first_keying(CID, Mode::Public, History::Off, 3, &[0, 2], &f, &input(1, 0)).err(),
        Some(Error::Value)
    );
    // a free leaf's fresh key is dropped, so a zero there is fine
    let mut g = keys(100, 15);
    g[8 + 5 - 1] = [0; 32];
    let (mut k, _) =
        KeeperTree::first_keying(CID, Mode::Public, History::Off, 3, &[0, 2], &g, &input(1, 0)).unwrap();
    let before = k.to_bytes();
    assert_eq!(k.rebuild(&f, &input(3, 0)).err(), Some(Error::Value));
    assert_eq!(&k.to_bytes()[..], &before[..]);
}

#[test]
fn grow_map_refuses_ids_out_of_range() {
    use kryfo_ktk::tree::grow_map;
    assert_eq!(grow_map(1), Ok(2));
    assert_eq!(grow_map(5), Ok(9));
    assert_eq!(grow_map((1 << 18) - 1), Ok((1 << 18) - 1 + (1 << 17)));
    for v in [0u32, 1 << 18, 1 << 31, u32::MAX] {
        assert_eq!(grow_map(v), Err(Error::Value), "node {v}");
    }
}

/// the history link and a voided epoch link for the same id never share a key
#[test]
fn history_and_voided_links_use_their_own_keys() {
    use kryfo_ktk::epoch::{open_history_link, open_voided_link, seal_history_link, seal_voided_link};
    let (root, salt, id, ck) = (key(1), [2u8; 16], key(3), key(4));
    let hs = kryfo_ktk::epoch::history_secret(&root, &salt, &CID, &id);
    let h = seal_history_link(&hs, &CID, &id, &ck, &key(5));
    let v = seal_voided_link(&root, &salt, &CID, &id, &ck, &key(5));
    assert_ne!(&h[..], &v[32..]);
    let mut as_voided = [0u8; 112];
    as_voided[..32].copy_from_slice(&id);
    as_voided[32..].copy_from_slice(&h);
    assert_eq!(
        open_voided_link(&root, &salt, &CID, &as_voided).err(),
        Some(Error::Aead)
    );
    let mut as_history = [0u8; 80];
    as_history.copy_from_slice(&v[32..]);
    assert_eq!(
        open_history_link(&hs, &CID, &id, &as_history).err(),
        Some(Error::Aead)
    );
    let (_, c, b) = open_voided_link(&root, &salt, &CID, &v).unwrap();
    assert_eq!((*c, *b), (ck, key(5)));
}

/// history on or off comes from the genesis: the link goes with it exactly, and with it on every period is 0
#[test]
fn history_setting_rules_keeper() {
    assert_eq!(History::from_genesis(0), Ok(History::Off));
    assert_eq!(History::from_genesis(1), Ok(History::On));
    assert_eq!(History::from_genesis(2), Err(Error::Value));
    let (ck, hs) = (key(50), key(51));
    let with = |i: u64, p: u32| RekeyInput {
        back: Some(Back { ck: &ck, hs: &hs }),
        ..input(i, p)
    };
    let f = keys(100, 15);
    for (mode, history) in [
        (Mode::Public, History::Off),
        (Mode::Public, History::On),
        (Mode::Private, History::Off),
        (Mode::Private, History::On),
    ] {
        // the first keying has no previous epoch, so no link in either setting
        assert_eq!(
            KeeperTree::first_keying(CID, mode, history, 3, &[0, 1, 5], &f, &with(1, 0)).err(),
            Some(Error::Value)
        );
        let (mut k, _) =
            KeeperTree::first_keying(CID, mode, history, 3, &[0, 1, 5], &f, &input(1, 0)).unwrap();
        let before = k.to_bytes();
        let (good, bad) = if history == History::On {
            (with(3, 0), input(3, 0))
        } else {
            (input(3, 0), with(3, 0))
        };
        let n = k.path_nodes(&[1], &[6]).unwrap().len();
        let joined = [(6u32, key(60))];
        let jn: &[(u32, Key)] = if mode == Mode::Private { &joined } else { &[] };
        let n = if jn.is_empty() {
            k.remove_nodes(&[1]).unwrap().len()
        } else {
            n
        };
        assert_eq!(
            k.path_rekey(&[1], jn, &keys(200, n), &bad).err(),
            Some(Error::Value)
        );
        assert_eq!(
            k.grow(&keys(300, k.grow_fresh_count()), &bad).err(),
            Some(Error::Value)
        );
        assert_eq!(k.rebuild(&keys(400, 15), &bad).err(), Some(Error::Value));
        assert_eq!(&k.to_bytes()[..], &before[..]);
        let r = k.path_rekey(&[1], jn, &keys(200, n), &good).unwrap();
        assert_eq!(r.history_link.is_some(), history == History::On);
        assert_eq!(
            r.header(1, [0; 32]).encode().len(),
            if history == History::On { 189 } else { 109 }
        );
        if history == History::On {
            let before = k.to_bytes();
            for p in [1u32, 7] {
                assert_eq!(
                    k.remove(&[0], &keys(500, 3), &with(9, p)).err(),
                    Some(Error::Period)
                );
                assert_eq!(k.rebuild(&keys(400, 15), &with(9, p)).err(), Some(Error::Period));
                assert_eq!(
                    k.grow(&keys(600, k.grow_fresh_count()), &with(9, p)).err(),
                    Some(Error::Period)
                );
                assert_eq!(k.advance(p).err(), Some(Error::Period));
                assert_eq!(k.path_keys(0, p).err(), Some(Error::Period));
                assert_eq!(k.path_keys(5, p).err(), Some(Error::Period));
                assert_eq!(k.key_at(1, p).err(), Some(Error::Period));
                if mode == Mode::Public {
                    assert_eq!(k.join(7, &key(70), p).err(), Some(Error::Period));
                }
            }
            assert_eq!(&k.to_bytes()[..], &before[..]);
            assert_eq!(
                KeeperTree::first_keying(CID, mode, history, 3, &[0], &f, &input(1, 4)).err(),
                Some(Error::Period)
            );
        }
    }
    // a history-off blob at a later period does not load as history on
    let (mut k, _) =
        KeeperTree::first_keying(CID, Mode::Public, History::Off, 3, &[0, 1], &f, &input(1, 0)).unwrap();
    k.advance(5).unwrap();
    let b = k.to_bytes();
    assert!(KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &b).is_ok());
    assert_eq!(
        KeeperTree::from_bytes(&CID, Mode::Public, History::On, &b).err(),
        Some(Error::Period)
    );
}

/// a member takes a link exactly when history is on, and with it on only period 0
#[test]
fn history_setting_rules_member() {
    let f = keys(100, 15);
    let (ck, hs) = (key(50), key(51));
    for history in [History::Off, History::On] {
        let (mut k, r0) =
            KeeperTree::first_keying(CID, Mode::Public, history, 3, &[0, 1, 5], &f, &input(1, 0)).unwrap();
        let lk = k.leaf_key(0).unwrap();
        // a first keying ref with a link, or a later rebuild without the right link, is refused
        let mut linked = r0.reference();
        linked.link = true;
        assert_eq!(
            MemberPath::from_first_keying(CID, history, &linked, 0, &lk, &r0.wraps).err(),
            Some(Error::Value)
        );
        let m = MemberPath::from_first_keying(CID, history, &r0.reference(), 0, &lk, &r0.wraps).unwrap();
        let on = history == History::On;
        let inp = RekeyInput {
            back: if on { Some(Back { ck: &ck, hs: &hs }) } else { None },
            ..input(3, 0)
        };
        let r = k.remove(&[1], &keys(200, 3), &inp).unwrap();
        let mut flipped = r.reference();
        flipped.link = !flipped.link;
        assert_eq!(m.apply(&flipped, &r.wraps).err(), Some(Error::Value));
        let m = m.apply(&r.reference(), &r.wraps).unwrap();
        let rb = k.rebuild(&keys(300, 15), &inp).unwrap();
        let mut flipped = rb.reference();
        flipped.link = !flipped.link;
        let lk = k.leaf_key(0).unwrap();
        assert_eq!(
            MemberPath::from_rebuild(CID, history, &flipped, 0, &lk, &rb.wraps).err(),
            Some(Error::Value)
        );
        assert!(MemberPath::from_rebuild(CID, history, &rb.reference(), 0, &lk, &rb.wraps).is_ok());
        let path = vec![[1u8; 32]; 4];
        if on {
            assert_eq!(m.advance(1).err(), Some(Error::Period));
            assert_eq!(
                MemberPath::from_join(CID, history, 3, 0, 2, &path).err(),
                Some(Error::Period)
            );
            let late = MemberPath::from_join(CID, History::Off, 3, 0, 2, &path).unwrap();
            assert_eq!(
                MemberPath::from_bytes(&CID, History::On, &late.to_bytes()).err(),
                Some(Error::Period)
            );
            let mut later = r.reference();
            later.period = 1;
            assert_eq!(m.apply(&later, &r.wraps).err(), Some(Error::Period));
        } else {
            assert!(m.advance(1).is_ok());
            assert!(MemberPath::from_join(CID, history, 3, 0, 2, &path).is_ok());
        }
    }
}

/// two branches from one keeper state with the same caller salt and prev: the published salt comes from
/// each branch's fresh root, so the root wrapped under the untouched node 3 never repeats a wrap key
#[test]
fn forked_rekeys_with_one_caller_salt() {
    use kryfo_ktk::epoch::rekey_salt;
    let leaves: Vec<u32> = (0..8).collect();
    let (k, _) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::Off,
        3,
        &leaves,
        &keys(100, 15),
        &input(1, 0),
    )
    .unwrap();
    let inp = input(7, 0);
    let under3 = |r: &Rekey| r.wraps.iter().find(|w| w.child == 3).unwrap().ct;
    let (mut a, mut b) = (k.clone(), k.clone());
    let ra = a.remove(&[0], &keys(200, 3), &inp).unwrap();
    let rb = b.remove(&[2], &keys(300, 3), &inp).unwrap();
    assert_ne!(ra.salt, rb.salt);
    for r in [&ra, &rb] {
        assert_eq!(r.salt, rekey_salt(&r.root, &inp.salt));
        assert_eq!(r.header(1, [0; 32]).salt, r.salt);
        assert_eq!(
            *r.read_auth_seed,
            *kryfo_ktk::epoch::read_auth_seed(&r.root, &r.salt, &CID)
        );
    }
    // leaf 0 stays in b and holds its root: the two root wraps give it nothing of a's root
    let (ca, cb) = (under3(&ra), under3(&rb));
    let x: Vec<u8> = (0..32).map(|i| ca[i] ^ cb[i] ^ rb.root[i]).collect();
    assert_ne!(&x[..], &ra.root[..]);
    // the same root draw under another removal gives another root and salt, so no wrap key repeats
    let mut fb = keys(300, 3);
    fb[0] = keys(200, 1)[0];
    let mut c = k.clone();
    let rc = c.remove(&[2], &fb, &inp).unwrap();
    assert_ne!(*rc.root, *ra.root);
    assert_ne!(rc.salt, ra.salt);
    assert_ne!(under3(&rc), ca);
}

/// a repair voids E2 and rests on E1: its link carries E1 back, and the voided epoch link item carries E2's
/// content key and history secret, so a joiner at the repair still reads E2 and walks on from it. E2's
/// root and E1's root open neither
#[test]
fn history_chain_survives_a_repair() {
    use kryfo_ktk::epoch::{
        history_secret, open_history_link, open_voided_link, seal_history_link, seal_voided_link,
    };
    let (r1, r2, r3) = (key(1), key(2), key(3));
    let (s1, s2, s3) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    let (p1, e1, e2) = (key(10), key(11), key(12));
    let (ck1, ck2) = (key(21), key(22));
    let hs1 = history_secret(&r1, &s1, &CID, &p1);
    let hs2 = history_secret(&r2, &s2, &CID, &e1);
    let link2 = seal_history_link(&hs2, &CID, &e1, &ck1, &hs1);
    // the repair's prev is E1, the valid entry under the void
    let hs3 = history_secret(&r3, &s3, &CID, &e1);
    let link3 = seal_history_link(&hs3, &CID, &e1, &ck1, &hs1);
    let item = seal_voided_link(&r3, &s3, &CID, &e2, &ck2, &hs2);
    // a joiner holding R3 alone
    let j = history_secret(&r3, &s3, &CID, &e1);
    let (c, h) = open_history_link(&j, &CID, &e1, &link3).unwrap();
    assert_eq!((*c, *h), (ck1, *hs1));
    let (id, c2, h2) = open_voided_link(&r3, &s3, &CID, &item).unwrap();
    assert_eq!((id, *c2, *h2), (e2, ck2, *hs2));
    let (c, h) = open_history_link(&h2, &CID, &e1, &link2).unwrap();
    assert_eq!((*c, *h), (ck1, *hs1));
    // the voided epoch's root and the old root get nothing of the repair
    for old in [&r2, &r1] {
        for s in [&s2, &s3, &s1] {
            let hs = history_secret(old, s, &CID, &e1);
            assert!(open_history_link(&hs, &CID, &e1, &link3).is_err());
            assert!(open_voided_link(old, s, &CID, &item).is_err());
        }
    }
}

/// removed in a, joined in a, removed in b, joined in b, the leaf that holds b's path
type Fork = (Vec<u32>, Vec<(u32, Key)>, Vec<u32>, Vec<(u32, Key)>, u32);

/// a keeper whose random source replays (a restored snapshot, stored draws) makes two branches from one
/// state with one draw and one caller salt but different operations. a member removed in a, or a joiner
/// only in b, holds b's path, root and history secret: none of it equals or opens anything of a's rekey
/// or of the next ones, drawn independently
#[test]
fn replayed_draws_across_a_fork_open_nothing() {
    use kryfo_ktk::epoch::{EpochKeys, history_secret, open_history_link};
    use kryfo_ktk::types::Er;
    let (ck0, hs0) = (key(50), key(51));
    let back = || Back { ck: &ck0, hs: &hs0 };
    let inp = RekeyInput {
        back: Some(back()),
        ..input(7, 0)
    };
    let opens = |held: &[Key], r: &Rekey| {
        held.iter().any(|k| {
            let link = r.history_link.unwrap();
            let hs = history_secret(k, &r.salt, &CID, &r.prev);
            k == &*r.root
                || k == &*r.history_secret
                || k == &*r.read_auth_seed
                || open_history_link(k, &CID, &r.prev, &link).is_ok()
                || open_history_link(&hs, &CID, &r.prev, &link).is_ok()
                || r.wraps
                    .iter()
                    .any(|w| w.open(k, &r.salt, &CID, wrap::KIND_REKEY, &r.prev).is_ok())
        })
    };
    for mode in [Mode::Public, Mode::Private] {
        let leaves = [0u32, 1, 2, 3, 4, 5];
        let (k, r0) =
            KeeperTree::first_keying(CID, mode, History::On, 3, &leaves, &keys(100, 15), &input(1, 0))
                .unwrap();
        let m0 = |t: &KeeperTree, j: u32| {
            MemberPath::from_first_keying(
                CID,
                History::On,
                &r0.reference(),
                j,
                &t.leaf_key(j).unwrap(),
                &r0.wraps,
            )
            .unwrap()
        };
        let mut pairs: Vec<Fork> = vec![
            (vec![0], vec![], vec![2], vec![], 0),
            // the same fresh nodes: only the operation tells them apart
            (vec![0], vec![], vec![1], vec![], 0),
        ];
        if mode == Mode::Private {
            pairs.push((vec![1], vec![(6, key(60))], vec![1], vec![(7, key(60))], 7));
            pairs.push((vec![1], vec![(6, key(60))], vec![1], vec![(6, key(61))], 6));
        }
        for (ra_, ja, rb_, jb, j) in pairs {
            let (mut a, mut b) = (k.clone(), k.clone());
            let n = a
                .path_nodes(&ra_, &ja.iter().map(|x| x.0).collect::<Vec<_>>())
                .unwrap()
                .len();
            let f = keys(200, n);
            let ra = a.path_rekey(&ra_, &ja, &f, &inp).unwrap();
            let rb = b.path_rekey(&rb_, &jb, &f, &inp).unwrap();
            // the member's path in b: applied by an old member, handed out to a joiner
            let path = if jb.iter().any(|x| x.0 == j) {
                b.path_keys(j, 0).unwrap().to_vec()
            } else {
                let m = m0(&k, j).apply(&rb.reference(), &rb.wraps).unwrap();
                assert_eq!(m.root(), &*rb.root);
                m.keys().to_vec()
            };
            let mut held = path;
            held.extend([*rb.history_secret, *rb.read_auth_seed, ck0, hs0]);
            assert!(!opens(&held, &ra), "{mode:?} {ra_:?} {rb_:?} {j}");
            // a's next rekey, an independent draw
            let e = EpochKeys::derive(
                &ra.root,
                &CID,
                &Er {
                    epoch: key(70),
                    period: 0,
                },
            );
            let next = RekeyInput {
                back: Some(Back {
                    ck: &e.content,
                    hs: &ra.history_secret,
                }),
                ..input(9, 0)
            };
            let n = a.remove_nodes(&[5]).unwrap().len();
            let ra2 = a.remove(&[5], &keys(300, n), &next).unwrap();
            assert!(!opens(&held, &ra2), "{mode:?} {ra_:?} {rb_:?} {j} next");
            // a private tree then takes a joiner at leaf 7: node 7 is wrapped under leaf 6 if a holds it
            if mode == Mode::Private && !a.is_member(7) {
                let (ck, hs) = ra2.back_keys(&CID, key(71));
                let last = RekeyInput {
                    back: Some(Back { ck: &ck, hs: &hs }),
                    ..input(11, 0)
                };
                let n = a.path_nodes(&[], &[7]).unwrap().len();
                let ra3 = a.path_rekey(&[], &[(7, key(80))], &keys(400, n), &last).unwrap();
                assert!(!opens(&held, &ra3), "{mode:?} {ra_:?} {rb_:?} {j} join");
            }
        }
        // the same draw and the same operation give the same rekey, which is harmless
        let (mut a, mut c) = (k.clone(), k.clone());
        let ra = a.remove(&[0], &keys(200, 3), &inp).unwrap();
        let rc = c.remove(&[0], &keys(200, 3), &inp).unwrap();
        assert_eq!((*ra.root, ra.salt, &ra.wraps), (*rc.root, rc.salt, &rc.wraps));
    }
}

/// one replayed draw on one prev with one shape gives another root at another period, and
/// for a path rekey or a grow under other keys held below its wraps
#[test]
fn replayed_draws_bind_the_period_and_the_held_keys() {
    let leaves = [0u32, 1, 2, 3, 4, 5];
    for mode in [Mode::Public, Mode::Private] {
        let first = |from: u64| {
            KeeperTree::first_keying(CID, mode, History::Off, 3, &leaves, &keys(from, 15), &input(1, 0))
                .unwrap()
                .0
        };
        let (k, other) = (first(100), first(500));
        let n = k.remove_nodes(&[0]).unwrap().len();
        let f = keys(200, n);
        let g = keys(300, k.grow_fresh_count());
        let path = |t: &KeeperTree, p: u32| t.clone().remove(&[0], &f, &input(7, p)).unwrap();
        let grow = |t: &KeeperTree, p: u32| t.clone().grow(&g, &input(7, p)).unwrap();
        let rebuild = |t: &KeeperTree, p: u32| t.clone().rebuild(&keys(400, 15), &input(7, p)).unwrap();
        // the same tree at periods 3 and 4
        assert_ne!(*path(&k, 3).root, *path(&k, 4).root, "{mode:?} path period");
        assert_ne!(*grow(&k, 3).root, *grow(&k, 4).root, "{mode:?} grow period");
        assert_ne!(
            *rebuild(&k, 3).root,
            *rebuild(&k, 4).root,
            "{mode:?} rebuild period"
        );
        // one period, one shape, other keys held under the wraps
        assert_ne!(*path(&k, 3).root, *path(&other, 3).root, "{mode:?} path keys");
        assert_ne!(*grow(&k, 3).root, *grow(&other, 3).root, "{mode:?} grow keys");
        // the same tree, period and draw still give the same rekey
        assert_eq!(*path(&k, 3).root, *path(&k, 3).root);
        assert_eq!(path(&k, 3).wraps, path(&k, 3).wraps);
    }
}

/// sim finding b: with history off, a public join in a period that already had a rekey goes into a path
/// rekey. a plain join would hand the joiner the keys the period's earlier wraps sit under
#[test]
fn public_join_after_a_rekey_in_its_period_rekeys() {
    let opens = |held: &[Key], r: &Rekey| {
        r.wraps.iter().any(|w| {
            held.iter()
                .any(|k| w.open(k, &r.salt, &CID, wrap::KIND_REKEY, &r.prev).is_ok())
        })
    };
    // the first keying at period 0 is a rekey of period 0
    let (k0, _, _) = setup();
    assert!(k0.join_needs_rekey(6, 0));
    assert_eq!(k0.clone().join(6, &key(1), 0).err(), Some(Error::Value));
    // a period without a rekey takes a plain join
    let mut k = k0.clone();
    k.advance(1).unwrap();
    assert!(!k.join_needs_rekey(6, 1));
    k.clone().join(6, &key(1), 1).unwrap();
    // two rekeys at period 2, then a join at 2
    let n = k.remove_nodes(&[0]).unwrap().len();
    let r1 = k.remove(&[0], &keys(200, n), &input(3, 2)).unwrap();
    let n = k.remove_nodes(&[2]).unwrap().len();
    let r2 = k.remove(&[2], &keys(210, n), &input(5, 2)).unwrap();
    assert!(k.join_needs_rekey(6, 2));
    let before = k.to_bytes();
    assert_eq!(k.join(6, &key(1), 2).err(), Some(Error::Value));
    assert_eq!(&k.to_bytes()[..], &before[..]);
    // it holds across advance to the same period and across a reload
    k.advance(2).unwrap();
    assert_eq!(k.clone().join(6, &key(1), 2).err(), Some(Error::Value));
    let re = KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &k.to_bytes()).unwrap();
    assert!(re.join_needs_rekey(6, 2));
    assert_eq!(re.clone().join(6, &key(1), 2).err(), Some(Error::Value));
    // the path rekey takes the joiner, who opens no wrap of the period's earlier rekeys
    let n = k.path_nodes(&[], &[6]).unwrap().len();
    let r3 = k
        .path_rekey(&[], &[(6, key(1))], &keys(300, n), &input(7, 2))
        .unwrap();
    let path = k.path_keys(6, 2).unwrap();
    assert!(!opens(&path[..], &r1) && !opens(&path[..], &r2));
    assert_eq!(path.last(), Some(&*r3.root));
    // the next period takes plain joins again, a grow counts as a rekey
    k.advance(3).unwrap();
    assert!(!k.join_needs_rekey(7, 3));
    k.clone().join(7, &key(2), 3).unwrap();
    let mut g = k.clone();
    g.grow(&keys(400, g.grow_fresh_count()), &input(9, 4)).unwrap();
    assert_eq!(g.join(9, &key(3), 4).err(), Some(Error::Value));
    let mut b = k.clone();
    b.rebuild(&keys(500, 15), &input(11, 5)).unwrap();
    assert_eq!(b.join(7, &key(3), 5).err(), Some(Error::Value));
    // with history on a joiner reads back anyway: a plain join stays
    let (h, _) = KeeperTree::first_keying(
        CID,
        Mode::Public,
        History::On,
        3,
        &[0, 1],
        &keys(100, 15),
        &input(1, 0),
    )
    .unwrap();
    assert!(!h.join_needs_rekey(6, 0));
    h.clone().join(6, &key(1), 0).unwrap();
}

/// spec 16 item 16: a grow keeps the old root as node 2 (8.9), so a plain public join below it would hand the
/// joiner that root at its period, and with it what members not yet past the grow still send in the old epoch.
/// with history off such a join goes into a path rekey, which gives node 2 a fresh key
#[test]
fn a_join_below_a_grow_rekeys() {
    use kryfo_ktk::epoch::tick_n;
    let (mut k, r0, _) = setup();
    k.advance(1).unwrap();
    k.grow(&keys(300, k.grow_fresh_count()), &input(5, 1)).unwrap();
    k.advance(2).unwrap();
    let old = |p: u32| *tick_n(&CID, &r0.root, p).unwrap();
    // depth 4 now: leaf 6 sits below node 2, leaf 12 below node 3
    assert!(k.join_needs_rekey(6, 2));
    let before = k.to_bytes();
    assert_eq!(k.join(6, &key(1), 2).err(), Some(Error::Value));
    assert_eq!(&k.to_bytes()[..], &before[..]);
    k.advance(3).unwrap();
    assert!(k.join_needs_rekey(6, 3));
    assert_eq!(k.clone().join(6, &key(1), 3).err(), Some(Error::Value));
    let re = KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &k.to_bytes()).unwrap();
    assert!(re.join_needs_rekey(6, 4));
    // the new half holds no old root: a plain join there stays
    assert!(!k.join_needs_rekey(12, 3));
    let p12 = k.clone().join(12, &key(2), 3).unwrap();
    assert!(p12.iter().all(|x| *x != old(3)));
    // the path rekey takes the joiner, whose path then holds no tick of the old root
    let n = k.path_nodes(&[], &[6]).unwrap().len();
    k.path_rekey(&[], &[(6, key(1))], &keys(400, n), &input(7, 3))
        .unwrap();
    assert!(k.path_keys(6, 3).unwrap().iter().all(|x| *x != old(3)));
    // node 2 is fresh now: the next period takes plain joins below it again
    k.advance(4).unwrap();
    assert!(!k.join_needs_rekey(7, 4));
    let p7 = k.join(7, &key(3), 4).unwrap();
    assert!(p7.iter().all(|x| *x != old(4)));
    // a rebuild leaves no old root
    let mut b = KeeperTree::from_bytes(&CID, Mode::Public, History::Off, &k.to_bytes()).unwrap();
    assert!(b.join_needs_rekey(6, 5));
    b.rebuild(&keys(500, 31), &input(9, 5)).unwrap();
    b.advance(6).unwrap();
    assert!(!b.join_needs_rekey(6, 6));
}

/// two grows: the first old root moves to node 4, the second sits at node 2. each stays until a fresh key on
/// its own node, so a join below node 2 alone does not free the leaves below node 4
#[test]
fn a_join_below_two_grows_rekeys_per_old_root() {
    use kryfo_ktk::epoch::tick_n;
    let (mut k, r0, _) = setup();
    k.advance(1).unwrap();
    let g1 = k.grow(&keys(300, k.grow_fresh_count()), &input(5, 1)).unwrap();
    k.advance(2).unwrap();
    k.grow(&keys(400, k.grow_fresh_count()), &input(7, 2)).unwrap();
    k.advance(3).unwrap();
    let olds = |p: u32| {
        [
            *tick_n(&CID, &r0.root, p).unwrap(),
            *tick_n(&CID, &g1.root, p).unwrap(),
        ]
    };
    let clean = |path: &[Key], p: u32| path.iter().all(|x| !olds(p).contains(x));
    // depth 5: leaves 0 to 7 below node 4, 8 to 15 below node 5 (both under node 2), 16 up below node 3
    assert!(k.join_needs_rekey(6, 3));
    assert!(k.join_needs_rekey(12, 3));
    assert!(!k.join_needs_rekey(20, 3));
    assert!(clean(&k.clone().join(20, &key(1), 3).unwrap(), 3));
    // a path rekey below node 5 freshens node 2, not node 4
    let n = k.path_nodes(&[], &[12]).unwrap().len();
    k.path_rekey(&[], &[(12, key(2))], &keys(500, n), &input(9, 3))
        .unwrap();
    assert!(clean(&k.path_keys(12, 3).unwrap(), 3));
    k.advance(4).unwrap();
    assert!(!k.join_needs_rekey(13, 4));
    assert!(k.join_needs_rekey(6, 4));
    assert_eq!(k.clone().join(6, &key(3), 4).err(), Some(Error::Value));
    assert!(clean(&k.clone().join(13, &key(4), 4).unwrap(), 4));
    // a removal below node 4 freshens it
    k.remove(
        &[0],
        &keys(600, k.remove_nodes(&[0]).unwrap().len()),
        &input(11, 4),
    )
    .unwrap();
    k.advance(5).unwrap();
    assert!(!k.join_needs_rekey(6, 5));
    assert!(clean(&k.join(6, &key(3), 5).unwrap(), 5));
}
