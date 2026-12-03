//! parts (8.4), the leaf list of top part 0, digest headers (9.1), checkpoints (9.3), the missed-epoch list
//! and cover wraps (9.4). the cases follow relaycheck/parts_test.go, so both sides refuse with one code.

mod common;
use common::*;

use kryfo_ktk::checkpoint::{self, BanItem, Checkpoint, Delta, RoleItem, SettingItem, State, TimeoutItem};
use kryfo_ktk::digest::{DAY, DigestHeader, Extras};
use kryfo_ktk::error::Error;
use kryfo_ktk::missed::{self, ListEntry, Window};
use kryfo_ktk::part::{self, Body, Held, LeafEntry, Part};
use kryfo_ktk::rekey::RekeyHeader;
use kryfo_ktk::sets::{SetKind, set_root};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::types::{Er, Head, Id, Pos};
use kryfo_ktk::wrap::Wrap;
use zeroize::Zeroizing;

const CID: [u8; 32] = [0x44; 32];
const WRAP: usize = 52;
const REPAIR: usize = 56;
const LINK: usize = 112;

fn tk1() -> Keypair {
    Keypair::from_seed(&[0x31; 32])
}

#[derive(Default)]
struct World {
    rekeys: Vec<(Id, RekeyHeader, PublicKey)>,
}

impl Held for World {
    fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)> {
        self.rekeys
            .iter()
            .find(|x| x.0 == *id)
            .map(|x| (x.1.clone(), x.2))
    }
    fn term_key(&self, rotations: u16, term: u32, signer: &[u8; 8]) -> Option<PublicKey> {
        let k = tk1();
        (rotations == 0 && term == 1 && k.kid() == *signer).then(|| k.public())
    }
}

impl World {
    fn add(&mut self, kind: u8, depth: u8, wraps: u32, parts: u16, root: Id) -> Id {
        let id = [self.rekeys.len() as u8 + 1; 32];
        let h = RekeyHeader {
            salt: [0x5A; 16],
            kind,
            display_epoch: 2,
            depth,
            wrap_count: wraps,
            part_count: parts,
            parts_root: root,
            read_auth: [0; 32],
            kcv: [0; 16],
            history_link: None,
        };
        self.rekeys.push((id, h, tk1().public()));
        id
    }
}

fn junk(n: usize, b: u8) -> Vec<u8> {
    vec![b; n]
}

fn body(ptype: u8, bucket: u8, index: u8, count: u8, n: u16, items: &[u8]) -> Body {
    Body {
        ptype,
        bucket,
        index,
        count,
        item_count: n,
        items: items.to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make(
    ptype: u8,
    object: &Id,
    end: u64,
    bucket: u8,
    index: u8,
    count: u8,
    n: u16,
    prefix: &[u8],
    items: &[u8],
) -> Vec<u8> {
    make_with(ptype, object, end, bucket, index, count, n, prefix, items, &tk1())
}

#[allow(clippy::too_many_arguments)]
fn make_with(
    ptype: u8,
    object: &Id,
    end: u64,
    bucket: u8,
    index: u8,
    count: u8,
    n: u16,
    prefix: &[u8],
    items: &[u8],
    k: &Keypair,
) -> Vec<u8> {
    part::build(
        &CID,
        object,
        end,
        &body(ptype, bucket, index, count, n, items),
        prefix,
        k,
    )
    .unwrap()
}

fn list(es: &[LeafEntry]) -> Vec<u8> {
    let mut v = Vec::new();
    for e in es {
        v.extend_from_slice(&[e.ptype, e.bucket, e.index]);
        v.extend_from_slice(&e.hash);
    }
    v
}

fn le(ptype: u8, bucket: u8, index: u8, items: &[u8]) -> LeafEntry {
    LeafEntry {
        ptype,
        bucket,
        index,
        hash: part::leaf_hash(items),
    }
}

fn code<T>(r: kryfo_ktk::Result<T>) -> Option<Error> {
    r.err()
}

fn resign(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() - 64;
    let s = tk1().sign("part", &b[..n]);
    b[n..].copy_from_slice(&s);
    b
}

#[test]
fn envelope_rules() {
    let id = [9u8; 32];
    let ok = make(1, &id, 0, 16, 0, 1, 1, &[], &junk(WRAP, 2));
    assert!(Part::parse(&ok).is_ok());
    assert_eq!(code(Part::parse(&vec![0u8; 65_537])), Some(Error::Cap));
    assert_eq!(code(Part::parse(&ok[..200])), Some(Error::Padding));
    assert_eq!(code(Part::parse(&ok[..128])), Some(Error::Padding));
    let at = |i: usize, x: u8| {
        let mut b = ok.clone();
        b[i] = x;
        b
    };
    assert_eq!(code(Part::parse(&at(0, 2))), Some(Error::Version));
    for t in [0u8, 8, 0xFF] {
        assert_eq!(code(Part::parse(&at(1, t))), Some(Error::Value), "type {t}");
    }
    // buckets: 64 is no bucket, types 4, 6 and 7 have their own
    assert_eq!(code(Part::parse(&at(74, 64))), Some(Error::Value));
    assert_eq!(code(Part::parse(&at(74, 0xFD))), Some(Error::Value));
    assert!(Part::parse(&at(74, 0xFF)).is_ok());
    assert_eq!(code(Part::parse(&at(76, 0))), Some(Error::Value));
    assert_eq!(code(Part::parse(&at(75, 1))), Some(Error::Value));
    let typed = |t: u8, end: u64, bucket: u8, index: u8, count: u8, n: u16| {
        Part::parse(&make(t, &id, end, bucket, index, count, n, &[], &junk(WRAP, 3)))
    };
    assert!(typed(4, 9, 0xFD, 0, 1, 1).is_ok());
    assert_eq!(code(typed(4, 9, 16, 0, 1, 1)), Some(Error::Value));
    assert!(typed(6, 7, 0xFE, 0, 1, 1).is_ok());
    assert_eq!(code(typed(6, 7, 0xFE, 0, 1, 2)), Some(Error::Value));
    assert_eq!(code(typed(6, 7, 0xFE, 0, 2, 1)), Some(Error::Value));
    assert!(typed(7, 0, 0xFF, 0, 1, 1).is_ok());
    assert_eq!(code(typed(7, 0, 16, 0, 1, 1)), Some(Error::Value));
    // a rekey's wrap and link parts carry window end 0 (8.4)
    assert_eq!(code(typed(1, 1, 16, 0, 1, 1)), Some(Error::Value));
    assert_eq!(code(typed(7, 1, 0xFF, 0, 1, 1)), Some(Error::Value));
    assert!(typed(5, 1, 16, 0, 1, 1).is_ok());
    // a prefix only on top part 0, and never longer than the part
    assert!(Part::parse(&make(1, &id, 0, 0xFF, 0, 1, 1, &[1; 35], &junk(WRAP, 2))).is_ok());
    assert!(Part::parse(&make(2, &id, 0, 0xFF, 0, 1, 1, &[1; 35], &junk(WRAP, 2))).is_ok());
    for (t, b, i, c) in [(1, 0xFF, 1, 2), (1, 16, 0, 1), (5, 0xFF, 0, 1), (7, 0xFF, 0, 1)] {
        let p = make(t, &id, 0, b, i, c, 1, &[1; 35], &junk(WRAP, 2));
        assert_eq!(code(Part::parse(&p)), Some(Error::Value), "prefix on {t} {b} {i}");
    }
    let mut long = ok.clone();
    long[79..81].copy_from_slice(&200u16.to_be_bytes());
    assert_eq!(code(Part::parse(&long)), Some(Error::Truncated));
    // padding: zero after the items, and the smallest class
    let p = Part::parse(&ok).unwrap();
    assert_eq!(p.items(WRAP).unwrap(), vec![&junk(WRAP, 2)[..]]);
    let mut dirty = ok.clone();
    dirty[81 + WRAP] = 1;
    assert_eq!(
        code(Part::parse(&dirty).unwrap().items(WRAP)),
        Some(Error::Padding)
    );
    let mut fat = make(1, &id, 0, 16, 0, 1, 1, &[], &junk(WRAP, 2))[..192].to_vec();
    fat.resize(512 - 64, 0);
    let fat = {
        let s = tk1().sign("part", &fat);
        [fat, s.to_vec()].concat()
    };
    assert_eq!(code(Part::parse(&fat).unwrap().items(WRAP)), Some(Error::Padding));
    assert_eq!(code(p.items(WRAP * 4)), Some(Error::Truncated));
}

/// a path rekey of three parts: top part 0 with the leaf list, one part each in buckets 16 and 50
#[test]
fn leaf_list_of_top_part_0() {
    let mut w = World::default();
    let (top, b16, b50) = (junk(2 * WRAP, 1), junk(WRAP, 2), junk(3 * WRAP, 3));
    let root = part::tree_of(&[
        part::leaf_hash(&top),
        part::leaf_hash(&b16),
        part::leaf_hash(&b50),
    ]);
    let id = w.add(1, 8, 6, 3, root);
    let good = list(&[le(1, 0xFF, 0, &top), le(1, 16, 0, &b16), le(1, 50, 0, &b50)]);
    let tp = make(1, &id, 0, 0xFF, 0, 1, 2, &good, &top);
    let p16 = make(1, &id, 0, 16, 0, 1, 1, &[], &b16);
    let p50 = make(1, &id, 0, 50, 0, 1, 3, &[], &b50);
    for p in [&tp, &p16, &p50] {
        part::check(p, Some(&tp), &CID, &w).unwrap().full().unwrap();
    }
    // before top part 0 arrives a bucket part passes on its envelope, items and signature, pending
    assert!(part::check(&p16, None, &CID, &w).unwrap().is_pending());
    assert!(part::check(&p16, Some(&tp), &CID, &w).unwrap().full().is_some());
    let mut bad = p16.clone();
    bad[81] ^= 1;
    let bad = resign(bad);
    assert_eq!(code(part::check(&bad, Some(&tp), &CID, &w)), Some(Error::Value));
    let cases: [(&str, Vec<u8>, Error); 5] = [
        (
            "a list that does not hash to the root",
            list(&[le(1, 0xFF, 0, &top), le(1, 16, 0, &b50), le(1, 50, 0, &b16)]),
            Error::Value,
        ),
        (
            "two items for part count 3",
            list(&[le(1, 0xFF, 0, &top), le(1, 16, 0, &b16)]),
            Error::Value,
        ),
        (
            "buckets out of order",
            list(&[le(1, 0xFF, 0, &top), le(1, 50, 0, &b50), le(1, 16, 0, &b16)]),
            Error::Order,
        ),
        (
            "an index gap",
            list(&[le(1, 0xFF, 0, &top), le(1, 16, 1, &b16), le(1, 50, 0, &b50)]),
            Error::Order,
        ),
        ("half an item", good[..good.len() - 1].to_vec(), Error::Value),
    ];
    for (name, l, want) in cases {
        let tp2 = make(1, &id, 0, 0xFF, 0, 1, 2, &l, &top);
        assert_eq!(
            code(part::check(&p16, Some(&tp2), &CID, &w)),
            Some(want),
            "{name}"
        );
    }
    let p16b = make(1, &id, 0, 16, 0, 2, 1, &[], &b16);
    assert_eq!(code(part::check(&p16b, Some(&tp), &CID, &w)), Some(Error::Value));
    let other = Keypair::from_seed(&[0x99; 32]);
    let p50o = make_with(1, &id, 0, 50, 0, 1, 3, &[], &b50, &other);
    assert_eq!(
        code(part::check(&p50o, Some(&tp), &CID, &w)),
        Some(Error::Signature)
    );
    let pre = make(1, &id, 0, 16, 0, 1, 1, &good, &b16);
    assert_eq!(code(part::check(&pre, None, &CID, &w)), Some(Error::Value));
    // a one-part rekey's top part carries no list
    let one = w.add(1, 8, 2, 1, part::leaf_hash(&top));
    part::check(&make(1, &one, 0, 0xFF, 0, 1, 2, &[], &top), None, &CID, &w)
        .unwrap()
        .full()
        .unwrap();
    let listed = make(1, &one, 0, 0xFF, 0, 1, 2, &good, &top);
    assert_eq!(code(part::check(&listed, None, &CID, &w)), Some(Error::Value));
    // another cid, an object not held, a top part of another object
    let mut cid2 = p16.clone();
    cid2[2] ^= 1;
    assert_eq!(code(part::check(&resign(cid2), None, &CID, &w)), Some(Error::Cid));
    let lost = make(1, &[0xEE; 32], 0, 16, 0, 1, 1, &[], &b16);
    assert_eq!(code(part::check(&lost, None, &CID, &w)), Some(Error::NotHeld));
    assert_eq!(
        code(part::check(&p16, Some(&listed), &CID, &w)),
        Some(Error::Value)
    );
    // the builder gives the same parts and list
    let bodies = [
        body(1, 0xFF, 0, 1, 2, &top),
        body(1, 16, 0, 1, 1, &b16),
        body(1, 50, 0, 1, 3, &b50),
    ];
    assert_eq!(part::root_of(&bodies), root);
    assert_eq!(part::leaf_list(&bodies), good);
    assert_eq!(
        part::build_all(&CID, &id, 0, &bodies, &[], &tk1()).unwrap(),
        vec![tp, p16, p50]
    );
}

/// every wrap of a repair is kind 4: 56 B items, and its voided epoch links (type 7) in their own group
#[test]
fn repair_part_items() {
    let mut w = World::default();
    let (wraps, links) = (junk(3 * REPAIR, 4), junk(2 * LINK, 5));
    let root = part::tree_of(&[part::leaf_hash(&wraps), part::leaf_hash(&links)]);
    let id = w.add(2, 8, 3, 2, root);
    let l = list(&[le(1, 0xFF, 0, &wraps), le(7, 0xFF, 0, &links)]);
    let tp = make(1, &id, 0, 0xFF, 0, 1, 3, &l, &wraps);
    let lp = make(7, &id, 0, 0xFF, 0, 1, 2, &[], &links);
    for p in [&tp, &lp] {
        part::check(p, Some(&tp), &CID, &w).unwrap().full().unwrap();
    }
    let short = make(1, &id, 0, 0xFF, 0, 1, 4, &l, &junk(4 * WRAP, 4));
    assert_eq!(code(part::check(&short, None, &CID, &w)), Some(Error::Value));
    let path = w.add(1, 8, 3, 2, root);
    let lp2 = make(7, &path, 0, 0xFF, 0, 1, 2, &[], &links);
    assert_eq!(code(part::check(&lp2, None, &CID, &w)), Some(Error::Value));
    // at most 64 voided epoch links
    let many = junk(65 * LINK, 5);
    let root65 = part::tree_of(&[part::leaf_hash(&wraps), part::leaf_hash(&many)]);
    let r65 = w.add(2, 8, 3, 2, root65);
    let lp65 = make(7, &r65, 0, 0xFF, 0, 1, 65, &[], &many);
    assert_eq!(code(part::check(&lp65, None, &CID, &w)), Some(Error::Value));
}

/// a rebuild seal part is for a held kind 3 rekey and names in its window end the leaf its item starts with
#[test]
fn rebuild_seal_leaf() {
    let mut w = World::default();
    let wraps = junk(2 * WRAP, 6);
    let rb = w.add(3, 8, 2, 1, part::leaf_hash(&wraps));
    let mut item = 7u32.to_be_bytes().to_vec();
    item.extend(junk(part::SEAL_ITEM - 4, 7));
    let seal = |object: &Id, leaf: u64| make(6, object, leaf, 0xFE, 0, 1, 1, &[], &item);
    part::check(&seal(&rb, 7), None, &CID, &w)
        .unwrap()
        .full()
        .unwrap();
    assert_eq!(
        code(part::check(&seal(&rb, 8), None, &CID, &w)),
        Some(Error::Value)
    );
    let path = w.add(1, 8, 2, 1, part::leaf_hash(&wraps));
    assert_eq!(
        code(part::check(&seal(&path, 7), None, &CID, &w)),
        Some(Error::Value)
    );
    let v = V::new();
    let raw = hx(&v.v3["V31_rebuild_seal_part"]["value"]["part"]);
    let p = Part::parse(&raw).unwrap();
    let it = p.items(part::SEAL_ITEM).unwrap();
    assert_eq!(
        u64::from(u32::from_be_bytes(it[0][..4].try_into().unwrap())),
        p.window_end
    );
}

fn digest(dtype: u8, start: u64, end: u64, root: Id, list_len: u32, present: bool) -> DigestHeader {
    DigestHeader {
        dtype,
        cid: CID,
        rotations: 0,
        term: 1,
        start_er: Er {
            epoch: [0; 32],
            period: 0,
        },
        end_er: Er {
            epoch: [0; 32],
            period: 0,
        },
        start_time: start,
        end_time: end,
        end_head: Head {
            pos: Pos::new(0, 1, 0),
            id: [0; 32],
        },
        salt: [0; 16],
        parts_root: root,
        kcv: [0; 16],
        extras: [0; 112],
        list: present,
        depth: 8,
        list_len,
        signer: [0; 8],
        sig: [0; 64],
    }
}

/// a daily digest: top part 0 with the header and a three-item leaf list, a list of 1,000 entries in two
/// parts, 961 then 39; the item sizes come from the header's list length
#[test]
fn digest_parts_and_list_sizes() {
    let w = World::default();
    let l = 1000;
    let wraps = junk(WRAP, 8);
    let (l0, l1) = (junk(18 + 68 * 961, 9), junk(18 + 68 * 39, 10));
    let root = part::tree_of(&[
        part::leaf_hash(&wraps),
        part::leaf_hash(&l0),
        part::leaf_hash(&l1),
    ]);
    let start = 20775 * DAY;
    let dh = digest(1, start, start + DAY, root, l, true)
        .sign(&tk1(), &mut 0)
        .unwrap();
    let raw = dh.encode();
    assert_eq!(raw.len(), 428);
    assert_eq!(DigestHeader::parse(&raw).unwrap(), dh);
    let did = dh.id();
    let ll = list(&[le(2, 0xFF, 0, &wraps), le(4, 0xFD, 0, &l0), le(4, 0xFD, 1, &l1)]);
    let tp = make(
        2,
        &did,
        start + DAY,
        0xFF,
        0,
        1,
        1,
        &[raw.clone(), ll].concat(),
        &wraps,
    );
    let p0 = make(4, &did, start + DAY, 0xFD, 0, 2, 1, &[], &l0);
    let p1 = make(4, &did, start + DAY, 0xFD, 1, 2, 1, &[], &l1);
    for p in [&tp, &p0, &p1] {
        part::check(p, Some(&tp), &CID, &w).unwrap().full().unwrap();
    }
    assert_eq!(code(part::check(&p1, None, &CID, &w)), Some(Error::NotHeld));
    let big = make(4, &did, start + DAY, 0xFD, 1, 2, 1, &[], &junk(18 + 68 * 40, 10));
    assert_eq!(code(part::check(&big, Some(&tp), &CID, &w)), Some(Error::Padding));
    let p2 = make(4, &did, start + DAY, 0xFD, 2, 3, 1, &[], &l1);
    assert_eq!(code(part::check(&p2, Some(&tp), &CID, &w)), Some(Error::Value));
    let late = make(4, &did, start + 2 * DAY, 0xFD, 0, 2, 1, &[], &l0);
    assert_eq!(code(part::check(&late, Some(&tp), &CID, &w)), Some(Error::Value));
    // a running digest's top part 0 under a daily header, a header of another cid, a header of another term
    let tr = make(
        3,
        &did,
        start + DAY,
        0xFF,
        0,
        1,
        1,
        &tp[81..81 + 428 + 105],
        &wraps,
    );
    assert_eq!(code(part::check(&tr, None, &CID, &w)), Some(Error::Value));
    let mut other = digest(1, start, start + DAY, root, l, true);
    other.term = 2;
    other.end_head.pos = Pos::new(0, 2, 0);
    let other = other.sign(&tk1(), &mut 0).unwrap();
    let to = make(
        2,
        &other.id(),
        start + DAY,
        0xFF,
        0,
        1,
        1,
        &other.encode(),
        &wraps,
    );
    assert_eq!(code(part::check(&to, None, &CID, &w)), Some(Error::NotHeld));
    let mut forged = dh.clone();
    forged.sig[0] ^= 1;
    let tf = make(2, &did, start + DAY, 0xFF, 0, 1, 1, &forged.encode(), &wraps);
    assert_eq!(code(part::check(&tf, None, &CID, &w)), Some(Error::Signature));
    // V28's list part: one entry pair, its size from L = 2
    let v = V::new();
    let x28 = &v.v3["V28_missed_epoch_list"]["value"];
    let lp = Part::parse(&hx(&x28["list part (type 4)"])).unwrap();
    let n = x28["list entries"].as_array().unwrap().len() as u32;
    assert_eq!(
        lp.items(lp.item_size(0, n).unwrap()).unwrap()[0],
        hx(&x28["list ciphertext"])
    );
    assert_eq!(
        code(lp.items(lp.item_size(0, n - 1).unwrap())),
        Some(Error::Padding)
    );
    // an empty list: one part of an 18 B item, no second part
    assert!(
        DigestHeader::parse(
            &digest(1, start, start + DAY, root, 0, true)
                .sign(&tk1(), &mut 0)
                .unwrap()
                .encode()
        )
        .is_ok()
    );
    let e0 = Part::parse(&make(4, &did, 0, 0xFD, 0, 1, 1, &[], &junk(18, 1))).unwrap();
    assert_eq!(e0.item_size(0, 0).unwrap(), 18);
    let e1 = Part::parse(&make(4, &did, 0, 0xFD, 1, 2, 1, &[], &junk(18, 1))).unwrap();
    assert_eq!(code(e1.item_size(0, 0)), Some(Error::Value));
    // window rules: a daily digest is one UTC day, a running one ends on a whole hour of it; a running one
    // carries the list only at 03:00, 06:00 to 21:00
    let h = 3600;
    for (t, s, e, present, ok) in [
        (1, start, start + DAY, true, true),
        (1, start, start + DAY, false, true),
        (1, start + 1, start + DAY + 1, true, false),
        (1, start, start + h, true, false),
        (2, start, start + 3 * h, true, true),
        (2, start, start + 21 * h, true, true),
        (2, start, start + h, false, true),
        (2, start, start + 23 * h, false, true),
        (2, start, start + h, true, false),
        (2, start, start + 4 * h, true, false),
        (2, start, start + DAY, false, false),
        (2, start, start + 5400, false, false),
    ] {
        let len = if present { l } else { 0 };
        let d = digest(t, s, e, root, len, present);
        let raw = DigestHeader {
            signer: tk1().kid(),
            ..d.clone()
        }
        .encode();
        assert_eq!(
            DigestHeader::parse(&raw).is_ok(),
            ok,
            "window {t} {s} to {e} list {present}"
        );
        assert_eq!(d.sign(&tk1(), &mut 0).is_ok(), ok);
    }
    // the header's own field rules
    let base = digest(1, start, start + DAY, root, l, true)
        .sign(&tk1(), &mut 0)
        .unwrap()
        .encode();
    let at = |i: usize, x: u8| {
        let mut b = base.clone();
        b[i] = x;
        DigestHeader::parse(&b).err()
    };
    assert_eq!(at(0, 2), Some(Error::Version));
    assert_eq!(at(1, 3), Some(Error::Value));
    assert_eq!(at(350, 2), Some(Error::Value));
    assert_eq!(at(351, 0), Some(Error::Value));
    assert_eq!(at(351, 19), Some(Error::Value));
    assert_eq!(DigestHeader::parse(&base[..427]).err(), Some(Error::Truncated));
    assert_eq!(
        DigestHeader::parse(&[base.clone(), vec![0]].concat()).err(),
        Some(Error::Trailing)
    );
    let mut absent = digest(1, start, start + DAY, root, 0, false)
        .sign(&tk1(), &mut 0)
        .unwrap()
        .encode();
    absent[355] = 1;
    assert_eq!(DigestHeader::parse(&absent).err(), Some(Error::Value));
    // a start time near the top of u64: start + one day does not fit, and is a Value, never a panic
    let top = u64::MAX - u64::MAX % DAY;
    let mut wrap = digest(1, top, top + 1, root, l, true);
    assert_eq!(wrap.clone().sign(&tk1(), &mut 0).err(), Some(Error::Value));
    wrap.signer = tk1().kid();
    assert_eq!(DigestHeader::parse(&wrap.encode()).err(), Some(Error::Value));
    let over = digest(1, start, start + DAY, root, 961 * 16 + 1, true);
    assert_eq!(over.sign(&tk1(), &mut 0).err(), Some(Error::Value));
}

#[test]
fn digest_extras_seal_and_open() {
    let start = 20775 * DAY;
    let mut d = digest(1, start, start + DAY, [1; 32], 0, true);
    let x = Extras {
        read_auth_seed: Zeroizing::new([0xA1; 32]),
        mention_seed: Zeroizing::new([0xB2; 32]),
        checkpoint: [0xC3; 32],
    };
    let root = [0x5E; 32];
    d.seal_extras(&root, &x);
    let d = d.sign(&tk1(), &mut 0).unwrap();
    let back = d.open_extras(&root).unwrap();
    assert_eq!(back, x);
    assert_eq!(code(d.open_extras(&[0x5F; 32])), Some(Error::Aead));
    // the header names its signer: another key is the wrong signer, a forged signature is refused
    assert_eq!(
        code(d.verify(&Keypair::from_seed(&[0x32; 32]).public())),
        Some(Error::Signer)
    );
    let mut forged = d.clone();
    forged.sig[0] ^= 1;
    assert_eq!(code(forged.verify(&tk1().public())), Some(Error::Signature));
    d.verify(&tk1().public()).unwrap();
    // the extras' AAD is bytes 0 to 237: a changed header byte there and the extras no longer open
    let mut moved = d.clone();
    moved.kcv[0] ^= 1;
    assert_eq!(code(moved.open_extras(&root)), Some(Error::Aead));
    let mut after = d.clone();
    after.depth = 9;
    assert!(after.open_extras(&root).is_ok());
    assert_ne!(d.id(), after.id());
}

#[test]
fn cover_sets() {
    assert_eq!(missed::cover(3, &[]).unwrap(), vec![1]);
    // leaf 0 of 8: its path is 8, 4, 2, 1; the cover is the siblings 9, 5, 3
    assert_eq!(missed::cover(3, &[0]).unwrap(), vec![3, 5, 9]);
    assert_eq!(missed::cover(3, &[0, 1]).unwrap(), vec![3, 5]);
    assert_eq!(missed::cover(3, &[0, 7]).unwrap(), vec![5, 6, 9, 14]);
    assert_eq!(missed::cover(2, &[0, 1, 2, 3]).unwrap(), Vec::<u32>::new());
    assert_eq!(code(missed::cover(3, &[8])), Some(Error::Value));
    assert_eq!(code(missed::cover(0, &[])), Some(Error::Value));
    assert!(!missed::covers(0, 1, 0) && !missed::covers(40, 1, 0) && !missed::covers(3, 0, 0));
    assert!(!missed::covers(3, 1, 8) && missed::covers(3, 1, 7) && missed::covers(3, 15, 7));
    // depth 8, leaf 7: eight siblings on its path
    let c = missed::cover(8, &[7]).unwrap();
    assert_eq!(c, vec![3, 5, 9, 17, 33, 64, 130, 262]);
    for j in 0..256 {
        let under = c.iter().filter(|&&v| missed::covers(8, v, j)).count();
        assert_eq!(under, usize::from(j != 7), "leaf {j}");
    }
}

/// V28's list part and cover part from its fixed inputs, byte for byte
#[test]
fn v28_list_and_cover_parts() {
    let v = V::new();
    let x = &v.v3["V28_missed_epoch_list"]["value"];
    let f = &x["fixed inputs"];
    let cid = a32(&x["cid (history off)"]);
    let er = |b: &[u8]| Er {
        epoch: b[..32].try_into().unwrap(),
        period: u32::from_be_bytes(b[32..].try_into().unwrap()),
    };
    let (start, end) = (er(&hx(&f["start ER"])), er(&hx(&f["end ER"])));
    let head = a32(&f["end head entry id"]);
    let salt: [u8; 16] = hx(&f["digest salt S"]).try_into().unwrap();
    let x_w = a32(&f["X_W"]);
    let did = a32(&f["digest id (placeholder)"]);
    let wend = f["window end time"].as_u64().unwrap();
    let entries: Vec<ListEntry> = x["list entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let b = hx(e);
            ListEntry {
                epoch: b[..32].try_into().unwrap(),
                period: u32::from_be_bytes(b[32..36].try_into().unwrap()),
                root: Zeroizing::new(b[36..].try_into().unwrap()),
            }
        })
        .collect();
    let w = Window {
        cid: &cid,
        start: &start,
        end: &end,
        end_head: &head,
        salt: &salt,
    };
    let r0 = a32(&f["root at start"]);
    let lists = missed::list_bodies(&w, &r0, &x_w, &entries).unwrap();
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].items, hx(&x["list ciphertext"]));
    let term1 = Keypair::from_seed(&a32(&v.v2["keys"]["value"]["term key 1 seed"]));
    let cid_part = |b: &Body| part::build(&cid, &did, wend, b, &[], &term1).unwrap();
    assert_eq!(cid_part(&lists[0]), hx(&x["list part (type 4)"]));
    let back = missed::open_list(&w, &r0, &x_w, 0, &lists[0].items).unwrap();
    assert_eq!(back, entries);
    assert_eq!(
        code(missed::open_list(&w, &r0, &x_w, 1, &lists[0].items)),
        Some(Error::Aead)
    );
    assert_eq!(
        code(missed::open_list(&w, &[0; 32], &x_w, 0, &lists[0].items)),
        Some(Error::Aead)
    );
    let u5 = a32(&f["cover node key at the end"]);
    // V28's cover node key is a fixed input, not a tree's: the wrap is sealed as cover_wraps seals it
    let cw = vec![Wrap::seal(&u5, &salt, &cid, 3, &head, 5, &x_w)];
    assert_eq!(cw[0].encode().to_vec(), hx(&x["cover wrap item"]));
    let cb = missed::cover_bodies(&cw).unwrap();
    assert_eq!(cid_part(&cb[0]), hx(&x["cover part (type 5)"]));
    assert_eq!(*cw[0].open(&u5, &salt, &cid, 3, &head).unwrap(), x_w);
    let both = [cb[0].clone(), lists[0].clone()];
    assert_eq!(
        part::root_of(&both).to_vec(),
        hx(&x["parts root over [cover part items, list part items]"])
    );
    // the cap of 16 list parts
    let one = entries[0].clone();
    let many: Vec<ListEntry> = (0..961 * 16 + 1).map(|_| one.clone()).collect();
    assert_eq!(code(missed::list_bodies(&w, &r0, &x_w, &many)), Some(Error::Cap));
    let full = missed::list_bodies(&w, &r0, &x_w, &many[..962]).unwrap();
    // part 1 by hand: ML_1 from the start root and X_W, AAD cid || end ER || u16 1
    let mut ikm = r0.to_vec();
    ikm.extend_from_slice(&x_w);
    let (sb, eb) = (hx(&f["start ER"]), hx(&f["end ER"]));
    let ml1 = kryfo_ktk::label::hkdf(
        &ikm,
        &salt,
        "missed",
        &[&cid, &sb, &eb, &head, &1u16.to_be_bytes()],
    );
    let mut pt = 1u16.to_be_bytes().to_vec();
    pt.extend_from_slice(&one.epoch);
    pt.extend_from_slice(&one.period.to_be_bytes());
    pt.extend_from_slice(&*one.root);
    let aad = [&cid[..], &eb, &1u16.to_be_bytes()].concat();
    assert_eq!(full[1].items, kryfo_ktk::entry::aead_seal(&ml1, &pt, &aad));
    assert_eq!(
        full.iter().map(|b| b.items.len()).collect::<Vec<_>>(),
        vec![18 + 68 * 961, 18 + 68]
    );
    assert_eq!(
        missed::list_bodies(&w, &r0, &x_w, &[]).unwrap()[0].items.len(),
        18
    );
}

/// V37's grow: one part, prefix length 0, checked against its own header
#[test]
fn v37_top_part() {
    let v = V::new();
    let gv = &v.v5["V37_grow"]["value"];
    let e = kryfo_ktk::entry::Entry::parse(&hx(&gv["wire"])).unwrap();
    let rh = RekeyHeader::parse(&e.body).unwrap();
    let tk = Keypair::from_seed(&a32(&v.v2["keys"]["value"]["term key 1 seed"]));
    struct One(Id, RekeyHeader, PublicKey);
    impl Held for One {
        fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)> {
            (*id == self.0).then(|| (self.1.clone(), self.2))
        }
        fn term_key(&self, _: u16, _: u32, _: &[u8; 8]) -> Option<PublicKey> {
            None
        }
    }
    let held = One(e.id(), rh, tk.public());
    let top = hx(&gv["top part"]);
    let p = part::check(&top, None, &e.header.prefix.cid, &held)
        .unwrap()
        .full()
        .unwrap();
    assert!(p.is_top0() && p.prefix.is_empty());
    part::check(&top, Some(&top), &e.header.prefix.cid, &held)
        .unwrap()
        .full()
        .unwrap();
}

/// V25's checkpoint plaintext: parsed, its roots recomputed from V24's items, encoded back byte for byte
#[test]
fn v25_checkpoint() {
    let v = V::new();
    let pt = hx(&v.v3["V25_checkpoint"]["value"]["plaintext"]);
    let c = Checkpoint::parse(&pt).unwrap();
    assert_eq!(c.encode().unwrap(), pt);
    let s = &v.v3["V24_set_roots"]["value"];
    let items = |k: &str| -> Vec<Vec<u8>> { s[k].as_array().unwrap().iter().map(hx).collect() };
    let root = |kind, k: &str| {
        let it = items(k);
        let refs: Vec<&[u8]> = it.iter().map(|x| x.as_slice()).collect();
        set_root(kind, &refs)
    };
    assert_eq!(c.roles_root, root(SetKind::Roles, "role items (sorted)"));
    assert_eq!(c.settings_hash, root(SetKind::Settings, "setting items (sorted)"));
    assert_eq!(c.ban_root, root(SetKind::Bans, "ban items"));
    assert_eq!(c.removed_root, root(SetKind::Removed, "removed items (sorted)"));
    assert_eq!(c.timeout_root, set_root(SetKind::Timeouts, &[]));
    assert!(c.complete && c.depth == 17 && c.previous == [0; 32]);
    assert_eq!(c.delta.settings[0].field, 0x0103);
    assert_eq!(c.delta.bans.len(), 1);
    // refusals: a flag bit, an incomplete delta with items, a repeat, a role code 1, the depth, the length
    let at = |i: usize, x: u8| {
        let mut b = pt.clone();
        b[i] = x;
        Checkpoint::parse(&b).err()
    };
    assert_eq!(at(0, 2), Some(Error::Version));
    assert_eq!(at(194, 3), Some(Error::Reserved));
    assert_eq!(at(194, 0), Some(Error::Value));
    assert_eq!(at(193, 0), Some(Error::Value));
    assert_eq!(at(193, 19), Some(Error::Value));
    assert_eq!(
        Checkpoint::parse(&pt[..pt.len() - 1]).err(),
        Some(Error::Truncated)
    );
    assert_eq!(
        Checkpoint::parse(&[pt.clone(), vec![0]].concat()).err(),
        Some(Error::Trailing)
    );
    let mut twice = c.clone();
    twice.delta.bans.push(twice.delta.bans[0].clone());
    assert_eq!(twice.encode().err(), Some(Error::Order));
    let mut role1 = c.clone();
    role1.delta.roles.push(kryfo_ktk::checkpoint::RoleItem {
        key: [1; 32],
        role: 1,
        card: [0; 32],
    });
    assert_eq!(role1.encode().err(), Some(Error::Value));
    // an empty, incomplete delta is the four zero counts
    let mut skip = c.clone();
    skip.complete = false;
    skip.delta = Delta::default();
    let b = skip.encode().unwrap();
    assert_eq!(&b[194..], &[0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Checkpoint::parse(&b).unwrap(), skip);
    // an incomplete delta is exactly the four zero counts: one byte more is Value, not a parse of it
    let mut longer = b.clone();
    longer[196] = 9;
    longer.push(0);
    assert_eq!(Checkpoint::parse(&longer).err(), Some(Error::Value));
}

/// every truncation and single-byte flip of a part, a top part 0 and a digest header gives a code
#[test]
fn hostile_parts_never_panic() {
    let mut w = World::default();
    let (top, b16) = (junk(2 * WRAP, 1), junk(WRAP, 2));
    let root = part::tree_of(&[part::leaf_hash(&top), part::leaf_hash(&b16)]);
    let id = w.add(1, 8, 3, 2, root);
    let tp = make(
        1,
        &id,
        0,
        0xFF,
        0,
        1,
        2,
        &list(&[le(1, 0xFF, 0, &top), le(1, 16, 0, &b16)]),
        &top,
    );
    let p16 = make(1, &id, 0, 16, 0, 1, 1, &[], &b16);
    let start = 20775 * DAY;
    let dh = digest(2, start, start + 3 * 3600, root, 0, true)
        .sign(&tk1(), &mut 0)
        .unwrap();
    let dtop = make(3, &dh.id(), start + 3 * 3600, 0xFF, 0, 1, 0, &dh.encode(), &[]);
    let lp = make(4, &dh.id(), start + 3 * 3600, 0xFD, 0, 1, 1, &[], &junk(18, 0));
    for b in [&tp, &p16, &dtop, &lp] {
        for n in 0..b.len() {
            let _ = part::check(&b[..n], Some(&tp), &CID, &w);
            let _ = part::check(&b[..n], None, &CID, &w);
            let _ = part::check(&lp, Some(&b[..n]), &CID, &w);
        }
        for i in 0..b.len().min(700) {
            for x in [1u8, 0x80, 0xFF] {
                let mut c = b.clone();
                c[i] ^= x;
                let _ = part::check(&c, Some(&tp), &CID, &w);
                let _ = part::check(&c, Some(&dtop), &CID, &w);
                let _ = part::check(&lp, Some(&c), &CID, &w);
                let c = resign(c);
                let _ = part::check(&c, Some(&dtop), &CID, &w);
                let _ = part::check(&lp, Some(&c), &CID, &w);
                if let Ok(p) = Part::parse(&c) {
                    for k in [0, 2, 3] {
                        let _ = p.item_size(k, u32::MAX).and_then(|n| p.items(n).map(|_| ()));
                    }
                }
            }
        }
    }
    let raw = dh.encode();
    for i in 0..raw.len() {
        let _ = DigestHeader::parse(&raw[..i]);
        let mut c = raw.clone();
        c[i] ^= 0xFF;
        let _ = DigestHeader::parse(&c);
    }
    for n in [0usize, 1, 145, 4096, 65_536] {
        let _ = Part::parse(&vec![1u8; n]);
        let _ = part::parse_leaf_list(&vec![0xFF; n.min(4096)], &root, 0);
    }
}

fn tree3(leaves: &[u32]) -> kryfo_ktk::tree::KeeperTree {
    use kryfo_ktk::tree::{History, KeeperTree, Mode, RekeyInput};
    let input = RekeyInput {
        salt: [7; 16],
        prev: [8; 32],
        period: 5,
        back: None,
    };
    let fresh: Vec<[u8; 32]> = (0..15u8).map(|i| [i + 1; 32]).collect();
    KeeperTree::first_keying(CID, Mode::Private, History::Off, 3, leaves, &fresh, &input)
        .unwrap()
        .0
}

/// a free leaf in the cover holds only the zero key ticked, which anyone computes: the empty seat is wrapped
/// under the throwaway key the caller gives, whether the leaf was always free or emptied by a removal in the
/// window, and the key is zeroized after
#[test]
fn cover_wraps_seal_empty_seats_under_throwaway_keys() {
    use kryfo_ktk::epoch::tick_n;
    use kryfo_ktk::tree::RekeyInput;
    let (s, head, x_w) = ([3u8; 16], [4u8; 32], [5u8; 32]);
    let cover = missed::cover(3, &[7]).unwrap();
    assert_eq!(cover, vec![2, 6, 14]);
    // leaves 6 and 7 free: one empty seat, leaf 6 (node 14)
    let t = tree3(&[0, 1, 2, 3, 4, 5]);
    assert_eq!(missed::empty_seats(&t, &cover), vec![14]);
    assert_eq!(
        code(missed::cover_wraps(
            &t,
            &cover,
            5,
            &s,
            &CID,
            &head,
            &x_w,
            Vec::new()
        )),
        Some(Error::Value)
    );
    let w = missed::cover_wraps(&t, &cover, 5, &s, &CID, &head, &x_w, vec![[0x42; 32]]).unwrap();
    assert_eq!(w.iter().map(|x| x.child).collect::<Vec<_>>(), cover);
    assert_eq!(*w[2].open(&[0x42; 32], &s, &CID, 3, &head).unwrap(), x_w);
    // the wrap a keeper would make with the public key opens for anyone: what the throwaway key prevents
    let zero = tick_n(&CID, &[0; 32], 0).unwrap();
    assert_eq!(*t.key_at(14, 5).unwrap(), *zero);
    assert!(w[2].open(&zero, &s, &CID, 3, &head).is_err());
    // leaf 6 held, then removed in the window
    let mut t = tree3(&[0, 1, 2, 3, 4, 5, 6]);
    let ok = missed::cover_wraps(&t, &cover, 5, &s, &CID, &head, &x_w, Vec::new()).unwrap();
    assert!(ok[2].open(&zero, &s, &CID, 3, &head).is_err());
    let n = t.remove_nodes(&[6]).unwrap().len();
    let input = RekeyInput {
        salt: [9; 16],
        prev: [10; 32],
        period: 6,
        back: None,
    };
    t.remove(&[6], &vec![[0x77; 32]; n], &input).unwrap();
    let tw = vec![[0x43; 32], [0x44; 32]];
    assert_eq!(
        code(missed::cover_wraps(&t, &cover, 6, &s, &CID, &head, &x_w, tw)),
        Some(Error::Value)
    );
    let w = missed::cover_wraps(&t, &cover, 6, &s, &CID, &head, &x_w, vec![[0x43; 32]]).unwrap();
    let ticked = tick_n(&CID, &[0; 32], 1).unwrap();
    let k = t.key_at(14, 6).unwrap();
    assert!(*k == [0; 32] || *k == *ticked, "a removed leaf's key is public");
    assert!(w[2].open(&k, &s, &CID, 3, &head).is_err());
    assert_eq!(*w[2].open(&[0x43; 32], &s, &CID, 3, &head).unwrap(), x_w);
    // the members' nodes still take their wraps, which open under their own keys only
    let w = missed::cover_wraps(&t, &[2, 6], 6, &s, &CID, &head, &x_w, Vec::new()).unwrap();
    assert_eq!(
        *w[1].open(&t.key_at(6, 6).unwrap(), &s, &CID, 3, &head).unwrap(),
        x_w
    );
    assert!(w[1].open(&zero, &s, &CID, 3, &head).is_err());
    // out of order, node 0 and past the tree
    assert_eq!(
        code(missed::cover_wraps(
            &t,
            &[6, 2],
            6,
            &s,
            &CID,
            &head,
            &x_w,
            Vec::new()
        )),
        Some(Error::Order)
    );
    assert_eq!(
        code(missed::cover_wraps(
            &t,
            &[0],
            6,
            &s,
            &CID,
            &head,
            &x_w,
            Vec::new()
        )),
        Some(Error::Value)
    );
    assert_eq!(
        code(missed::cover_wraps(
            &t,
            &[16],
            6,
            &s,
            &CID,
            &head,
            &x_w,
            Vec::new()
        )),
        Some(Error::Value)
    );
}

/// the top part 0 handed in is checked as itself, and its leaf list names only its object's parts
#[test]
fn top_part_is_checked_as_itself() {
    let mut w = World::default();
    let (top, b16, b50) = (junk(2 * WRAP, 1), junk(WRAP, 2), junk(3 * WRAP, 3));
    let root = part::tree_of(&[
        part::leaf_hash(&top),
        part::leaf_hash(&b16),
        part::leaf_hash(&b50),
    ]);
    let id = w.add(1, 8, 6, 3, root);
    let good = list(&[le(1, 0xFF, 0, &top), le(1, 16, 0, &b16), le(1, 50, 0, &b50)]);
    let p16 = make(1, &id, 0, 16, 0, 1, 1, &[], &b16);
    // a top part 0 signed by a stranger, and one with an all-zero signature
    let stranger = make_with(
        1,
        &id,
        0,
        0xFF,
        0,
        1,
        2,
        &good,
        &top,
        &Keypair::from_seed(&[0x99; 32]),
    );
    assert_eq!(
        code(part::check(&p16, Some(&stranger), &CID, &w)),
        Some(Error::Signature)
    );
    let mut zero = make(1, &id, 0, 0xFF, 0, 1, 2, &good, &top);
    let n = zero.len();
    zero[n - 64..].fill(0);
    assert_eq!(
        code(part::check(&p16, Some(&zero), &CID, &w)),
        Some(Error::Signature)
    );
    // a rekey list that does not start at its own top part 0, or names a digest type
    let l7 = junk(LINK, 5);
    let r7 = part::tree_of(&[part::leaf_hash(&top), part::leaf_hash(&l7)]);
    let rid = w.add(1, 8, 3, 2, r7);
    let wrong = list(&[le(1, 0xFF, 0, &top), le(5, 0xFF, 0, &l7)]);
    let tw = make(1, &rid, 0, 0xFF, 0, 1, 2, &wrong, &top);
    assert_eq!(code(part::check(&tw, None, &CID, &w)), Some(Error::Value));
    let c5 = make(5, &rid, 0, 0xFF, 0, 1, 1, &[], &l7[..WRAP]);
    assert!(part::check(&c5, Some(&tw), &CID, &w).is_err());
    // a digest: a forged top whose list merges two leaves, and a type 1 part carrying the header
    let start = 20775 * DAY;
    let end = start + 3 * 3600;
    let (cw, lp) = (junk(WRAP, 6), junk(18, 7));
    let empty: [u8; 0] = [];
    let droot = part::tree_of(&[
        part::leaf_hash(&empty),
        part::leaf_hash(&cw),
        part::leaf_hash(&lp),
    ]);
    let dh = digest(2, start, end, droot, 0, true)
        .sign(&tk1(), &mut 0)
        .unwrap();
    let did = dh.id();
    let dl = list(&[le(3, 0xFF, 0, &empty), le(5, 0xFF, 0, &cw), le(4, 0xFD, 0, &lp)]);
    let dtop = make(
        3,
        &did,
        end,
        0xFF,
        0,
        1,
        0,
        &[dh.encode(), dl.clone()].concat(),
        &[],
    );
    let cover = make(5, &did, end, 0xFF, 0, 1, 1, &[], &cw);
    let listp = make(4, &did, end, 0xFD, 0, 1, 1, &[], &lp);
    for p in [&dtop, &cover, &listp] {
        assert!(!part::check(p, Some(&dtop), &CID, &w).unwrap().is_pending());
    }
    let inner = kryfo_ktk::label::h(&[&[1u8], &part::leaf_hash(&cw), &part::leaf_hash(&lp)]);
    let mut merged = list(&[le(3, 0xFF, 0, &empty)]);
    merged.extend_from_slice(&[4, 0xFD, 0]);
    merged.extend_from_slice(&inner);
    let forged = make_with(
        3,
        &did,
        end,
        0xFF,
        0,
        1,
        0,
        &[dh.encode(), merged].concat(),
        &[],
        &Keypair::from_seed(&[0x99; 32]),
    );
    assert_eq!(
        code(part::check(&listp, Some(&forged), &CID, &w)),
        Some(Error::Signature)
    );
    assert_eq!(
        code(part::check(&cover, Some(&forged), &CID, &w)),
        Some(Error::Signature)
    );
    let as1 = make(1, &did, 0, 0xFF, 0, 1, 0, &[dh.encode(), dl].concat(), &[]);
    assert_eq!(
        code(part::check(&cover, Some(&as1), &CID, &w)),
        Some(Error::Value)
    );
    // the same with the list labelled to match the wrong top type, and a daily top under a running header
    for t in [1u8, 2] {
        let l = list(&[le(t, 0xFF, 0, &empty), le(5, 0xFF, 0, &cw), le(4, 0xFD, 0, &lp)]);
        let wend = if t == 1 { 0 } else { end };
        let wt = make(t, &did, wend, 0xFF, 0, 1, 0, &[dh.encode(), l].concat(), &[]);
        assert_eq!(
            code(part::check(&cover, Some(&wt), &CID, &w)),
            Some(Error::Value),
            "top type {t}"
        );
    }
    // a list that leaves out top part 0 itself
    let r2 = part::tree_of(&[part::leaf_hash(&cw), part::leaf_hash(&lp)]);
    let dh2 = digest(2, start, end, r2, 0, true).sign(&tk1(), &mut 0).unwrap();
    let l2 = list(&[le(5, 0xFF, 0, &cw), le(4, 0xFD, 0, &lp)]);
    let t2 = make(
        3,
        &dh2.id(),
        end,
        0xFF,
        0,
        1,
        0,
        &[dh2.encode(), l2].concat(),
        &[],
    );
    let c2 = make(5, &dh2.id(), end, 0xFF, 0, 1, 1, &[], &cw);
    assert_eq!(code(part::check(&c2, Some(&t2), &CID, &w)), Some(Error::Value));
}

/// a header of another cid, a list part where the header has no list, a one-part rekey's leaf on a part
/// that is not top part 0
#[test]
fn digest_cid_list_flag_and_one_part_leaf() {
    let mut w = World::default();
    let start = 20775 * DAY;
    let end = start + 4 * 3600;
    let (cw, lp0) = (junk(WRAP, 6), junk(18, 7));
    let empty: [u8; 0] = [];
    let root = part::tree_of(&[
        part::leaf_hash(&empty),
        part::leaf_hash(&cw),
        part::leaf_hash(&lp0),
    ]);
    let mut other = digest(2, start, end, root, 0, false);
    other.cid = [0x45; 32];
    let other = other.sign(&tk1(), &mut 0).unwrap();
    let dl = list(&[le(3, 0xFF, 0, &empty), le(5, 0xFF, 0, &cw), le(4, 0xFD, 0, &lp0)]);
    let top = make(
        3,
        &other.id(),
        end,
        0xFF,
        0,
        1,
        0,
        &[other.encode(), dl.clone()].concat(),
        &[],
    );
    assert_eq!(code(part::check(&top, None, &CID, &w)), Some(Error::Cid));
    let dh = digest(2, start, end, root, 0, false)
        .sign(&tk1(), &mut 0)
        .unwrap();
    let top = make(3, &dh.id(), end, 0xFF, 0, 1, 0, &[dh.encode(), dl].concat(), &[]);
    // the list part is under the root and in the list, but the header says no list
    let lp = make(4, &dh.id(), end, 0xFD, 0, 1, 1, &[], &lp0);
    assert_eq!(code(part::check(&lp, Some(&top), &CID, &w)), Some(Error::Value));
    let items = junk(WRAP, 2);
    let one = w.add(1, 8, 1, 1, part::leaf_hash(&items));
    let t0 = make(1, &one, 0, 0xFF, 0, 1, 1, &[], &items);
    let b16 = make(1, &one, 0, 16, 0, 1, 1, &[], &items);
    part::check(&t0, None, &CID, &w).unwrap().full().unwrap();
    assert_eq!(code(part::check(&b16, Some(&t0), &CID, &w)), Some(Error::Value));
}

/// a digest is signed by the keeper of its end head's term, and its window runs forward
#[test]
fn digest_term_and_window_order() {
    let start = 20775 * DAY;
    let mut d = digest(2, start, start + 3600, [1; 32], 0, false);
    d.end_head.pos = Pos::new(5, 9, 3);
    assert_eq!(d.clone().sign(&tk1(), &mut 0).err(), Some(Error::Value));
    d.end_head.pos = Pos::new(0, 1, 3);
    d.start_er.period = 99;
    d.end_er.period = 1;
    assert_eq!(d.clone().sign(&tk1(), &mut 0).err(), Some(Error::Value));
    d.end_er.period = 99;
    d.sign(&tk1(), &mut 0).unwrap();
}

/// V36's checkpoint from the writer: V24's sets with the V10 ban, then the lift; one ban item of kind 0
#[test]
fn v36_checkpoint_from_the_state() {
    let v = V::new();
    let s = &v.v3["V24_set_roots"]["value"];
    let items = |k: &str| -> Vec<Vec<u8>> { s[k].as_array().unwrap().iter().map(hx).collect() };
    let mut before = State::default();
    for r in items("role items (sorted)") {
        before
            .roles
            .insert(r[..32].try_into().unwrap(), (r[32], r[33..].try_into().unwrap()));
    }
    for x in items("setting items (sorted)") {
        before
            .settings
            .insert(u16::from_be_bytes([x[0], x[1]]), x[4..].to_vec());
    }
    for b in items("ban items") {
        before.bans.insert((b[..32].try_into().unwrap(), b[32]));
    }
    let mut now = before.clone();
    now.bans.clear();
    let removed = items("removed items (sorted)");
    let refs: Vec<&[u8]> = removed.iter().map(|x| x.as_slice()).collect();
    let l = v.five("V36_lift_ban");
    let e = kryfo_ktk::entry::Entry::parse(&hx(&l["checkpoint"]["wire"])).unwrap();
    let (c, kept) = checkpoint::write(
        a32(&v.v3["V25_checkpoint"]["value"]["entry id"]),
        &before,
        &now,
        set_root(SetKind::Removed, &refs),
        17,
        e.header.prefix.time,
    )
    .unwrap();
    assert_eq!(c.encode().unwrap(), hx(&l["checkpoint"]["plaintext"]));
    assert_eq!(c.delta.bans.len(), 1);
    assert_eq!(kept, now);
}

fn k(n: u8) -> [u8; 32] {
    [n; 32]
}

/// the writer's delta (9.3) is the net change, and a member reading it gets the keeper's state
#[test]
fn the_delta_is_the_net_change() {
    let t = 1_000;
    let mut b = State::default();
    b.roles.insert(k(1), (4, k(0x11)));
    b.roles.insert(k(2), (2, [0; 32]));
    b.settings.insert(1, b"x".to_vec());
    b.settings.insert(2, b"y".to_vec());
    b.bans.extend([(k(0x21), 1), (k(0x22), 1), (k(0x23), 2)]);
    b.timeouts
        .extend([(k(0x31), 500), (k(0x32), 2_000), (k(0x33), 3_000)]);
    let mut n = State::default();
    n.roles.insert(k(1), (5, k(0x12)));
    n.roles.insert(k(3), (3, [0; 32]));
    n.settings.insert(1, b"z".to_vec());
    n.settings.insert(3, b"w".to_vec());
    n.bans
        .extend([(k(0x22), 1), (k(0x23), 2), (k(0x24), 1), (k(0x25), 2)]);
    n.timeouts
        .extend([(k(0x32), 2_000), (k(0x34), 5_000), (k(0x35), 900)]);
    let rm = set_root(SetKind::Removed, &[&k(0x41)]);
    let (c, kept) = checkpoint::write(k(9), &b, &n, rm, 5, t).unwrap();
    assert!(c.complete);
    let d = &c.delta;
    let role = |key, role, card| RoleItem { key, role, card };
    assert_eq!(
        d.roles,
        vec![
            role(k(1), 5, k(0x12)),
            role(k(2), 0, [0; 32]),
            role(k(3), 3, [0; 32])
        ]
    );
    let set = |field, v: &[u8]| SettingItem {
        field,
        value: v.to_vec(),
    };
    assert_eq!(d.settings, vec![set(1, b"z"), set(2, b""), set(3, b"w")]);
    let ban = |line, kind| BanItem { line, kind };
    assert_eq!(d.bans, vec![ban(k(0x21), 0), ban(k(0x24), 1), ban(k(0x25), 2)]);
    // 0x31 ran out by itself, 0x33 ended early, 0x35 ends before the checkpoint: not in the set
    let to = |key, end| TimeoutItem { key, end };
    assert_eq!(d.timeouts, vec![to(k(0x33), 0), to(k(0x34), 5_000)]);
    assert!(!kept.timeouts.contains_key(&k(0x35)));
    assert_eq!(kept, n.at(t));
    let pt = c.encode().unwrap();
    let back = Checkpoint::parse(&pt).unwrap();
    assert_eq!(back, c);
    assert_eq!(b.catch_up(&back, t).unwrap(), kept);
    assert_eq!(back.removed_root, rm);
    // nothing changed: an empty, complete delta
    let (same, _) = checkpoint::write(k(9), &kept, &n, rm, 5, t).unwrap();
    assert!(same.complete && same.delta.is_empty());
    // what the delta cannot say: a frozen line unfrozen, one line frozen and banned at once. the roots stay
    // the state's, the delta is the four zero counts, a member replays
    let mut thawed = n.clone();
    thawed.bans.remove(&(k(0x23), 2));
    let mut both = n.clone();
    both.bans.extend([(k(0x26), 1), (k(0x26), 2)]);
    for now in [&thawed, &both] {
        let (c, kept) = checkpoint::write(k(9), &b, now, rm, 5, t).unwrap();
        assert!(!c.complete && c.delta.is_empty());
        assert!(now.at(t).matches(&c) && kept == now.at(t));
        let pt = c.encode().unwrap();
        assert_eq!(pt[194..], [0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            b.catch_up(&Checkpoint::parse(&pt).unwrap(), t).err(),
            Some(Error::NotHeld)
        );
    }
    // a delta the sealed body cannot hold: left out as well
    let mut big = n.clone();
    for f in 0..64u16 {
        big.settings.insert(0x100 + f, vec![7; 512]);
    }
    let (c, _) = checkpoint::write(k(9), &b, &big, rm, 5, t).unwrap();
    assert!(!c.complete && big.at(t).matches(&c));
    assert!(c.encode().unwrap().len() < 300);
    // a role the roles set never holds, or a depth out of range, is refused
    let mut bad = n.clone();
    bad.roles.insert(k(4), (1, [0; 32]));
    assert_eq!(
        checkpoint::write(k(9), &b, &bad, rm, 5, t).err(),
        Some(Error::Value)
    );
    assert_eq!(
        checkpoint::write(k(9), &b, &n, rm, 0, t).err(),
        Some(Error::Value)
    );
}
