//! ktk_part_open through the c abi: a member takes the whole parts the keeper signed (ktk_parts_sign, or the
//! core for a repair), checked against the rekey entry, and applies what comes out; anything it does not need
//! or that is not the keeper's is refused, and a missing part says so

use ktk::entry::{self, Entry, Prefix, Trailer, types};
use ktk::label::h;
use ktk::part::{self, Part};
use ktk::sig::Keypair;
use ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput, Voided};
use ktk::types::Pos;

use crate::tests::{
    CID, Rk, TERM_SEED, apply, cert_for, ffi, fields, first_keying, list, rebuilt_member, rekey, term_pub,
};
use crate::tests_parts::sign;
use crate::wire::Writer;
use crate::*;

/// what ktk_part_open gives: leaf list, wrap parts as the member calls take them, link items, seal item
#[derive(Debug)]
struct Opened {
    list: Vec<u8>,
    parts: Vec<Vec<u8>>,
    links: Vec<u8>,
    seal: Vec<u8>,
}

fn open_under(term: &[u8; 32], wire: &[u8], leaf: u32, given: &[Vec<u8>]) -> Result<Opened, i32> {
    let w = Writer::default()
        .bytes(&CID)
        .bytes(term)
        .bytes(wire)
        .u32(leaf)
        .bytes(&list(given))
        .done();
    let f = fields(&ffi(ktk_part_open, &w)?);
    assert_eq!(f.len(), 4);
    Ok(Opened {
        list: f[0].clone(),
        parts: fields(&f[1]),
        links: f[2].clone(),
        seal: f[3].clone(),
    })
}

fn open(wire: &[u8], leaf: u32, given: &[Vec<u8>]) -> Result<Opened, i32> {
    open_under(&term_pub(), wire, leaf, given)
}

/// what a member at a leaf fetches from relays: the top bucket (wraps and links), its own bucket, its seal
fn fetch(parts: &[Vec<u8>], depth: u8, leaf: u32) -> Vec<Vec<u8>> {
    let mine = parts::own_bucket(depth, leaf).unwrap();
    parts
        .iter()
        .filter(|b| {
            let p = Part::parse(b).unwrap();
            match p.ptype {
                part::TYPE_SEAL => p.window_end == u64::from(leaf),
                _ => p.bucket == part::BUCKET_TOP || p.bucket == mine,
            }
        })
        .cloned()
        .collect()
}

fn depth_of(wire: &[u8]) -> u8 {
    ktk::rekey::RekeyHeader::parse(&Entry::parse(wire).unwrap().body)
        .unwrap()
        .depth
}

/// the rekey as ktk_member_apply takes it, from what ktk_part_open gave
fn as_rk(r: &Rk, o: &Opened) -> Rk {
    Rk {
        keeper: Vec::new(),
        wire: r.wire.clone(),
        epoch: r.epoch.clone(),
        parts: o.parts.clone(),
        list: o.list.clone(),
    }
}

/// a removal over three buckets, a link reset's root-only rekey and a grow: each member opens the whole
/// parts of its top bucket and its own bucket and lands where the keeper's stored parts take it
#[test]
fn members_open_what_the_keeper_signed() {
    let r1 = first_keying(8, &[0, 5, 7, 64, 65, 200, 202, 255]);
    let r2 = rekey(&r1.keeper, 1, &[64, 200], &[], 2, &r1.epoch, 3).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[], &[], 3, &r2.epoch, 3).unwrap();
    let r4 = rekey(&r3.keeper, 4, &[], &[], 4, &r3.epoch, 3).unwrap();
    // leaf 0 has nothing in its bucket, 65 and 202 lost a sibling in theirs (16 and 50)
    for leaf in [0u32, 65, 202] {
        let mut a = rebuilt_member(&r1, leaf, true, &[]).unwrap();
        for (i, r) in [&r2, &r3, &r4].into_iter().enumerate() {
            let ps = sign(&CID, 3, &TERM_SEED, &r.wire, 1, &r.parts).unwrap();
            let mut got = fetch(&ps, depth_of(&r.wire), leaf);
            got.reverse();
            let o = open(&r.wire, leaf, &got).unwrap();
            assert!(o.links.is_empty() && o.seal.is_empty());
            assert_eq!(o.list, r.list, "rekey {i}");
            // the top bucket first
            let first = crate::wire::Reader::new(&o.parts[0]).u32().unwrap();
            assert_eq!(first, 0xFF);
            let next = apply(&a, &as_rk(r, &o)).unwrap();
            assert_eq!(next, apply(&a, r).unwrap(), "leaf {leaf} rekey {i}");
            if i == 0 && leaf != 0 {
                assert!(o.parts.len() >= 2, "its own bucket came along");
            }
            if i == 1 {
                assert_eq!((o.parts.len(), o.list.len()), (1, 0), "root only: one part");
            }
            a = next;
        }
    }
}

/// the seal items ktk_keeper_rebuild_seals gives for leaves of the keeper's newest rebuild, with the X-Wing
/// seed each member keeps
fn seals(keeper: &[u8], leaves: &[u32]) -> Vec<Vec<u8>> {
    let page: Vec<Vec<u8>> = leaves
        .iter()
        .map(|&leaf| {
            let public = ktk::xwing::public_key(&[leaf as u8 + 0x60; 32]).unwrap();
            Writer::default()
                .u32(leaf)
                .bytes(&public)
                .bytes(&cert_for(leaf, &TERM_SEED).0)
                .done()
                .to_vec()
        })
        .collect();
    let w = Writer::default()
        .bytes(&CID)
        .u32(1)
        .u32(0)
        .bytes(keeper)
        .bytes(&list(&page))
        .done();
    fields(&fields(&ffi(ktk_keeper_rebuild_seals, &w).unwrap())[0])
}

/// ktk_member_rebuilt from what ktk_part_open gave
fn rebuilt_from(r: &Rk, o: &Opened, leaf: u32, first: bool, held: &[u8]) -> Result<Vec<u8>, i32> {
    let (cert, mc) = cert_for(leaf, &TERM_SEED);
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .u32(u32::from(first))
        .bytes(&term_pub())
        .bytes(&mc)
        .bytes(held)
        .bytes(&r.wire)
        .u32(leaf)
        .bytes(&[leaf as u8 + 0x60; 32])
        .bytes(&o.seal)
        .bytes(&o.list)
        .bytes(&list(&o.parts))
        .done();
    let f = fields(&ffi(ktk_member_rebuilt, &w)?);
    assert_eq!(f[1], cert);
    Ok(f[0].clone())
}

/// the first keying and a later rebuild: each member opens the wrap parts and its own seal part, and gets
/// the path the stored parts give
#[test]
fn members_open_rebuilds_with_their_seal() {
    let leaves = [0u32, 5, 64, 200];
    let r1 = first_keying(8, &leaves);
    let r2 = rekey(&r1.keeper, 3, &[], &[], 2, &r1.epoch, 3).unwrap();
    for (r, first) in [(&r1, true), (&r2, false)] {
        let mut ps = sign(&CID, 3, &TERM_SEED, &r.wire, 1, &r.parts).unwrap();
        ps.extend(sign(&CID, 3, &TERM_SEED, &r.wire, 6, &seals(&r.keeper, &leaves)).unwrap());
        for leaf in leaves {
            let held = if first {
                Vec::new()
            } else {
                rebuilt_member(&r1, leaf, true, &[]).unwrap()
            };
            let o = open(&r.wire, leaf, &fetch(&ps, 8, leaf)).unwrap();
            assert_eq!(o.seal.len(), part::SEAL_ITEM);
            assert_eq!(&o.seal[..4], &leaf.to_be_bytes());
            let got = rebuilt_from(r, &o, leaf, first, &held).unwrap();
            assert_eq!(got, rebuilt_member(r, leaf, first, &held).unwrap(), "leaf {leaf}");
            // the seal is needed: without it nothing comes out
            let no_seal: Vec<Vec<u8>> = fetch(&ps, 8, leaf)
                .into_iter()
                .filter(|b| Part::parse(b).unwrap().ptype != part::TYPE_SEAL)
                .collect();
            assert_eq!(open(&r.wire, leaf, &no_seal).unwrap_err(), KTK_ERR_TRUNCATED);
        }
        // another member's seal is not this one's to take
        let mut other = fetch(&ps, 8, 0);
        other.extend(
            fetch(&ps, 8, 5)
                .into_iter()
                .filter(|b| Part::parse(b).unwrap().ptype == part::TYPE_SEAL),
        );
        assert_eq!(open(&r.wire, 0, &other).unwrap_err(), KTK_ERR_VALUE);
    }
}

fn keys(tag: u8, n: usize) -> Vec<[u8; 32]> {
    (0..n).map(|i| h(&[&[tag], &(i as u32).to_be_bytes()])).collect()
}

/// a repair the core makes (no ffi call does), its entry signed by the term key at (0, 1, 2) on the epoch the
/// members are at, and its whole parts under the same key
struct Repair {
    wire: Vec<u8>,
    id: [u8; 32],
    parts: Vec<Vec<u8>>,
    rekey: Rekey,
    members: Vec<(u32, Vec<u8>)>,
    history: u32,
}

fn repair(history: History, depth: u8, leaves: &[u32], removed: &[u32], watch: &[u32]) -> Repair {
    let on = history == History::On;
    let input = |n: u8, back: Option<Back<'static>>| RekeyInput {
        salt: [n; 16],
        prev: [n; 32],
        period: 0,
        back,
    };
    let cap = 1usize << depth;
    let (base, r0) = KeeperTree::first_keying(
        CID,
        Mode::Private,
        history,
        depth,
        leaves,
        &keys(1, 2 * cap - 1),
        &input(1, None),
    )
    .unwrap();
    let rr0 = r0.reference();
    let tk = Keypair::from_seed(&TERM_SEED);
    let members = watch
        .iter()
        .map(|&leaf| {
            let path = MemberPath::from_first_keying(
                CID,
                history,
                &rr0,
                leaf,
                &base.leaf_key(leaf).unwrap(),
                &r0.wraps,
            )
            .unwrap();
            let b = crate::tree::Member {
                path,
                epoch: [0; 32],
                at: Pos::new(0, 1, 1),
                kid: tk.kid(),
                start: None,
                seeds: None,
            }
            .encode()
            .to_vec();
            (leaf, b)
        })
        .collect();
    static CK: [u8; 32] = [0x71; 32];
    static HS: [u8; 32] = [0x72; 32];
    let back = || on.then_some(Back { ck: &CK, hs: &HS });
    let mut voided = base.clone();
    let nodes = voided.remove_nodes(removed).unwrap();
    voided
        .remove(removed, &keys(2, nodes.len()), &input(2, back()))
        .unwrap();
    let mut t = base.clone();
    let n = t.repair_nodes(&[&voided], removed, &[], 0).unwrap().len();
    let lost = [Voided {
        epoch: [0x55; 32],
        ck: &CK,
        hs: &HS,
    }];
    let gone: &[Voided] = if on { &lost } else { &[] };
    let r = t
        .repair(&[&voided], removed, &[], &keys(3, n), &input(3, back()), gone)
        .unwrap();
    let p = Prefix {
        etype: types::REKEY,
        flags: 0,
        cid: CID,
        pos: Pos::new(0, 1, 2),
        prev: r.prev,
        time: 1,
        epoch: [0; 32],
        period: 0,
        signer: tk.kid(),
    };
    let e = entry::build(p, r.header(1, [0; 32]).encode(), &tk, Trailer::default());
    let bodies = part::repair_bodies(&r.repair_wraps, &r.voided).unwrap();
    let parts = part::build_all(&CID, &e.id(), 0, &bodies, &[], &tk).unwrap();
    Repair {
        wire: e.encode(),
        id: e.id(),
        parts,
        rekey: r,
        members,
        history: u32::from(on),
    }
}

fn apply_repair(x: &Repair, m: &[u8], list_: &[u8], parts: &[Vec<u8>]) -> Result<Vec<u8>, i32> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(x.history)
        .bytes(m)
        .bytes(&term_pub())
        .bytes(&x.wire)
        .bytes(list_)
        .bytes(&list(parts))
        .done();
    ffi(ktk_member_apply, &w)
}

fn repair_keys(x: &Repair, m: &[u8]) -> Vec<Vec<u8>> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(x.history)
        .bytes(m)
        .bytes(&x.id)
        .bytes(&[0xAB; 16])
        .done();
    fields(&ffi(ktk_epoch_keys, &w).unwrap())
}

/// a repair at depth 8 (buckets) and one with history on (the voided epoch link part): each member opens its
/// parts, 56 B wraps, and reaches the repair's root; with its own bucket's part held back it gets 29 from
/// both ktk_part_open and ktk_member_apply, never a stale path
#[test]
fn members_open_a_repair() {
    let deep = repair(History::Off, 8, &[0, 5, 64, 65, 200, 202], &[64], &[0, 65, 202]);
    let want = ktk::epoch::EpochKeys::derive(
        &deep.rekey.root,
        &CID,
        &ktk::types::Er {
            epoch: deep.id,
            period: 0,
        },
    );
    assert!(deep.parts.len() >= 2);
    for (leaf, m) in &deep.members {
        let o = open(&deep.wire, *leaf, &fetch(&deep.parts, 8, *leaf)).unwrap();
        assert!(o.links.is_empty());
        for p in &o.parts {
            let f = fields(p);
            assert!(!f[3].is_empty() && f[3].len().is_multiple_of(56));
        }
        let got = apply_repair(&deep, m, &o.list, &o.parts).unwrap();
        assert_eq!(repair_keys(&deep, &got)[0], *want.content, "leaf {leaf}");
    }
    // leaf 65's own bucket (16) held back: refused before any key work, and by the member call too
    let (leaf, m) = &deep.members[1];
    let top_only: Vec<Vec<u8>> = fetch(&deep.parts, 8, *leaf)
        .into_iter()
        .filter(|b| Part::parse(b).unwrap().bucket == 0xFF)
        .collect();
    // a withheld repair part is 29 here too: fetch the leaf list's parts, from other relays too
    assert_eq!(open(&deep.wire, *leaf, &top_only).unwrap_err(), KTK_ERR_NOT_HELD);
    // no top part 0 (no leaf list yet), or nothing at all: 29 as well
    let no_top: Vec<Vec<u8>> = fetch(&deep.parts, 8, *leaf)
        .into_iter()
        .filter(|b| {
            let p = Part::parse(b).unwrap();
            (p.ptype, p.bucket, p.index) != (1, 0xFF, 0)
        })
        .collect();
    assert_eq!(open(&deep.wire, *leaf, &no_top).unwrap_err(), KTK_ERR_NOT_HELD);
    assert_eq!(open(&deep.wire, *leaf, &[]).unwrap_err(), KTK_ERR_NOT_HELD);
    let full = open(&deep.wire, *leaf, &fetch(&deep.parts, 8, *leaf)).unwrap();
    // a withheld part is 29 from the member call: fetch again before taking it as removed
    assert_eq!(
        apply_repair(&deep, m, &full.list, &full.parts[..1]),
        Err(crate::KTK_ERR_NOT_HELD)
    );
    // tuples that are not under the parts root, and none at all
    let mut bent = full.parts.clone();
    let k = bent[1].len() - 1;
    bent[1][k] ^= 1;
    assert_eq!(apply_repair(&deep, m, &full.list, &bent), Err(KTK_ERR_VALUE));
    assert_eq!(
        apply_repair(&deep, m, &full.list, &[]),
        Err(crate::KTK_ERR_NOT_HELD)
    );

    let on = repair(History::On, 3, &[0, 1, 2, 3], &[3], &[0, 2]);
    assert_eq!(on.parts.len(), 2, "top wraps and the voided epoch link part");
    for (leaf, m) in &on.members {
        let o = open(&on.wire, *leaf, &on.parts).unwrap();
        assert_eq!(o.links, on.rekey.voided.concat());
        let got = apply_repair(&on, m, &o.list, &o.parts).unwrap();
        let want = ktk::epoch::EpochKeys::derive(
            &on.rekey.root,
            &CID,
            &ktk::types::Er {
                epoch: on.id,
                period: 0,
            },
        );
        assert_eq!(repair_keys(&on, &got)[0], *want.content);
        // the link part is part of the top bucket: needed, and withheld it is 29
        assert_eq!(
            open(&on.wire, *leaf, &on.parts[..1]).unwrap_err(),
            KTK_ERR_NOT_HELD
        );
    }
}

/// what ktk_part_open refuses
#[test]
fn part_open_refusals() {
    let r1 = first_keying(8, &[0, 5, 64, 65, 200, 202]);
    let r2 = rekey(&r1.keeper, 1, &[64, 200], &[], 2, &r1.epoch, 3).unwrap();
    let ps = sign(&CID, 3, &TERM_SEED, &r2.wire, 1, &r2.parts).unwrap();
    let mine = fetch(&ps, 8, 65);
    assert!(mine.len() >= 2);
    assert!(open(&r2.wire, 65, &mine).is_ok());
    // no top part 0, or nothing
    assert_eq!(open(&r2.wire, 65, &mine[1..]).unwrap_err(), KTK_ERR_TRUNCATED);
    assert_eq!(open(&r2.wire, 65, &[]).unwrap_err(), KTK_ERR_TRUNCATED);
    // its own bucket's part missing
    assert_eq!(open(&r2.wire, 65, &mine[..1]).unwrap_err(), KTK_ERR_TRUNCATED);
    // a part of another bucket
    let other: Vec<Vec<u8>> = ps.iter().filter(|b| !mine.contains(b)).cloned().collect();
    assert!(!other.is_empty());
    let mut more = mine.clone();
    more.push(other[0].clone());
    assert_eq!(open(&r2.wire, 65, &more).unwrap_err(), KTK_ERR_VALUE);
    // the same part twice is one; two different ones at one place are not
    let mut twice = mine.clone();
    twice.push(mine[1].clone());
    assert!(open(&r2.wire, 65, &twice).is_ok());
    let mut bent = mine.clone();
    let n = bent[1].len() - 70;
    bent[1][n] ^= 1;
    assert_eq!(open(&r2.wire, 65, &bent).unwrap_err(), KTK_ERR_SIGNATURE);
    let mut two = mine.clone();
    two.push(bent[1].clone());
    assert_eq!(open(&r2.wire, 65, &two).unwrap_err(), KTK_ERR_ORDER);
    // another term key, another rekey's parts, another community, a leaf past the tree
    let other_key = Keypair::from_seed(&[0x99; 32]).public();
    assert_eq!(
        open_under(&other_key, &r2.wire, 65, &mine).unwrap_err(),
        KTK_ERR_SIGNER
    );
    let r1ps = sign(&CID, 3, &TERM_SEED, &r1.wire, 1, &r1.parts).unwrap();
    let mut mixed = mine.clone();
    mixed.push(fetch(&r1ps, 8, 65)[1].clone());
    assert_eq!(open(&r2.wire, 65, &mixed).unwrap_err(), KTK_ERR_VALUE);
    assert_eq!(open(&r1.wire, 65, &mine).unwrap_err(), KTK_ERR_VALUE);
    assert_eq!(open(&r2.wire, 256, &mine).unwrap_err(), KTK_ERR_VALUE);
    let mut w = Writer::default();
    w.bytes(&[0x32; 32])
        .bytes(&term_pub())
        .bytes(&r2.wire)
        .u32(65)
        .bytes(&list(&mine));
    assert_eq!(ffi(ktk_part_open, &w.done()), Err(KTK_ERR_CID));
    let tk = Keypair::from_seed(&TERM_SEED);
    // a seal part for a rebuild that is not this one, and a seal on this path rekey
    let rb = first_keying(8, &[0, 65]);
    let seal = sign(&CID, 3, &TERM_SEED, &rb.wire, 6, &seals(&rb.keeper, &[65])).unwrap();
    let mut with_seal = mine.clone();
    with_seal.push(seal[0].clone());
    assert_eq!(open(&r2.wire, 65, &with_seal).unwrap_err(), KTK_ERR_VALUE);
    let item = Part::parse(&seal[0]).unwrap().rest[..part::SEAL_ITEM].to_vec();
    let body = part::Body {
        ptype: part::TYPE_SEAL,
        bucket: part::BUCKET_SEAL,
        index: 0,
        count: 1,
        item_count: 1,
        items: item,
    };
    let own = part::build(&CID, &Entry::parse(&r2.wire).unwrap().id(), 65, &body, &[], &tk).unwrap();
    let mut with_seal = mine.clone();
    with_seal.push(own);
    assert_eq!(open(&r2.wire, 65, &with_seal).unwrap_err(), KTK_ERR_VALUE);
    // an entry that is not a rekey
    let e = Entry::parse(&r2.wire).unwrap();
    let mut p = e.header.prefix;
    p.etype = types::CHECKPOINT;
    let hb = entry::build(p, e.body.clone(), &tk, Trailer::default()).encode();
    assert!(open(&hb, 65, &mine).is_err());
    // an old repair header, which names no part
    let x = repair(History::Off, 3, &[0, 1, 2, 3], &[3], &[0]);
    let mut hd = x.rekey.header(1, [0; 32]);
    hd.part_count = 0;
    hd.parts_root = h(&[]);
    let e = Entry::parse(&x.wire).unwrap();
    let old = entry::build(e.header.prefix, hd.encode(), &tk, Trailer::default()).encode();
    assert_eq!(open(&old, 0, &x.parts).unwrap_err(), KTK_ERR_VALUE);
}

/// for the fuzz corpus: a valid open of a three-bucket removal's parts
pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let r1 = first_keying(8, &[0, 5, 64, 65, 200]);
    let r = rekey(&r1.keeper, 1, &[64], &[], 2, &r1.epoch, 3).unwrap();
    let ps = sign(&CID, 3, &TERM_SEED, &r.wire, 1, &r.parts).unwrap();
    let w = Writer::default()
        .bytes(&CID)
        .bytes(&term_pub())
        .bytes(&r.wire)
        .u32(65)
        .bytes(&list(&fetch(&ps, 8, 65)))
        .done()
        .to_vec();
    vec![("part_open", ktk_part_open, w)]
}
