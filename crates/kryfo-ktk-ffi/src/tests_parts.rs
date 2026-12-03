//! ktk_parts_sign through the c abi: the wrap parts and rebuild seals of a stored rekey come out whole and
//! signed (8.4, 10.6), byte for byte as V23, and the relay checker takes them (relaycheck/partsign.sh)

use ktk::entry::{self, Entry, Prefix, Trailer, types};
use ktk::part::{self, Held, Part};
use ktk::rekey::RekeyHeader;
use ktk::sig::{Keypair, PublicKey};
use ktk::types::{Id, Pos};
use ktk::wrap::WRAP_LEN;

use crate::tests::{
    CID, Rk, TERM_SEED, apply, ffi, fields, first_keying, list, load, rebuilt_member, rekey, rk,
};
use crate::wire::{Reader, Writer};
use crate::*;

fn hx(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

pub(crate) fn sign(
    cid: &[u8; 32],
    floor: u32,
    seed: &[u8; 32],
    wire: &[u8],
    ptype: u32,
    given: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, i32> {
    let w = Writer::default()
        .bytes(cid)
        .u32(floor)
        .bytes(seed)
        .bytes(wire)
        .u32(ptype)
        .bytes(&list(given))
        .done();
    ffi(ktk_parts_sign, &w).map(|o| fields(&fields(&o)[0]))
}

/// a whole wrap part read back into the keeper's stored form: bucket u32, index u32, count u32, items
fn stored(p: &[u8]) -> Vec<u8> {
    let x = Part::parse(p).unwrap();
    let n = usize::from(x.item_count) * WRAP_LEN;
    Writer::default()
        .u32(u32::from(x.bucket))
        .u32(u32::from(x.index))
        .u32(u32::from(x.count))
        .bytes(&x.rest[..n])
        .done()
        .to_vec()
}

/// a store that holds one rekey under one term key
struct One(Id, RekeyHeader, PublicKey);

impl One {
    fn of(wire: &[u8], seed: &[u8; 32]) -> One {
        let e = Entry::parse(wire).unwrap();
        One(
            e.id(),
            RekeyHeader::parse(&e.body).unwrap(),
            Keypair::from_seed(seed).public(),
        )
    }
}

impl Held for One {
    fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)> {
        (id == &self.0).then(|| (self.1.clone(), self.2))
    }
    fn term_key(&self, _: u16, _: u32, _: &[u8; 8]) -> Option<PublicKey> {
        None
    }
}

fn period(wire: &[u8]) -> u32 {
    Entry::parse(wire).unwrap().header.prefix.period
}

/// V23 (parts): from the stored parts, in any order, the three rekeys' parts come out byte for byte, also
/// after the floor rose
#[test]
fn v23_parts_byte_for_byte() {
    let x = load("parts/parts.json");
    let c = &x["chain"]["value"];
    let es = c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"]
        .as_array()
        .unwrap();
    let cid = a32(&hx(&c["cid (V28, history off)"]));
    let seed = a32(&hx(&load("vectors-0.2.json")["keys"]["value"]["term key 1 seed"]));
    let v = &x["V23_parts"]["value"];
    for (name, at) in [
        ("first keying (E1)", 2),
        ("remove leaves 64 and 200 (E2)", 5),
        ("join leaf 7 (E3)", 6),
    ] {
        let wire = hx(&es[at]["wire"]);
        let want: Vec<Vec<u8>> = v[name]["parts"].as_array().unwrap().iter().map(hx).collect();
        let mut given: Vec<Vec<u8>> = want.iter().map(|p| stored(p)).collect();
        given.reverse();
        let p = period(&wire);
        assert_eq!(sign(&cid, p, &seed, &wire, 1, &given).unwrap(), want, "{name}");
        assert_eq!(
            sign(&cid, p + 96, &seed, &wire, 1, &given).unwrap(),
            want,
            "{name} later"
        );
    }
}

/// the keeper's own rekeys (a rebuild, a removal over three buckets, a link reset's root-only rekey and a
/// grow): every part passes the core's relay and member check with its top part 0, and read back it is the
/// part the keeper stored, which a member applies
#[test]
fn keeper_rekeys_sign_and_members_apply() {
    let r1 = first_keying(8, &[0, 5, 7, 64, 65, 200, 202, 255]);
    let r2 = rekey(&r1.keeper, 1, &[64, 200], &[], 2, &r1.epoch, 3).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[], &[], 3, &r2.epoch, 3).unwrap();
    let r4 = rekey(&r3.keeper, 4, &[], &[], 4, &r3.epoch, 3).unwrap();
    for (i, r) in [&r1, &r2, &r3, &r4].into_iter().enumerate() {
        let ps = sign(&CID, 3, &TERM_SEED, &r.wire, 1, &r.parts).unwrap();
        assert_eq!(ps.len(), r.parts.len(), "rekey {i}");
        let held = One::of(&r.wire, &TERM_SEED);
        for p in &ps {
            part::check(p, Some(&ps[0]), &CID, &held).unwrap().full().unwrap();
        }
        let top = Part::parse(&ps[0]).unwrap();
        assert_eq!((top.bucket, top.index), (0xFF, 0));
        assert_eq!(top.prefix, r.list, "rekey {i}");
        let mut back: Vec<Vec<u8>> = ps.iter().map(|p| stored(p)).collect();
        let mut kept = r.parts.clone();
        back.sort();
        kept.sort();
        assert_eq!(back, kept, "rekey {i}");
    }
    assert!(r2.parts.len() >= 3, "a removal over three buckets");
    // a member takes the parts it read back from whole ones
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let back = |r: &Rk| Rk {
        keeper: Vec::new(),
        wire: r.wire.clone(),
        epoch: r.epoch.clone(),
        parts: sign(&CID, 3, &TERM_SEED, &r.wire, 1, &r.parts)
            .unwrap()
            .iter()
            .map(|p| stored(p))
            .collect(),
        list: r.list.clone(),
    };
    let a = apply(&a, &back(&r2)).unwrap();
    let a = apply(&a, &back(&r3)).unwrap();
    apply(&a, &back(&r4)).unwrap();
}

/// a certificate of this community for the member at a leaf, issued in term 1
fn cert(cid: &[u8; 32], leaf: u32, seed: &[u8; 32]) -> [u8; ktk::certificate::LEN] {
    let term = Keypair::from_seed(seed);
    ktk::certificate::Certificate {
        cid: *cid,
        mc: Keypair::from_seed(&[leaf as u8 + 0x90; 32]).public(),
        mention_commitment: [1; 32],
        rollover_commitment: [2; 32],
        role: 1,
        term: 1,
        issued: 1,
        issuer: term.kid(),
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(&term)
    .encode()
    .try_into()
    .unwrap()
}

/// the seal items ktk_keeper_rebuild_seals gives for some leaves of the keeper's newest rebuild
fn seals(cid: &[u8; 32], keeper: &[u8], leaves: &[u32], seed: &[u8; 32]) -> Vec<Vec<u8>> {
    let page: Vec<Vec<u8>> = leaves
        .iter()
        .map(|&leaf| {
            let public = ktk::xwing::public_key(&[leaf as u8 + 0x60; 32]).unwrap();
            Writer::default()
                .u32(leaf)
                .bytes(&public)
                .bytes(&cert(cid, leaf, seed))
                .done()
                .to_vec()
        })
        .collect();
    let w = Writer::default()
        .bytes(cid)
        .u32(1)
        .u32(0)
        .bytes(keeper)
        .bytes(&list(&page))
        .done();
    fields(&fields(&ffi(ktk_keeper_rebuild_seals, &w).unwrap())[0])
}

/// rebuild seals: one part each, 1,792 B, window end = the leaf, under no parts root (10.6)
#[test]
fn rebuild_seals_sign() {
    let r1 = first_keying(8, &[0, 5, 200]);
    let items = seals(&CID, &r1.keeper, &[200, 0], &TERM_SEED);
    let ps = sign(&CID, 3, &TERM_SEED, &r1.wire, 6, &items).unwrap();
    assert_eq!(ps.len(), 2);
    let held = One::of(&r1.wire, &TERM_SEED);
    for (p, (item, leaf)) in ps.iter().zip(items.iter().zip([200u64, 0])) {
        assert_eq!(p.len(), 1_792);
        let x = part::check(p, None, &CID, &held).unwrap().full().unwrap();
        assert_eq!((x.ptype, x.bucket, x.window_end), (6, 0xFE, leaf));
        assert_eq!(&x.rest[..item.len()], &item[..]);
    }
    // a seal names a leaf of the tree, and comes only with a rebuild
    let mut far = items[0].clone();
    far[..4].copy_from_slice(&256u32.to_be_bytes());
    assert_eq!(sign(&CID, 3, &TERM_SEED, &r1.wire, 6, &[far]), Err(KTK_ERR_VALUE));
    assert_eq!(
        sign(&CID, 3, &TERM_SEED, &r1.wire, 6, &[items[0][1..].to_vec()]),
        Err(KTK_ERR_VALUE)
    );
    let r2 = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    assert_eq!(sign(&CID, 3, &TERM_SEED, &r2.wire, 6, &items), Err(KTK_ERR_VALUE));
}

#[test]
fn refusals() {
    let r1 = first_keying(8, &[0, 5, 7, 64, 65, 200, 202, 255]);
    let r = rekey(&r1.keeper, 1, &[64, 200], &[], 2, &r1.epoch, 3).unwrap();
    let ok = |given: &[Vec<u8>]| sign(&CID, 3, &TERM_SEED, &r.wire, 1, given);
    assert!(ok(&r.parts).is_ok());
    // another key, another community, a prepare not stored
    assert_eq!(
        sign(&CID, 3, &[0x42; 32], &r.wire, 1, &r.parts),
        Err(KTK_ERR_SIGNER)
    );
    assert_eq!(
        sign(&[0x32; 32], 3, &TERM_SEED, &r.wire, 1, &r.parts),
        Err(KTK_ERR_CID)
    );
    assert_eq!(
        sign(&CID, 2, &TERM_SEED, &r.wire, 1, &r.parts),
        Err(KTK_ERR_UNSAVED)
    );
    // a part left out, one twice, an item changed, a count changed
    assert_eq!(ok(&r.parts[1..]), Err(KTK_ERR_VALUE));
    let twice = [r.parts.clone(), vec![r.parts[1].clone()]].concat();
    assert_eq!(ok(&twice), Err(KTK_ERR_ORDER));
    let mut bent = r.parts.clone();
    let n = bent[1].len();
    bent[1][n - 1] ^= 1;
    assert_eq!(ok(&bent), Err(KTK_ERR_VALUE));
    let mut counted = r.parts.clone();
    counted[1] = {
        let mut x = Reader::new(&r.parts[1]);
        let (b, i, _, items) = (
            x.u32().unwrap(),
            x.u32().unwrap(),
            x.u32().unwrap(),
            x.bytes().unwrap(),
        );
        Writer::default()
            .u32(b)
            .u32(i)
            .u32(2)
            .bytes(items)
            .done()
            .to_vec()
    };
    assert_eq!(ok(&counted), Err(KTK_ERR_VALUE));
    // only types 1 and 6: digests are ktk_keeper_digest's, a repair's links no ffi call makes
    for t in [0, 2, 3, 4, 5, 7, 256] {
        assert_eq!(
            sign(&CID, 3, &TERM_SEED, &r.wire, t, &r.parts).err(),
            Some(if t == 256 { KTK_ERR_FRAMING } else { KTK_ERR_VALUE }),
            "type {t}"
        );
    }
    // an entry of another type under the same key
    let e = Entry::parse(&r.wire).unwrap();
    let other = entry::build(
        Prefix {
            etype: types::REQUESTS,
            ..e.header.prefix
        },
        e.body.clone(),
        &Keypair::from_seed(&TERM_SEED),
        Trailer::default(),
    );
    assert!(sign(&CID, 3, &TERM_SEED, &other.encode(), 1, &r.parts).is_err());
}

/// the hand-off to the go relay checker: a chain on the V28 community (genesis and owner start of
/// parts.json), then the keeper's first keying, a link reset's root-only rekey, a removal and a grow made
/// through the abi under term key 1, their parts and two rebuild seals. written to KTK_PARTSIGN_OUT when it
/// is set; relaycheck/partsign.sh then runs TestPartsSignedByTheFFI on it
#[test]
fn relay_handoff() {
    let x = load("parts/parts.json");
    let c = &x["chain"]["value"];
    let es = c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"]
        .as_array()
        .unwrap();
    let cid = a32(&hx(&c["cid (V28, history off)"]));
    let seed = a32(&hx(&load("vectors-0.2.json")["keys"]["value"]["term key 1 seed"]));
    let genesis = hx(&es[0]["wire"]);
    let start = hx(&es[1]["wire"]);
    let fields_of = |w: &mut Writer, sq: u64, prev: &[u8], time: u64, epoch: &[u8], period: u32| {
        w.bytes(&seed)
            .bytes(&Pos::new(0, 1, sq).bytes())
            .bytes(prev)
            .u64(time)
            .bytes(epoch)
            .u32(period)
            .u32(sq as u32)
            .bytes(&[5; 32])
            .u32(period);
    };
    let mut w = Writer::default();
    w.bytes(&cid)
        .u32(1)
        .u32(0)
        .u32(8)
        .bytes(&crate::tests::leaves(&[0, 5, 7, 64, 65, 200, 202, 255]));
    fields_of(
        &mut w,
        1,
        &Entry::parse(&start).unwrap().id(),
        1_794_916_860,
        &[0; 32],
        1_994_352,
    );
    let r1 = rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let sealed = seals(&cid, &r1.keeper, &[0, 200], &seed);
    let next = |r: &Rk, kind: u32, removed: &[u32], sq: u64, time: u64, period: u32| {
        let mut w = Writer::default();
        w.bytes(&cid)
            .u32(1)
            .u32(0)
            .bytes(&r.keeper)
            .u32(kind)
            .bytes(&crate::tests::leaves(removed))
            .bytes(&crate::tests::leaves(&[]));
        fields_of(&mut w, sq, &r.epoch, time, &r.epoch, period);
        rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap())
    };
    let r2 = next(&r1, 1, &[], 2, 1_794_916_920, 1_994_352);
    let r3 = next(&r2, 1, &[64, 200], 3, 1_794_978_000, 1_994_420);
    let r4 = next(&r3, 4, &[], 4, 1_794_981_600, 1_994_424);
    let mut rekeys = Vec::new();
    for r in [&r1, &r2, &r3, &r4] {
        let ps = sign(&cid, period(&r.wire), &seed, &r.wire, 1, &r.parts).unwrap();
        let held = One::of(&r.wire, &seed);
        for p in &ps {
            part::check(p, Some(&ps[0]), &cid, &held).unwrap().full().unwrap();
        }
        rekeys.push(ps);
    }
    let seal_parts = sign(&cid, 1_994_424, &seed, &r1.wire, 6, &sealed).unwrap();
    let Ok(out) = std::env::var("KTK_PARTSIGN_OUT") else {
        return;
    };
    let h = |b: &[u8]| serde_json::Value::String(hex::encode(b));
    let wires: Vec<serde_json::Value> = [&genesis, &start, &r1.wire, &r2.wire, &r3.wire, &r4.wire]
        .iter()
        .map(|b| h(b))
        .collect();
    let v = serde_json::json!({
        "cid": h(&cid),
        "now": 1_794_981_600u64 + 3_600,
        "wires": wires,
        "rekeys": rekeys.iter().map(|ps| ps.iter().map(|p| h(p)).collect::<Vec<_>>()).collect::<Vec<_>>(),
        "seals": seal_parts.iter().map(|p| h(p)).collect::<Vec<_>>(),
    });
    std::fs::write(out, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

/// for the fuzz corpus: a valid call with a three-bucket removal
pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let r1 = first_keying(8, &[0, 5, 64, 200]);
    let r = rekey(&r1.keeper, 1, &[64], &[], 2, &r1.epoch, 3).unwrap();
    let w = Writer::default()
        .bytes(&CID)
        .u32(3)
        .bytes(&TERM_SEED)
        .bytes(&r.wire)
        .u32(1)
        .bytes(&list(&r.parts))
        .done()
        .to_vec();
    vec![("parts_sign", ktk_parts_sign, w)]
}
