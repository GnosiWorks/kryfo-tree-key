//! a member's read-auth keys after each rekey (8.5, 11.2): the seed is derived at the rekey's own period and
//! kept in the blob with the one before, so the pair matches what the keeper's descriptor lists

use ktk::entry::Entry;
use ktk::rekey::RekeyHeader;
use ktk::tree::{History, MemberPath};
use ktk::types::Pos;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::tests::{CID, Ext, apply, first_keying, load, rebuilt_member, rekey};
use crate::tree::{Member, Seeds};
use crate::wire::Writer;
use crate::*;

fn fields(b: &[u8]) -> Vec<Vec<u8>> {
    crate::tests::fields(b)
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn ra_in(cid: &[u8], h: u32, m: &[u8]) -> Vec<u8> {
    Writer::default().bytes(cid).u32(h).bytes(m).done().to_vec()
}

/// the six fields of ktk_member_read_auth
fn ra(m: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    crate::tests::ffi(ktk_member_read_auth, &ra_in(&CID, 0, m)).map(|o| fields(&o))
}

/// offset 60 of a rekey entry: the key the keeper's descriptor lists for that epoch
fn carried(wire: &[u8]) -> Vec<u8> {
    RekeyHeader::parse(&Entry::parse(wire).unwrap().body)
        .unwrap()
        .read_auth
        .to_vec()
}

/// the descriptor's 64 B read-auth field as the keeper writes it after a rekey: new key, then the one before
fn descriptor_field(now: &[u8], before: &[u8]) -> Vec<u8> {
    [now, before].concat()
}

/// the member's pair in the same layout
fn member_field(m: &[u8]) -> Vec<u8> {
    let f = ra(m).unwrap();
    [f[2].clone(), f[5].clone()].concat()
}

fn advance(m: &[u8], p: u32) -> Vec<u8> {
    let w = Writer::default().bytes(&CID).u32(0).bytes(m).u32(p).done();
    crate::tests::ffi(ktk_member_advance, &w).unwrap()
}

fn version(m: &[u8]) -> u32 {
    u32::from_le_bytes(m[4..8].try_into().unwrap())
}

/// the keeper's newest seed, the one carried at offset 60
fn keeper_seed(keeper: &[u8]) -> Vec<u8> {
    let k = crate::tree::Keeper::from_blob(keeper, &CID, ktk::tree::Mode::Private, History::Off).unwrap();
    k.newest().unwrap().1.to_vec()
}

#[test]
fn a_member_follows_three_rekeys() {
    // members at leaves 0 and 9 of a depth 4 tree, history off
    let r1 = first_keying(4, &[0, 9]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let b = rebuilt_member(&r1, 9, true, &[]).unwrap();
    assert_eq!(version(&a), 3);
    let f = ra(&a).unwrap();
    assert_eq!(f.len(), 6);
    assert_eq!(f[0], keeper_seed(&r1.keeper));
    assert_eq!(f[2], carried(&r1.wire));
    assert!(
        f[3].is_empty() && f[4].is_empty() && f[5].is_empty(),
        "the first keying has none before it"
    );
    // the sk is the one ktk_read_auth_key gives for the seed
    let k = fields(
        &crate::tests::ffi(
            ktk_read_auth_key,
            &Writer::default().bytes(&CID).bytes(&f[0]).done(),
        )
        .unwrap(),
    );
    assert_eq!((&k[0], &k[1]), (&f[1], &f[2]));
    // rekey 1: a join at a later period; the member ticks on after it and still holds the pair
    let r2 = rekey(&r1.keeper, 1, &[], &[3], 2, &r1.epoch, 4).unwrap();
    let a = advance(&apply(&a, &r2).unwrap(), 5);
    let b = apply(&b, &r2).unwrap();
    assert_eq!(
        member_field(&a),
        descriptor_field(&carried(&r2.wire), &carried(&r1.wire))
    );
    assert_eq!(member_field(&b), member_field(&a));
    // rekey 2 removes leaf 9: b derives nothing new and keeps what it had
    let r3 = rekey(&r2.keeper, 1, &[9], &[], 3, &r2.epoch, 6).unwrap();
    let a = apply(&a, &r3).unwrap();
    assert_eq!(
        member_field(&a),
        descriptor_field(&carried(&r3.wire), &carried(&r2.wire))
    );
    assert!(apply(&b, &r3).is_err(), "removed");
    let held = ra(&b).unwrap();
    assert_eq!(held[2], carried(&r2.wire));
    assert_ne!(held[2], carried(&r3.wire));
    assert_ne!(held[5], carried(&r3.wire));
    // rekey 3: previous is the one before, current the new one
    let r4 = rekey(&r3.keeper, 1, &[], &[], 4, &r3.epoch, 7).unwrap();
    let a = apply(&a, &r4).unwrap();
    assert_eq!(
        member_field(&a),
        descriptor_field(&carried(&r4.wire), &carried(&r3.wire))
    );
    assert_eq!(ra(&a).unwrap()[3], keeper_seed(&r3.keeper));
    assert_eq!(ra(&a).unwrap()[0], keeper_seed(&r4.keeper));
    // a rebuild through ktk_member_rebuilt moves the pair the same way
    let rb = rekey(&r4.keeper, 3, &[], &[], 5, &r4.epoch, 8).unwrap();
    let a = rebuilt_member(&rb, 0, false, &a).unwrap();
    assert_eq!(
        member_field(&a),
        descriptor_field(&carried(&rb.wire), &carried(&r4.wire))
    );
}

#[test]
fn an_old_blob_holds_none_until_its_next_rekey() {
    let r1 = first_keying(3, &[0, 1]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let mut m = Member::parse(&CID, History::Off, &a).unwrap();
    m.seeds = None;
    let old = m.encode().to_vec();
    assert_eq!(version(&old), 1);
    assert_eq!(ra(&old), Err(KTK_ERR_NOT_HELD));
    // ticking keeps the version and holds none still
    let old = advance(&old, 4);
    assert_eq!(version(&old), 1);
    let r2 = rekey(&r1.keeper, 1, &[], &[], 2, &r1.epoch, 5).unwrap();
    let a = apply(&old, &r2).unwrap();
    assert_eq!(version(&a), 3);
    let f = ra(&a).unwrap();
    assert_eq!(f[2], carried(&r2.wire));
    assert!(f[3].is_empty(), "nothing known before");
}

#[test]
fn member_read_auth_is_v_ra() {
    let x = load("readauth/read-auth.json");
    let rows = x["rows"].as_array().unwrap();
    for (i, row) in rows.iter().enumerate() {
        let cid: [u8; 32] = hx(&row["cid"]).try_into().unwrap();
        let next = &rows[(i + 1) % rows.len()];
        let path = MemberPath::from_join(cid, History::Off, 1, 0, 3, &[[1; 32], [2; 32]]).unwrap();
        let m = Member {
            path,
            epoch: [3; 32],
            at: Pos::new(0, 1, 1),
            kid: [4; 8],
            start: None,
            seeds: Some(Seeds {
                current: Zeroizing::new(hx(&row["seed"]).try_into().unwrap()),
                previous: Some(Zeroizing::new(hx(&next["seed"]).try_into().unwrap())),
            }),
        }
        .encode();
        let f = fields(&crate::tests::ffi(ktk_member_read_auth, &ra_in(&cid, 0, &m)).unwrap());
        assert_eq!(f[0], hx(&row["seed"]));
        assert_eq!(f[1], hx(&row["sk"]));
        assert_eq!(f[2], hx(&row["pub"]));
        // the previous pair is the next row's seed under this row's cid
        let k = fields(
            &crate::tests::ffi(
                ktk_read_auth_key,
                &Writer::default().bytes(&cid).bytes(&hx(&next["seed"])).done(),
            )
            .unwrap(),
        );
        assert_eq!((&f[3], &f[4], &f[5]), (&hx(&next["seed"]), &k[0], &k[1]));
    }
}

#[test]
fn bent_seed_fields_are_refused() {
    let r1 = first_keying(3, &[0, 1]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[], &[], 2, &r1.epoch, 4).unwrap();
    let a = apply(&a, &r2).unwrap();
    let m = Member::parse(&CID, History::Off, &a).unwrap();
    let s = m.seeds.as_ref().unwrap();
    let base = |prev: &[u8]| {
        let mut w = Writer::default();
        w.u32(3)
            .bytes(&m.path.to_bytes())
            .bytes(&m.epoch)
            .bytes(&m.at.bytes())
            .bytes(&m.kid)
            .bytes(&*s.current)
            .bytes(prev);
        w.done().to_vec()
    };
    assert_eq!(base(&*s.previous.clone().unwrap()), a);
    assert_eq!(ra(&base(&[7; 31])), Err(KTK_ERR_BLOB));
    assert_eq!(ra(&a[..a.len() - 1]), Err(KTK_ERR_BLOB));
    assert_eq!(
        crate::tests::ffi(ktk_member_read_auth, &ra_in(&CID[..31], 0, &a)),
        Err(KTK_ERR_FRAMING)
    );
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let r1 = first_keying(3, &[0, 1]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    vec![("member_read_auth", ktk_member_read_auth, ra_in(&CID, 0, &a))]
}
