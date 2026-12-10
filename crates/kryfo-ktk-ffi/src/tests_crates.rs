//! the read-auth key pair (8.5) the rekey carries and members take, and the owner chain's ml-dsa-65 keys from S
//! (4.2) into the genesis

use ktk::entry::Entry;
use ktk::owner;
use ktk::rekey::RekeyHeader;
use ktk::sig::Keypair;
use ktk::tree::{History, Mode};
use ktk::types::Pos;
use serde_json::Value;

use crate::tests::{
    CID, Ext, TERM_SEED, entry_fields, ffi, fields, first_keying, join_request, leaves, list, load, rekey, rk,
};
use crate::tree::Keeper;
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn ra_in(cid: &[u8], seed: &[u8]) -> Vec<u8> {
    Writer::default().bytes(cid).bytes(seed).done().to_vec()
}

/// the public key ktk_read_auth_key gives for a seed
fn ra_pub(seed: &[u8]) -> Vec<u8> {
    fields(&ffi(ktk_read_auth_key, &ra_in(&CID, seed)).unwrap())[1].clone()
}

/// offset 60 of a rekey entry's header
fn carried(wire: &[u8]) -> Vec<u8> {
    let e = Entry::parse(wire).unwrap();
    let off = RekeyHeader::parse(&e.body).unwrap().read_auth.to_vec();
    assert_eq!(e.body[60..92], off[..]);
    off
}

/// the read-auth seed of the keeper's newest rekey, the one a join packet, digest or capsule hands on
fn keeper_seed(blob: &[u8], community: u8, h: History) -> Vec<u8> {
    let m = Mode::from_community_type(community).unwrap();
    let k = Keeper::from_blob(blob, &CID, m, h).unwrap();
    k.newest().unwrap().1.to_vec()
}

#[test]
fn read_auth_key_is_v_ra() {
    let x = load("readauth/read-auth.json");
    for row in x["rows"].as_array().unwrap() {
        let f = fields(&ffi(ktk_read_auth_key, &ra_in(&hx(&row["cid"]), &hx(&row["seed"]))).unwrap());
        assert_eq!(f.len(), 2);
        assert_eq!(f[0], hx(&row["sk"]));
        assert_eq!(f[1], hx(&row["pub"]));
    }
    assert_eq!(
        ffi(ktk_read_auth_key, &ra_in(&CID, &[1; 31])),
        Err(KTK_ERR_FRAMING)
    );
    assert_eq!(
        ffi(ktk_read_auth_key, &ra_in(&CID[..31], &[1; 32])),
        Err(KTK_ERR_FRAMING)
    );
    let mut more = ra_in(&CID, &[1; 32]);
    more.extend(Writer::default().bytes(&[]).done().iter());
    assert_eq!(ffi(ktk_read_auth_key, &more), Err(KTK_ERR_FRAMING));
    // the cid is the salt: another community, another key
    assert_ne!(
        ffi(ktk_read_auth_key, &ra_in(&[0x32; 32], &[1; 32])).unwrap(),
        ffi(ktk_read_auth_key, &ra_in(&CID, &[1; 32])).unwrap()
    );
}

#[test]
fn the_rekey_carries_the_derived_key_not_the_input() {
    // entry_fields passes [5; 32] as the read-auth public: ignored
    let r1 = first_keying(3, &[0, 1, 2]);
    let s1 = keeper_seed(&r1.keeper, 1, History::Off);
    assert_eq!(carried(&r1.wire), ra_pub(&s1));
    assert_ne!(carried(&r1.wire), vec![5; 32]);
    let r2 = rekey(&r1.keeper, 1, &[2], &[], 2, &r1.epoch, 3).unwrap();
    let s2 = keeper_seed(&r2.keeper, 1, History::Off);
    assert_ne!(s1, s2, "a fresh root, a fresh seed");
    assert_eq!(carried(&r2.wire), ra_pub(&s2));
    let r3 = rekey(&r2.keeper, 3, &[], &[], 3, &r2.epoch, 3).unwrap();
    assert_eq!(
        carried(&r3.wire),
        ra_pub(&keeper_seed(&r3.keeper, 1, History::Off))
    );
    // the same call with another read-auth input gives the same header field
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .u32(0)
        .bytes(&r1.keeper)
        .u32(1)
        .bytes(&leaves(&[2]))
        .bytes(&[]);
    w.bytes(&TERM_SEED)
        .bytes(&Pos::new(0, 1, 2).bytes())
        .bytes(&r1.epoch)
        .u64(1_790_000_002)
        .bytes(&r1.epoch)
        .u32(3)
        .u32(2)
        .bytes(&[0xEE; 32])
        .u32(3);
    let other = rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap());
    assert_eq!(
        carried(&other.wire),
        ra_pub(&keeper_seed(&other.keeper, 1, History::Off))
    );
}

/// a joiner's read-auth seed (ktk_join_packet_open) gives the key the rekey it joins at carries
#[test]
fn a_joiner_derives_the_key_the_rekey_carries() {
    let mut w = Writer::default();
    w.bytes(&CID).u32(2).u32(0).u32(3).bytes(&leaves(&[1]));
    entry_fields(&mut w, 1, &[7; 32], &[0; 32], 3);
    let r1 = rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let j = join_request(&CID);
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(2)
        .u32(0)
        .bytes(&r1.keeper)
        .bytes(&TERM_SEED)
        .u32(1)
        .u32(5)
        .bytes(&j.request)
        .u32(4)
        .u32(1)
        .u32(1)
        .u32(1)
        .u64(1)
        .bytes(b"")
        .bytes(&[0; 16])
        .bytes(&Pos::new(0, 1, 1).bytes())
        .bytes(&r1.epoch)
        .bytes(&[0; 32])
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    let p = fields(&ffi(ktk_keeper_join_packet, &w.done()).unwrap());
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&j.xw)
        .bytes(&j.request)
        .bytes(&p[1])
        .bytes(&p[2])
        .bytes(&Keypair::from_seed(&TERM_SEED).public())
        .done();
    let got = fields(&ffi(ktk_join_packet_open, &w).unwrap());
    assert_eq!(got[1], r1.epoch);
    let sk_pk = fields(&ffi(ktk_read_auth_key, &ra_in(&CID, &got[9])).unwrap());
    assert_eq!(sk_pk[1], carried(&r1.wire));
    // the blob keeps that seed: the joiner's key without another call, none before it
    let m = fields(
        &ffi(
            ktk_member_read_auth,
            &Writer::default().bytes(&CID).u32(0).bytes(&got[0]).done(),
        )
        .unwrap(),
    );
    assert_eq!((&m[0], &m[2]), (&got[9], &carried(&r1.wire)));
    assert!(m[3].is_empty() && m[5].is_empty());
}

fn pq_in(s: &[u8], salt: &[u8], o0: &[u8]) -> Vec<u8> {
    Writer::default().bytes(s).bytes(salt).bytes(o0).done().to_vec()
}

/// from the V2 seeds alone: the 64 V3 keys, the hashes ktk_owner_chain takes (c_1 of V2), and V5 through
/// ktk_genesis
#[test]
fn owner_pq_keys_give_v5_from_s() {
    let v = load("vectors-0.2.json");
    let oc = &v["owner_chain"]["value"];
    let o0_seed: [u8; 32] = hx(&v["keys"]["value"]["O_0 seed"]).try_into().unwrap();
    let o0 = Keypair::from_seed(&o0_seed).public();
    let (s, salt) = (hx(&oc["S"]), hx(&oc["genesis salt"]));
    let f = fields(&ffi(ktk_owner_pq_keys, &pq_in(&s, &salt, &o0)).unwrap());
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].len(), 64 * 1952);
    assert_eq!(f[1].len(), 64 * 32);
    let ml = load("mldsa/mldsa-cross.json");
    for (k, row) in ml["keys"].as_array().unwrap().iter().enumerate() {
        let pk = &f[0][k * 1952..(k + 1) * 1952];
        assert_eq!(pk, &hx(&row["pk"])[..], "pk_{}", k + 1);
        assert_eq!(f[1][k * 32..(k + 1) * 32], owner::pq_hash(pk));
    }
    let chain = Writer::default()
        .bytes(&s)
        .bytes(&salt)
        .bytes(&o0)
        .bytes(&f[1])
        .done();
    // c_1 to c_65, 32 B each, unframed
    let c = ffi(ktk_owner_chain, &chain).unwrap();
    assert_eq!(c[..32], hx(&oc["c_1"])[..]);
    let g = Writer::default()
        .bytes(&o0_seed)
        .bytes(&s)
        .bytes(&salt)
        .u32(1)
        .u32(1)
        .u32(0)
        .bytes(&f[0])
        .done();
    let out = fields(&ffi(ktk_genesis, &g).unwrap());
    let gv = &v["genesis"]["value"];
    let mut want = hx(&gv["header"]);
    want.extend(hx(&gv["body"]));
    want.extend(hx(&gv["signature"]));
    want.extend([0, 0]);
    assert_eq!(out[0], want, "V5 byte for byte");
    assert_eq!(out[1], hx(&gv["cid"]));
    assert_eq!(out[2], hx(&gv["entry id"]));
    // refusals: a short field, a field more
    assert_eq!(
        ffi(ktk_owner_pq_keys, &pq_in(&s[..31], &salt, &o0)),
        Err(KTK_ERR_FRAMING)
    );
    assert_eq!(
        ffi(ktk_owner_pq_keys, &pq_in(&s, &salt[..15], &o0)),
        Err(KTK_ERR_FRAMING)
    );
    let mut more = pq_in(&s, &salt, &o0);
    more.extend(Writer::default().bytes(&[]).done().iter());
    assert_eq!(ffi(ktk_owner_pq_keys, &more), Err(KTK_ERR_FRAMING));
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    vec![
        ("read_auth_key", ktk_read_auth_key, ra_in(&CID, &[0x52; 32])),
        (
            "owner_pq_keys",
            ktk_owner_pq_keys,
            pq_in(
                &[0x53; 32],
                &[0x54; 16],
                &Keypair::from_seed(&[0x55; 32]).public(),
            ),
        ),
    ]
}
