//! ml-dsa-65 key generation of the owner chain (4.2): the 64 public keys of mldsa-cross.json (V3, OpenSSL and
//! Go cross-checked) from their q_k, and from S through q_k to c_1 of V2
#![cfg(feature = "owner-pq")]
mod common;

use common::*;
use kryfo_ktk::owner;

#[test]
fn every_v3_key_from_its_seed() {
    let ml = load("mldsa/mldsa-cross.json");
    let rows = ml["keys"].as_array().unwrap();
    assert_eq!(rows.len(), 64);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["k"].as_u64().unwrap(), i as u64 + 1);
        let pk = owner::pq_public(&a32(&row["q_k"]));
        assert_eq!(pk.to_vec(), hx(&row["pk"]), "pk_{}", i + 1);
    }
}

#[test]
fn the_chain_from_s_alone_is_v2() {
    let v = load("vectors-0.2.json");
    let oc = &v["owner_chain"]["value"];
    let s = a32(&oc["S"]);
    let salt: [u8; 16] = hx(&oc["genesis salt"]).try_into().unwrap();
    let o0 = a32(&oc["O_0"]);
    let pks = owner::pq_publics(&s, &salt, &o0);
    assert_eq!(pks.len(), 64);
    let ml = load("mldsa/mldsa-cross.json");
    for (pk, row) in pks.iter().zip(ml["keys"].as_array().unwrap()) {
        assert_eq!(pk.to_vec(), hx(&row["pk"]));
    }
    let mut pq = [[0u8; 32]; 64];
    for (r, pk) in pq.iter_mut().zip(&pks) {
        *r = owner::pq_hash(pk);
    }
    let c = owner::seed_chain(&s, &salt, &o0, &pq);
    assert_eq!(c[0].to_vec(), hx(&oc["c_1"]));
}
