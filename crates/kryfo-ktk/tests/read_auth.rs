//! the read-auth key pair from the read-auth seed (8.5): V-RA, made with python cryptography (not k256), and
//! the range check at its edges
mod common;

use common::*;
use kryfo_ktk::epoch::{read_auth_key, read_auth_public};

/// the secp256k1 group order n, big endian
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba,
    0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

#[test]
fn v_ra_rows() {
    let x = load("readauth/read-auth.json");
    let rows = x["rows"].as_array().unwrap();
    assert!(rows.len() >= 4);
    for row in rows {
        assert_eq!(row["i"].as_u64().unwrap(), 0);
        let (sk, pk) = read_auth_key(&a32(&row["seed"]), &a32(&row["cid"]));
        assert_eq!(sk.to_vec(), hx(&row["sk"]));
        assert_eq!(pk.to_vec(), hx(&row["pub"]));
    }
}

#[test]
fn range_edges() {
    assert_eq!(read_auth_public(&[0; 32]), None, "zero");
    assert_eq!(read_auth_public(&N), None, "n");
    assert_eq!(read_auth_public(&[0xff; 32]), None, "above n");
    let mut n1 = N;
    n1[31] -= 1;
    let mut one = [0u8; 32];
    one[31] = 1;
    // n - 1 = -1: the same x as 1 (G and -G)
    let g = read_auth_public(&one).unwrap();
    assert_eq!(read_auth_public(&n1), Some(g));
    assert_eq!(
        hex::encode(g),
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    );
}
