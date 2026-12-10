//! outside signatures (11.4) through the c abi: v90 byte for byte, both labels, the refusals

use ktk::sig::{self, Keypair};
use serde_json::Value;

use crate::tests::{Ext, ffi, fields, load};
use crate::wire::Writer;
use crate::*;

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

fn v90() -> Value {
    load("seed/seed.json")["V90_outside_signatures"]["value"].clone()
}

/// the seeds v90 signs with: O_0, s_1, s_2 (vectors-0.2) and O'_0 (v44)
fn seeds() -> Vec<[u8; 32]> {
    let two = load("vectors-0.2.json");
    let chain = &two["owner_chain"]["value"];
    let nine = load("vectors-0.9.json");
    vec![
        a32(&hx(&two["keys"]["value"]["O_0 seed"])),
        a32(&hx(&chain["s_1"])),
        a32(&hx(&chain["s_2"])),
        a32(&hx(&nine["V44_owner_transfer"]["value"]["inputs"]["O'_0 seed"])),
    ]
}

fn message(c: &Value) -> Vec<u8> {
    match &c["message"] {
        Value::String(_) => hx(&c["message"]),
        m => {
            let mut b = hx(&m["head"]);
            b.resize(
                m["length"].as_u64().unwrap() as usize,
                m["fill"].as_u64().unwrap() as u8,
            );
            b
        }
    }
}

fn code(label: &str) -> u32 {
    match label {
        "discover listing" => 1,
        "discover withdraw" => 2,
        _ => 3,
    }
}

fn sign_in(seed: &[u8], label: u32, msg: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(seed)
        .u32(label)
        .bytes(msg)
        .done()
        .to_vec()
}

fn sign(seed: &[u8], label: u32, msg: &[u8]) -> Result<Vec<u8>, i32> {
    ffi(ktk_outside_sign, &sign_in(seed, label, msg)).map(|o| {
        let f = fields(&o);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].len(), 64);
        f[0].clone()
    })
}

/// case 1 (a listing by O_0 at r = 0) and case 2 (its withdraw) byte for byte
#[test]
fn v90_first_cases_byte_for_byte() {
    let x = v90();
    let o0 = seeds()[0];
    let cases = x["cases"].as_array().unwrap();
    for (c, label) in [(&cases[0], 1), (&cases[1], 2)] {
        assert_eq!(code(c["label"].as_str().unwrap()), label);
        assert_eq!(c["verdict"], "ok");
        let msg = message(c);
        assert_eq!(
            sign(&o0, label, &msg).unwrap(),
            hx(&c["signature"]),
            "{}",
            c["name"]
        );
    }
}

/// every v90 signature made by a known seed under one of the two labels comes out the same here; the ones
/// v90 takes are made by the owner key of their descriptor under their own label
#[test]
fn v90_every_signature_it_can_make() {
    let x = v90();
    let descs = &x["descriptors"];
    let seeds = seeds();
    let mut made = 0;
    for c in x["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let msg = message(c);
        let want = hx(&c["signature"]);
        let label = code(c["label"].as_str().unwrap());
        match c["verdict"].as_str().unwrap() {
            "Value" => assert_eq!(sign(&seeds[0], label, &msg), Err(KTK_ERR_VALUE), "{name}"),
            "Cap" => assert_eq!(sign(&seeds[0], label, &msg), Err(KTK_ERR_CAP), "{name}"),
            "ok" => {
                let key = hx(&descs[c["descriptor"].as_str().unwrap()]["owner key"]);
                let s = seeds
                    .iter()
                    .find(|s| Keypair::from_seed(s).public().to_vec() == key)
                    .expect(name);
                assert_eq!(sign(s, label, &msg).unwrap(), want, "{name}");
                made += 1;
            }
            _ => {
                // a wrong key, a wrong label or a count the verifier will not take: still a signature some
                // seed made under one of the two labels
                let hit = seeds.iter().any(|s| {
                    [1, 2]
                        .iter()
                        .any(|&l| sign(s, l, &msg).as_deref() == Ok(&want[..]))
                });
                assert!(hit, "{name}");
                made += 1;
            }
        }
    }
    assert_eq!(made, 18);
}

/// a listing signature does not verify as a withdraw, nor the reverse, nor as any chain label
#[test]
fn labels_do_not_cross() {
    let o0 = seeds()[0];
    let kp = Keypair::from_seed(&o0);
    let msg = message(&v90()["cases"][0]);
    let l = a32_64(&sign(&o0, 1, &msg).unwrap());
    let w = a32_64(&sign(&o0, 2, &msg).unwrap());
    assert_ne!(l, w);
    let pk = kp.public();
    assert!(sig::verify(&pk, "discover listing", &msg, &l).is_ok());
    assert!(sig::verify(&pk, "discover withdraw", &msg, &w).is_ok());
    assert!(sig::verify(&pk, "discover withdraw", &msg, &l).is_err());
    assert!(sig::verify(&pk, "discover listing", &msg, &w).is_err());
    assert!(sig::verify(&pk, "entry sig", &msg, &l).is_err());
    assert!(ktk::outside::verify(&pk, 1, &msg, &l).is_ok());
    assert!(ktk::outside::verify(&pk, 2, &msg, &l).is_err());
}

fn a32_64(b: &[u8]) -> [u8; 64] {
    b.try_into().unwrap()
}

#[test]
fn refusals() {
    let o0 = seeds()[0];
    let head = message(&v90()["cases"][0])[..34].to_vec();
    let long = |n: usize| {
        let mut b = head.clone();
        b.resize(n, 0x5a);
        b
    };
    // edges: the head alone and the cap pass
    assert!(sign(&o0, 1, &head).is_ok());
    assert!(sign(&o0, 2, &long(65_536)).is_ok());
    // over the cap, under the head, empty
    assert_eq!(sign(&o0, 1, &long(65_537)), Err(KTK_ERR_CAP));
    assert_eq!(sign(&o0, 2, &head[..33]), Err(KTK_ERR_TRUNCATED));
    assert_eq!(sign(&o0, 1, &[]), Err(KTK_ERR_TRUNCATED));
    // labels other than 1 and 2, past a byte too
    for l in [0, 3, 255, 256, 0x101, u32::MAX] {
        assert_eq!(sign(&o0, l, &head), Err(KTK_ERR_VALUE), "{l}");
    }
    // an unknown label wins over the size
    assert_eq!(sign(&o0, 3, &long(65_537)), Err(KTK_ERR_VALUE));
    // framing: a short seed, a label field of 8, a missing or extra field
    assert_eq!(sign(&o0[..31], 1, &head), Err(KTK_ERR_FRAMING));
    let w8 = Writer::default().bytes(&o0).u64(1).bytes(&head).done().to_vec();
    assert_eq!(ffi(ktk_outside_sign, &w8), Err(KTK_ERR_FRAMING));
    let short = Writer::default().bytes(&o0).u32(1).done().to_vec();
    assert_eq!(ffi(ktk_outside_sign, &short), Err(KTK_ERR_FRAMING));
    let mut extra = sign_in(&o0, 1, &head);
    extra.extend_from_slice(&Writer::default().bytes(&[]).done());
    assert_eq!(ffi(ktk_outside_sign, &extra), Err(KTK_ERR_FRAMING));
    // same input, same bytes
    assert_eq!(sign(&o0, 1, &head), sign(&o0, 1, &head));
}

pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let o0 = seeds()[0];
    let x = v90();
    vec![
        (
            "outside_sign",
            ktk_outside_sign as Ext,
            sign_in(&o0, 1, &message(&x["cases"][0])),
        ),
        (
            "outside_sign",
            ktk_outside_sign,
            sign_in(&o0, 2, &message(&x["cases"][1])),
        ),
    ]
}
