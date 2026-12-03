//! the X-Wing suite against V18, V20 and V21: fixed seals byte-equal to Go's crypto/hpke, Go's and
//! OpenSSL's random seals open, the 14 non-contributory shares are refused.

use kryfo_ktk::Error;
use kryfo_ktk::label::{h, lbl};
use kryfo_ktk::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN};
use serde_json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).expect("vector file")).expect("json")
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().expect("length")
}

fn by_name<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .expect("case")
}

#[test]
fn v18_v20_fixed_seals() {
    let inp = load("xwing/inputs.json");
    let go = load("xwing/out-gostd.json");
    let seed = a::<32>(&inp["seed"]);
    let pt = hx(&inp["plaintext"]);
    let pk = xwing::public_key(&seed).unwrap();
    assert_eq!(pk.to_vec(), hx(&go["pk"]));
    assert_eq!(
        hex::encode(h(&[&pk])),
        "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b"
    );
    let cases = inp["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let info = hx(&c["info"]);
        let rand = a::<RAND_LEN>(&c["randomness"]);
        let (enc, ct) = xwing::seal(&pk, &info, &pt, &rand).unwrap();
        let g = by_name(&go["cases"], name);
        assert_eq!(enc.to_vec(), hx(&g["enc"]), "{name}");
        assert_eq!(ct, hx(&g["ct"]), "{name}");
        assert_eq!(&xwing::open(&seed, &enc, &info, &ct).unwrap()[..], &pt[..]);
        let mut bad = info.clone();
        bad[0] ^= 1;
        assert_eq!(xwing::open(&seed, &enc, &bad, &ct).err(), Some(Error::Aead));
    }
    // the infos of 2.3 rebuilt from their parts, with the gate's test cid
    let door = hx(&cases[1]["info"]);
    let l = lbl("door").len();
    let tcid: [u8; 32] = door[l..l + 32].try_into().unwrap();
    let day = u32::from_be_bytes(door[l + 40..l + 44].try_into().unwrap());
    assert_eq!(
        xwing::door_info(&tcid, door[l + 32..l + 40].try_into().unwrap(), day),
        door
    );
    let jp = hx(&cases[2]["info"]);
    assert_eq!(
        xwing::join_packet_info(&tcid, jp[jp.len() - 32..].try_into().unwrap()),
        jp
    );
    let rb = hx(&cases[3]["info"]);
    let n = rb.len();
    let leaf = u32::from_be_bytes(rb[n - 4..].try_into().unwrap());
    assert_eq!(
        xwing::rebuild_info(&tcid, rb[n - 36..n - 4].try_into().unwrap(), leaf),
        rb
    );
}

#[test]
fn v20_foreign_random_seals_open() {
    let inp = load("xwing/inputs.json");
    let seed = a::<32>(&inp["seed"]);
    let pt = hx(&inp["plaintext"]);
    let mut n = 0;
    for f in ["xwing/out-gostd.json", "xwing/out-openssl.json"] {
        let o = load(f);
        for s in o["random_seals"].as_array().unwrap() {
            let info = hx(&by_name(&inp["cases"], s["name"].as_str().unwrap())["info"]);
            let enc = a::<ENC_LEN>(&s["enc"]);
            assert_eq!(
                &xwing::open(&seed, &enc, &info, &hx(&s["ct"])).unwrap()[..],
                &pt[..]
            );
            n += 1;
        }
    }
    assert_eq!(n, 8);
}

#[test]
fn v19_v20_non_contributory_shares_refused() {
    let inp = load("xwing/inputs.json");
    let seed = a::<32>(&inp["seed"]);
    let c = &inp["cases"][0];
    let info = hx(&c["info"]);
    let pk = xwing::public_key(&seed).unwrap();
    let (enc, ct) = xwing::seal(&pk, &info, &hx(&inp["plaintext"]), &a(&c["randomness"])).unwrap();
    let lows = inp["x25519_low_order_u"].as_array().unwrap();
    assert_eq!(lows.len(), 14);
    // the strict type refuses each share in the kem, before any aead; the plain type would take it
    // and fail only in the aead, so this fails if the type is swapped
    for u in lows {
        let mut e = enc;
        e[1088..].copy_from_slice(&hx(u));
        assert_eq!(xwing::open(&seed, &e, &info, &ct).err(), Some(Error::Kem));
    }
    // control: an ordinary changed share, or a changed ml-kem ciphertext, passes the kem and fails the aead
    let mut e = enc;
    e[1088] ^= 0x40;
    assert_eq!(xwing::open(&seed, &e, &info, &ct).err(), Some(Error::Aead));
    let mut e = enc;
    e[0] ^= 1;
    assert_eq!(xwing::open(&seed, &e, &info, &ct).err(), Some(Error::Aead));
    assert!(xwing::open(&seed, &enc, &info, &ct).is_ok());
}

#[test]
fn v21_rebuild_seal_item() {
    let v = load("rebuild/v21.json");
    let inp = load("rebuild/inputs.json");
    let go = load("rebuild/out-gostd.json");
    let cid = a::<32>(&v["cid"]);
    let prev = a::<32>(&v["prev"]);
    let leaf: u32 = v["leaf"]
        .as_str()
        .map(|s| s.parse().unwrap())
        .or(v["leaf"].as_u64().map(|x| x as u32))
        .unwrap();
    let seed = a::<32>(&v["member x-wing seed"]);
    let lk = a::<32>(&v["fresh leaf key"]);
    let cert = a::<294>(&v["certificate (term 2)"]);
    let c = &inp["cases"][0];
    assert_eq!(xwing::rebuild_info(&cid, &prev, leaf), hx(&v["info"]));
    assert_eq!(hx(&c["info"]), hx(&v["info"]));
    let pk = xwing::public_key(&seed).unwrap();
    let item = xwing::seal_rebuild(&pk, &cid, &prev, leaf, &lk, &cert, &a(&c["randomness"])).unwrap();
    assert_eq!(item.len(), xwing::REBUILD_ITEM);
    assert_eq!(item, hx(&v["item (leaf u32 || enc || ct)"]));
    assert_eq!(hex::encode(h(&[&item])), v["item sha256"].as_str().unwrap());
    assert_eq!(item[4..4 + ENC_LEN].to_vec(), hx(&go["cases"][0]["enc"]));
    let (k, ce) = xwing::open_rebuild(&seed, &cid, &prev, leaf, &item).unwrap();
    assert_eq!(*k, lk);
    assert_eq!(ce, cert);
    assert_eq!(
        xwing::open_rebuild(&seed, &cid, &prev, leaf + 1, &item).err(),
        Some(Error::Value)
    );
    assert_eq!(
        xwing::open_rebuild(&seed, &cid, &[0; 32], leaf, &item).err(),
        Some(Error::Aead)
    );
    assert_eq!(
        xwing::open_rebuild(&seed, &cid, &prev, leaf, &item[1..]).err(),
        Some(Error::Truncated)
    );
    assert_eq!(
        xwing::open_rebuild(&[1; 32], &cid, &prev, leaf, &item).err(),
        Some(Error::Aead)
    );
}

#[test]
fn hostile_inputs() {
    let seed = [3u8; 32];
    let pk = xwing::public_key(&seed).unwrap();
    let (enc, ct) = xwing::seal(&pk, b"i", b"hello", &[7; RAND_LEN]).unwrap();
    // every truncation and bit of enc and ciphertext
    for n in 0..ct.len() {
        assert!(xwing::open(&seed, &enc, b"i", &ct[..n]).is_err());
    }
    for i in (0..ENC_LEN).step_by(7).chain(1088..ENC_LEN) {
        let mut e = enc;
        e[i] ^= 0x40;
        assert!(xwing::open(&seed, &e, b"i", &ct).is_err());
    }
    for i in 0..ct.len() {
        let mut c = ct.clone();
        c[i] ^= 1;
        assert!(xwing::open(&seed, &enc, b"i", &c).is_err());
    }
    // a public key that does not decode, and random bytes as one
    let _ = xwing::seal(&[0xff; PUBLIC_LEN], b"i", b"x", &[7; RAND_LEN]);
    let _ = xwing::seal(&[0x00; PUBLIC_LEN], b"i", b"x", &[7; RAND_LEN]);
    let _ = xwing::open(&seed, &[0xff; ENC_LEN], b"i", &[0; 16]);
    // the same randomness gives the same bytes, other randomness others
    assert_eq!(xwing::seal(&pk, b"i", b"hello", &[7; RAND_LEN]).unwrap().0, enc);
    assert_ne!(xwing::seal(&pk, b"i", b"hello", &[8; RAND_LEN]).unwrap().0, enc);
}

/// the tree side of a join over X-Wing: path keys sealed to the joiner's key under the join packet info,
/// opened, and the joiner follows the next rekey. a stand-in plaintext, not the 10.5 packet
#[test]
fn join_keys_over_xwing() {
    use kryfo_ktk::tree::{History, KeeperTree, MemberPath, Mode, RekeyInput};
    let cid = [4u8; 32];
    let input = |n: u8, period: u32| RekeyInput {
        salt: [n; 16],
        prev: [n + 1; 32],
        period,
        back: None,
    };
    let fresh: Vec<[u8; 32]> = (0..15u8).map(|i| h(&[&[i]])).collect();
    let (mut k, _) =
        KeeperTree::first_keying(cid, Mode::Public, History::Off, 3, &[0, 6], &fresh, &input(1, 0)).unwrap();
    let seed = [0x21u8; 32];
    let pk = xwing::public_key(&seed).unwrap();
    // a plain public join, in a period without a rekey (8.2)
    let keys = k.join(3, &h(&[b"leaf 3"]), 1).unwrap();
    let mut pt = vec![3u8];
    for key in keys.iter() {
        pt.extend_from_slice(key);
    }
    let info = xwing::join_packet_info(&cid, &h(&[b"request"]));
    let (enc, ct) = xwing::seal(&pk, &info, &pt, &[9; RAND_LEN]).unwrap();
    let got = xwing::open(&seed, &enc, &info, &ct).unwrap();
    let path: Vec<[u8; 32]> = got[1..].chunks(32).map(|c| c.try_into().unwrap()).collect();
    let m = MemberPath::from_join(cid, History::Off, 3, u32::from(got[0]), 1, &path).unwrap();
    let nodes = k.remove_nodes(&[0]).unwrap();
    let f: Vec<[u8; 32]> = nodes.iter().map(|v| h(&[b"f", &v.to_be_bytes()])).collect();
    let r = k.remove(&[0], &f, &input(5, 1)).unwrap();
    let m = m.apply(&r.reference(), &r.wraps).unwrap();
    assert_eq!(m.root(), &*r.root);
    assert!(xwing::open(&[0x22; 32], &enc, &info, &ct).is_err());
}

/// a public key whose X25519 half is a low-order point is refused before any seal
#[test]
fn seal_refuses_low_order_x25519_keys() {
    let inp = load("xwing/inputs.json");
    let seed = a::<32>(&inp["seed"]);
    let c = &inp["cases"][0];
    let info = hx(&c["info"]);
    let rand = a(&c["randomness"]);
    let pk = xwing::public_key(&seed).unwrap();
    let lows = inp["x25519_low_order_u"].as_array().unwrap();
    assert_eq!(lows.len(), 14);
    for u in lows {
        let mut p = pk;
        p[1184..].copy_from_slice(&hx(u));
        assert_eq!(xwing::seal(&p, &info, b"x", &rand).err(), Some(Error::KeyAtIssue));
        assert_eq!(xwing::check_public(&p).err(), Some(Error::KeyAtIssue));
    }
    // control: another valid point is taken
    let mut p = pk;
    p[1184..].copy_from_slice(&xwing::public_key(&[7; 32]).unwrap()[1184..]);
    assert!(xwing::seal(&p, &info, b"x", &rand).is_ok());
    assert!(xwing::check_public(&pk).is_ok());
}

/// V21b (door half): join requests sealed to the V23a door key, byte-equal to Go's crypto/hpke and the
/// OpenSSL path, and opened with the door seed back to the request. V23's work is the caller's: only its
/// content is compared here
#[test]
fn v21b_door_requests() {
    use kryfo_ktk::door::{DoorContent, Gate, Request};
    let f = load("door/door.json");
    let v = &f["V21b_door_requests"]["value"];
    assert_eq!(v["ok"], true);
    let inp = &v["inputs"];
    let cid = a::<32>(&inp["cid"]);
    let kid = a::<8>(&inp["door key id"]);
    let day = inp["day"].as_u64().unwrap() as u32;
    let seed = a::<32>(&inp["door seed (V18)"]);
    let pk = xwing::public_key(&seed).unwrap();
    assert_eq!(
        hex::encode(h(&[&pk])),
        inp["door public key sha-256"].as_str().unwrap()
    );
    assert_eq!(xwing::door_info(&cid, &kid, day), hx(&inp["door info"]));
    let seals = v["seals"].as_array().unwrap();
    assert_eq!(seals.len(), 3);
    for s in seals {
        let req = Request::parse(&hx(&s["request"])).unwrap();
        req.verify().unwrap();
        assert_eq!(req.hash().to_vec(), hx(&s["request hash"]));
        let g = hx(&s["gate bytes"]);
        let gate = match g[0] {
            1 => Gate::Work {
                nonce: g[1..17].try_into().unwrap(),
                difficulty: g[17],
            },
            _ => Gate::Token(Box::new(g[1..].try_into().unwrap())),
        };
        let c = DoorContent::seal(&pk, &cid, kid, day, gate, &req, &a::<RAND_LEN>(&s["randomness"])).unwrap();
        let raw = c.encode();
        assert_eq!(raw, hx(&s["door content"]));
        assert_eq!(
            hex::encode(h(&[&raw])),
            s["door content sha-256"].as_str().unwrap()
        );
        assert_eq!(c.enc.to_vec(), hx(&s["enc"]));
        let back = DoorContent::parse(&raw).unwrap().open(&seed, &cid).unwrap();
        assert_eq!(*back.encode(), *req.encode());
        assert_eq!(
            DoorContent::parse(&raw[..raw.len() - 1]).err(),
            Some(Error::Truncated)
        );
        assert_eq!(
            DoorContent::parse(&raw).unwrap().open(&[1; 32], &cid).err(),
            Some(Error::Aead)
        );
    }
    let w = &f["V23_door_work"]["value"];
    assert_eq!(hx(&w["content"]), hx(&seals[0]["door content"]));
    assert_eq!(hx(&w["token content"]), hx(&seals[2]["door content"]));
    let sealed = h(&[
        &lbl("door sealed"),
        &hx(&seals[0]["enc"]),
        &hx(&seals[0]["ciphertext"]),
    ]);
    assert_eq!(
        sealed.to_vec(),
        hx(&w["sealed hash H(LBL(door sealed) || enc || ciphertext)"])
    );
}
