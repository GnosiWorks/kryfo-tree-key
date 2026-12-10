// SPDX-License-Identifier: AGPL-3.0-only
// ktk ed25519 cross-check, rust: ed25519-dalek verify and verify_strict as they are, and the 2.1 rule as a
// wrapper (canonical A and R by re-encoding, then verify_strict, which refuses small-order A and R).
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{Value, json};

fn h(v: &Value) -> Vec<u8> { hex::decode(v.as_str().unwrap()).unwrap() }

fn canonical(b: &[u8; 32]) -> bool {
    match CompressedEdwardsY(*b).decompress() {
        Some(p) => p.compress().to_bytes() == *b,
        None => false,
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let inp: Value = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
    let mut out = vec![];
    for v in inp["vectors"].as_array().unwrap() {
        let key: [u8; 32] = h(&v["key"]).try_into().unwrap();
        let sig: [u8; 64] = h(&v["sig"]).try_into().unwrap();
        let msg = h(&v["msg"]);
        let s = Signature::from_bytes(&sig);
        let (plain, strict) = match VerifyingKey::from_bytes(&key) {
            Ok(k) => (k.verify(&msg, &s).is_ok(), k.verify_strict(&msg, &s).is_ok()),
            Err(_) => (false, false),
        };
        let r: [u8; 32] = sig[..32].try_into().unwrap();
        let wrap = canonical(&key) && canonical(&r) && strict;
        out.push(json!({"id": v["id"], "dalek_verify": plain, "dalek_verify_strict": strict, "rust_2_1": wrap}));
    }
    let mut keys = vec![];
    for k in inp["keys"].as_array().unwrap() {
        let b: [u8; 32] = h(&k["key"]).try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&b);
        keys.push(json!({"id": k["id"], "dalek_from_bytes_accepts": vk.is_ok(),
            "dalek_is_weak": vk.as_ref().map(|k| k.is_weak()).unwrap_or(false),
            "rust_2_1_accepts": canonical(&b) && vk.map(|k| !k.is_weak()).unwrap_or(false)}));
    }
    let o = json!({"impl": "rust", "version": "ed25519-dalek 3.0.0 (default features), curve25519-dalek 5.0.0", "vectors": out, "keys": keys});
    std::fs::write(&a[2], serde_json::to_string_pretty(&o).unwrap()).unwrap();
}
