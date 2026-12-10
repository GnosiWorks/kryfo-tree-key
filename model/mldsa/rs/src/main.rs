// SPDX-License-Identifier: AGPL-3.0-only
// ktk ml-dsa-65 cross-check: public keys from 32 b seeds with rustcrypto ml-dsa (keygen_internal).
use ml_dsa::{MlDsa65, Seed, SigningKey, signature::Keypair};
use serde_json::{Value, json};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
    let mut keys = vec![];
    for s in v["seeds"].as_array().unwrap() {
        let q = hex::decode(s["q_k"].as_str().unwrap()).unwrap();
        let seed = Seed::try_from(&q[..]).unwrap();
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let pk = sk.verifying_key().encode();
        assert_eq!(pk.len(), 1952);
        keys.push(json!({"k": s["k"], "pk": hex::encode(&pk[..])}));
    }
    let out = json!({"impl": "rust", "version": "ml-dsa 0.1.2", "keys": keys});
    std::fs::write(&a[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
