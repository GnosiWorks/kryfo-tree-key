// SPDX-License-Identifier: AGPL-3.0-only
// ktk x-wing cross-check, rust hpke crate (XWingRejectNonContrib; XWing only to show what it accepts).
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::{XWing, XWingRejectNonContrib};
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde_json::{Value, json};
use std::convert::Infallible;

type K = XWingRejectNonContrib;

// hands out the given bytes in order, then panics: proves exactly how many bytes the crate draws
struct Fixed(Vec<u8>, usize);
impl TryRng for Fixed {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> { unimplemented!() }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> { unimplemented!() }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Infallible> {
        assert!(self.1 + d.len() <= self.0.len(), "rng over-draw");
        d.copy_from_slice(&self.0[self.1..self.1 + d.len()]);
        self.1 += d.len();
        Ok(())
    }
}
impl TryCryptoRng for Fixed {}

fn h(v: &Value) -> Vec<u8> { hex::decode(v.as_str().unwrap()).unwrap() }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let inp: Value = serde_json::from_str(&std::fs::read_to_string(&a[1]).unwrap()).unwrap();
    let seed = h(&inp["seed"]);
    let pt = h(&inp["plaintext"]);
    let sk = <K as Kem>::PrivateKey::from_bytes(&seed).unwrap();
    let pk = K::sk_to_pk(&sk);
    let sk_plain = <XWing as Kem>::PrivateKey::from_bytes(&seed).unwrap();
    let mut cases = vec![];
    let mut rnds = vec![];
    let mut first: Option<Vec<u8>> = None;
    let mut infos = std::collections::HashMap::new();
    for c in inp["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap().to_string();
        let info = h(&c["info"]);
        infos.insert(name.clone(), info.clone());
        let mut rng = Fixed(h(&c["randomness"]), 0);
        let (enc, mut s) = hpke::setup_sender_with_rng::<AesGcm256, HkdfSha256, K>(&OpModeS::Base, &pk, &info, &mut rng).unwrap();
        assert_eq!(rng.1, 64, "rng draw");
        let ct = s.seal(&pt, b"").unwrap();
        let encb = enc.to_bytes().to_vec();
        let ss = K::decap(&sk, None, &enc).unwrap();
        let mut r = hpke::setup_receiver::<AesGcm256, HkdfSha256, K>(&OpModeR::Base, &sk, &enc, &info).unwrap();
        assert_eq!(r.open(&ct, b"").unwrap(), pt);
        if first.is_none() { first = Some(encb.clone()); }
        cases.push(json!({"name": name, "enc": hex::encode(&encb), "ss": hex::encode(ss.0.as_slice()), "ct": hex::encode(&ct)}));
        let (renc, mut rs) = hpke::setup_sender::<AesGcm256, HkdfSha256, K>(&OpModeS::Base, &pk, &info).unwrap();
        rnds.push(json!({"name": name, "enc": hex::encode(renc.to_bytes()), "ct": hex::encode(rs.seal(&pt, b"").unwrap())}));
    }
    let first = first.unwrap();
    let info0 = h(&inp["cases"][0]["info"]);
    let mut low = vec![];
    for u in inp["x25519_low_order_u"].as_array().unwrap() {
        let mut b = first[..1088].to_vec();
        b.extend(h(u));
        let enc = <K as Kem>::EncappedKey::from_bytes(&b).unwrap();
        let strict = hpke::setup_receiver::<AesGcm256, HkdfSha256, K>(&OpModeR::Base, &sk, &enc, &info0);
        let enc_p = <XWing as Kem>::EncappedKey::from_bytes(&b).unwrap();
        let plain = hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(&OpModeR::Base, &sk_plain, &enc_p, &info0);
        low.push(json!({"u": u, "refused": strict.is_err(), "err": strict.err().map(|e| format!("{e:?}")).unwrap_or_default(),
                        "plain_XWing_refused": plain.is_err()}));
    }
    let mut opened = vec![];
    if a.len() > 3 {
        let fs: Value = serde_json::from_str(&std::fs::read_to_string(&a[3]).unwrap()).unwrap();
        for s in fs.as_array().unwrap() {
            let name = s["name"].as_str().unwrap();
            let res = <K as Kem>::EncappedKey::from_bytes(&h(&s["enc"]))
                .and_then(|e| hpke::setup_receiver::<AesGcm256, HkdfSha256, K>(&OpModeR::Base, &sk, &e, &infos[name]))
                .and_then(|mut r| r.open(&h(&s["ct"]), b""));
            let ok = matches!(&res, Ok(p) if *p == pt);
            opened.push(json!({"from": s["from"], "name": name, "ok": ok, "err": res.err().map(|e| format!("{e:?}")).unwrap_or_default()}));
        }
    }
    let out = json!({"impl": "rust-hpke", "version": "hpke 0.15.2 XWingRejectNonContrib (x-wing 0.1.1, ml-kem 0.3.4, x25519-dalek 3.0.0, aes-gcm 0.11.1)",
        "pk": hex::encode(pk.to_bytes()), "cases": cases, "random_seals": rnds, "low_order": low, "opened": opened});
    std::fs::write(&a[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
