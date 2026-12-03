//! labels (1.3, 3) and the hash, hkdf and hmac helpers every input goes through.

use alloc::vec::Vec;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// `ktk/1 <name>` and one zero byte
pub fn lbl(name: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(7 + name.len());
    v.extend_from_slice(b"ktk/1 ");
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v
}

pub fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// H(LBL(name) || parts)
pub fn hl(name: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(lbl(name));
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// HKDF-SHA256 with info = LBL(name) || parts, 32 B out
pub fn hkdf(ikm: &[u8], salt: &[u8], name: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut info = lbl(name);
    for p in parts {
        info.extend_from_slice(p);
    }
    let k = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    k.expand(&info, &mut out).expect("32 B is a valid hkdf length");
    out
}

pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// first 8 B of H(LBL("key id") || pub) (1.4)
pub fn kid(public: &[u8]) -> [u8; 8] {
    let d = hl("key id", &[public]);
    let mut k = [0u8; 8];
    k.copy_from_slice(&d[..8]);
    k
}

/// RFC 6962 merkle tree hash
pub fn mth(leaves: &[&[u8]]) -> [u8; 32] {
    match leaves.len() {
        0 => h(&[]),
        1 => h(&[&[0u8], leaves[0]]),
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            h(&[&[1u8], &mth(&leaves[..k]), &mth(&leaves[k..])])
        }
    }
}
