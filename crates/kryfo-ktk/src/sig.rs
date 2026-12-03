//! Ed25519 under one rule (SIG-1, 2.1): canonical A and R, neither of small order, S below L, the
//! cofactorless equation. verify_strict gives the last three; the re-encode gives the first.

use crate::error::{Error, Result};
use crate::label::lbl;
use alloc::vec::Vec;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

pub type PublicKey = [u8; 32];
pub type Sig = [u8; 64];

/// decodes under RFC 8032 5.1.3 with y below p, and is not of small order
fn strict_point(b: &[u8; 32]) -> bool {
    match CompressedEdwardsY(*b).decompress() {
        Some(p) => p.compress().to_bytes() == *b && !p.is_small_order(),
        None => false,
    }
}

/// the check for a key at issue: certificates, grants, voter lists, term keys, admin and owner keys
pub fn check_key(public: &PublicKey) -> Result<()> {
    if strict_point(public) {
        Ok(())
    } else {
        Err(Error::KeyAtIssue)
    }
}

/// verify a signature over the exact message bytes under 2.1
pub fn verify_raw(public: &PublicKey, msg: &[u8], sig: &Sig) -> Result<()> {
    let mut r = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    if !strict_point(public) || !strict_point(&r) {
        return Err(Error::Signature);
    }
    if bool::from(Scalar::from_canonical_bytes(s).is_none()) {
        return Err(Error::Signature);
    }
    let vk = VerifyingKey::from_bytes(public).map_err(|_| Error::Signature)?;
    vk.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| Error::Signature)
}

/// verify `Sign(key, name, bytes)`, which signs LBL(name) || bytes
pub fn verify(public: &PublicKey, name: &str, bytes: &[u8], sig: &Sig) -> Result<()> {
    let mut m = lbl(name);
    m.extend_from_slice(bytes);
    verify_raw(public, &m, sig)
}

/// an Ed25519 key pair from a 32 B RFC 8032 seed the caller supplies
pub struct Keypair {
    sk: SigningKey,
}

impl Keypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed = Zeroizing::new(*seed);
        Keypair {
            sk: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public(&self) -> PublicKey {
        self.sk.verifying_key().to_bytes()
    }

    pub fn kid(&self) -> [u8; 8] {
        crate::label::kid(&self.public())
    }

    /// `Sign(key, name, bytes)`; nothing is ever signed without a label
    pub fn sign(&self, name: &str, bytes: &[u8]) -> Sig {
        let mut m: Vec<u8> = lbl(name);
        m.extend_from_slice(bytes);
        self.sk.sign(&m).to_bytes()
    }
}
