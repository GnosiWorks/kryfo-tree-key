//! the X-Wing suite (2.3): HPKE base mode, X-Wing with the all-zero X25519 share refused, HKDF-SHA256,
//! AES-256-GCM, one seal per context with an empty aad. randomness is the caller's 64 B.

use crate::codec::Put;
use crate::error::{Error, Result};
use crate::label::lbl;
use crate::types::{Cid, Id};
use alloc::vec::Vec;
use core::convert::Infallible;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib as K;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

pub const SEED_LEN: usize = 32;
pub const PUBLIC_LEN: usize = 1_216;
pub const ENC_LEN: usize = 1_120;
pub const RAND_LEN: usize = 64;
pub const TAG_LEN: usize = 16;

/// serves exactly the given bytes; a draw past them or bytes left over fail the call
struct Replay<'a> {
    bytes: &'a [u8],
    at: usize,
    over: bool,
}

impl TryRng for Replay<'_> {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> core::result::Result<(), Infallible> {
        match self.bytes.get(self.at..self.at + d.len()) {
            Some(s) => {
                d.copy_from_slice(s);
                self.at += d.len();
            }
            None => {
                d.fill(0);
                self.over = true;
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for Replay<'_> {}

fn private(seed: &[u8; SEED_LEN]) -> Result<<K as Kem>::PrivateKey> {
    <K as Kem>::PrivateKey::from_bytes(seed).map_err(|_| Error::KeyAtIssue)
}

/// the 1,216 B public key of a 32 B seed
pub fn public_key(seed: &[u8; SEED_LEN]) -> Result<[u8; PUBLIC_LEN]> {
    let pk = K::sk_to_pk(&private(seed)?);
    let mut out = [0u8; PUBLIC_LEN];
    out.copy_from_slice(&pk.to_bytes());
    Ok(out)
}

/// the low-order X25519 points, bit 255 cleared (RFC 7748 ignores it)
const LOW_ORDER: [[u8; 32]; 7] = {
    let mut t = [[0u8; 32]; 7];
    t[1][0] = 1;
    t[2] = [0xff; 32];
    t[2][0] = 0xec;
    t[2][31] = 0x7f;
    t[3] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda,
        0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ];
    t[4] = [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04,
        0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ];
    t[5] = [0xff; 32];
    t[5][0] = 0xed;
    t[5][31] = 0x7f;
    t[6] = [0xff; 32];
    t[6][0] = 0xee;
    t[6][31] = 0x7f;
    t
};

/// the ML-KEM half decodes and the X25519 half is not a low-order point, so neither half is void
pub fn check_public(public: &[u8; PUBLIC_LEN]) -> Result<<K as Kem>::PublicKey> {
    let mut x = [0u8; 32];
    x.copy_from_slice(&public[PUBLIC_LEN - 32..]);
    x[31] &= 0x7f;
    if LOW_ORDER.contains(&x) {
        return Err(Error::KeyAtIssue);
    }
    <K as Kem>::PublicKey::from_bytes(public).map_err(|_| Error::KeyAtIssue)
}

/// one seal to `public` under `info`: enc, then the ciphertext with its tag
pub fn seal(
    public: &[u8; PUBLIC_LEN],
    info: &[u8],
    pt: &[u8],
    rand: &[u8; RAND_LEN],
) -> Result<([u8; ENC_LEN], Vec<u8>)> {
    let pk = check_public(public)?;
    let mut rng = Replay {
        bytes: rand,
        at: 0,
        over: false,
    };
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<AesGcm256, HkdfSha256, K>(&OpModeS::Base, &pk, info, &mut rng)
            .map_err(|_| Error::KeyAtIssue)?;
    if rng.over || rng.at != RAND_LEN {
        return Err(Error::Value);
    }
    let ct = ctx.seal(pt, b"").map_err(|_| Error::Value)?;
    let mut e = [0u8; ENC_LEN];
    e.copy_from_slice(&enc.to_bytes());
    Ok((e, ct))
}

/// opens one seal; a non-contributory X25519 share is refused with Kem, a seal that does not open with
/// Aead
pub fn open(
    seed: &[u8; SEED_LEN],
    enc: &[u8; ENC_LEN],
    info: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let sk = private(seed)?;
    let e = <K as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Kem)?;
    let mut ctx = hpke::setup_receiver::<AesGcm256, HkdfSha256, K>(&OpModeR::Base, &sk, &e, info)
        .map_err(|_| Error::Kem)?;
    ctx.open(ct, b"").map(Zeroizing::new).map_err(|_| Error::Aead)
}

/// LBL("door") || cid || door key id || day
pub fn door_info(cid: &Cid, door_kid: &[u8; 8], day: u32) -> Vec<u8> {
    let mut v = lbl("door");
    v.put(cid);
    v.put(door_kid);
    v.put_u32(day);
    v
}

/// LBL("join packet") || cid || request hash
pub fn join_packet_info(cid: &Cid, request_hash: &Id) -> Vec<u8> {
    let mut v = lbl("join packet");
    v.put(cid);
    v.put(request_hash);
    v
}

/// LBL("rebuild") || cid || prev of the rebuild rekey || leaf
pub fn rebuild_info(cid: &Cid, prev: &Id, leaf: u32) -> Vec<u8> {
    let mut v = lbl("rebuild");
    v.put(cid);
    v.put(prev);
    v.put_u32(leaf);
    v
}

/// LBL("mention wrap") || cid || mention address || day
pub fn mention_info(cid: &Cid, address: &[u8; 16], day: u32) -> Vec<u8> {
    let mut v = lbl("mention wrap");
    v.put(cid);
    v.put(address);
    v.put_u32(day);
    v
}

pub const CERT_LEN: usize = 294;
/// fresh leaf key and the new certificate
pub const REBUILD_PLAIN: usize = 32 + CERT_LEN;
/// leaf u32, enc, ciphertext
pub const REBUILD_ITEM: usize = 4 + ENC_LEN + REBUILD_PLAIN + TAG_LEN;

/// a rebuild seal item (10.6): the fresh leaf key and the new certificate, sealed to the member's rebuild key
pub fn seal_rebuild(
    public: &[u8; PUBLIC_LEN],
    cid: &Cid,
    prev: &Id,
    leaf: u32,
    leaf_key: &[u8; 32],
    certificate: &[u8; CERT_LEN],
    rand: &[u8; RAND_LEN],
) -> Result<Vec<u8>> {
    let mut pt = Zeroizing::new(Vec::with_capacity(REBUILD_PLAIN));
    pt.put(leaf_key);
    pt.put(certificate);
    let (enc, ct) = seal(public, &rebuild_info(cid, prev, leaf), &pt, rand)?;
    let mut item = Vec::with_capacity(REBUILD_ITEM);
    item.put_u32(leaf);
    item.put(&enc);
    item.put(&ct);
    Ok(item)
}

/// opens the member's own rebuild seal item: its leaf key and the certificate bytes (checked by the caller)
pub fn open_rebuild(
    seed: &[u8; SEED_LEN],
    cid: &Cid,
    prev: &Id,
    leaf: u32,
    item: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; CERT_LEN])> {
    if item.len() != REBUILD_ITEM {
        return Err(Error::Truncated);
    }
    if item[..4] != leaf.to_be_bytes() {
        return Err(Error::Value);
    }
    let mut enc = [0u8; ENC_LEN];
    enc.copy_from_slice(&item[4..4 + ENC_LEN]);
    let pt = open(seed, &enc, &rebuild_info(cid, prev, leaf), &item[4 + ENC_LEN..])?;
    if pt.len() != REBUILD_PLAIN {
        return Err(Error::Value);
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&pt[..32]);
    let mut cert = [0u8; CERT_LEN];
    cert.copy_from_slice(&pt[32..]);
    Ok((k, cert))
}
