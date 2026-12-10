//! keys from the root (1.5, 8.5): ticks, epoch keys, the key check value and the history links.

use crate::entry::{aead_open, aead_seal};
use crate::error::{Error, Result};
use crate::label::{hkdf, hl, hmac};
use crate::types::{Cid, Er, Id};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub type Key = [u8; 32];

/// most ticks one key takes in one call (2.4, guess): about ten years at the shortest period. the keeper's
/// own keys and an epoch root kept since its rekey tick under this
pub const MAX_TICKS: u32 = 1 << 20;

/// most periods a member's path moves in one call (2.4, guess): about 113 days at P = 300 s, 341 at 900 s.
/// the path is up to 19 keys, so one call stays near 2^19 hashes. a device further behind moves its path in
/// steps of at most this before it takes the entry
pub const MAX_PATH_TICKS: u32 = 1 << 15;

/// k' = H(LBL("tick") || cid || k)
pub fn tick(cid: &Cid, k: &Key) -> Key {
    hl("tick", &[cid, k])
}

/// n ticks forward; refuses more than MAX_TICKS
pub fn tick_n(cid: &Cid, k: &Key, n: u32) -> Result<Zeroizing<Key>> {
    if n > MAX_TICKS {
        return Err(Error::Period);
    }
    let mut out = Zeroizing::new(*k);
    for _ in 0..n {
        *out = tick(cid, &out);
    }
    Ok(out)
}

fn er_bytes(er: &Er) -> [u8; 36] {
    let mut b = [0u8; 36];
    b[..32].copy_from_slice(&er.epoch);
    b[32..].copy_from_slice(&er.period.to_be_bytes());
    b
}

/// the keys of epoch reference ER from its root R = R(E, p)
pub struct EpochKeys {
    pub content: Zeroizing<Key>,
    pub log: Zeroizing<Key>,
    pub mention: Zeroizing<Key>,
}

impl EpochKeys {
    pub fn derive(root: &Key, cid: &Cid, er: &Er) -> Self {
        let e = er_bytes(er);
        EpochKeys {
            content: Zeroizing::new(hkdf(root, cid, "content", &[&e])),
            log: Zeroizing::new(hkdf(root, cid, "log", &[&e])),
            mention: Zeroizing::new(hkdf(root, cid, "mention", &[&e])),
        }
    }
}

pub fn room_key(root: &Key, cid: &Cid, room: &[u8; 16], er: &Er) -> Zeroizing<Key> {
    Zeroizing::new(hkdf(root, cid, "room", &[room, &er_bytes(er)]))
}

/// the salt a rekey publishes: first 16 B of HKDF(fresh root, salt = the caller's salt, LBL("rekey salt")).
/// a caller salt drawn twice, as after a restored snapshot, still gives each fresh root its own salt
pub fn rekey_salt(root: &Key, caller: &[u8; 16]) -> [u8; 16] {
    let d = Zeroizing::new(hkdf(root, caller, "rekey salt", &[]));
    let mut s = [0u8; 16];
    s.copy_from_slice(&d[..16]);
    s
}

/// the key node v takes from the caller's draw: HKDF(draw, salt = caller salt, LBL("fresh key") || cid ||
/// kind || prev || v || op), op the operation's hash. a draw replayed under another operation, as after a
/// restored snapshot, gives other keys
pub fn fresh_key(
    draw: &Key,
    caller: &[u8; 16],
    cid: &Cid,
    kind: u8,
    prev: &Id,
    v: u32,
    op: &[u8; 32],
) -> Key {
    hkdf(
        draw,
        caller,
        "fresh key",
        &[cid, &[kind], prev, &v.to_be_bytes(), op],
    )
}

/// read-auth seed, at the rekey only (Amendment 1)
pub fn read_auth_seed(root: &Key, salt: &[u8; 16], cid: &Cid) -> Zeroizing<Key> {
    Zeroizing::new(hkdf(root, salt, "read-auth", &[cid]))
}

/// the read-auth key pair (8.5): sk = HKDF(read-auth seed, salt = cid, LBL("read-auth key") || u8 i) for
/// i = 0, 1, ..., the first with 0 < sk < n (secp256k1 order, big endian); the public key is the x-only
/// (BIP-340) key of sk, the x of sk*G as it is, no parity step. the keeper puts it at 8.1 offset 60, members
/// and readers answer NIP-42 with sk
pub fn read_auth_key(seed: &Key, cid: &Cid) -> (Zeroizing<Key>, [u8; 32]) {
    for i in 0..=u8::MAX {
        let sk = Zeroizing::new(hkdf(seed, cid, "read-auth key", &[&[i]]));
        if let Some(pk) = read_auth_public(&sk) {
            return (sk, pk);
        }
    }
    // each try fails with chance below 2^-127
    unreachable!("256 read-auth tries out of range")
}

/// the x-only public key of sk, None unless 0 < sk < n
pub fn read_auth_public(sk: &Key) -> Option<[u8; 32]> {
    use k256::elliptic_curve::PrimeField;
    use k256::elliptic_curve::point::AffineCoordinates;
    use k256::{FieldBytes, ProjectivePoint, Scalar};
    let s: Option<Scalar> = Scalar::from_repr(FieldBytes::from(*sk)).into();
    let s = Zeroizing::new(s?);
    if bool::from(s.is_zero()) {
        return None;
    }
    let x = ProjectivePoint::mul_by_generator(&s).to_affine().x();
    Some(x.into())
}

/// first 16 B of HMAC(R, LBL("root check") || cid || period)
pub fn kcv(root: &Key, cid: &Cid, period: u32) -> [u8; 16] {
    let m = hmac(
        root,
        &[&crate::label::lbl("root check"), cid, &period.to_be_bytes()],
    );
    let mut k = [0u8; 16];
    k.copy_from_slice(&m[..16]);
    k
}

/// constant time compare of a root against a key check value
pub fn kcv_matches(root: &Key, cid: &Cid, period: u32, want: &[u8; 16]) -> bool {
    let got = kcv(root, cid, period);
    got.iter().zip(want).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

fn link_key(label: &str, root: &Key, salt: &[u8; 16], cid: &Cid, id: &Id) -> Zeroizing<Key> {
    Zeroizing::new(hkdf(root, salt, label, &[cid, id]))
}

fn aad(cid: &Cid, id: &Id) -> Vec<u8> {
    let mut a = Vec::with_capacity(64);
    a.extend_from_slice(cid);
    a.extend_from_slice(id);
    a
}

/// the history link: 64 B sealed, plus the tag
pub const LINK_LEN: usize = 80;
/// a voided epoch link item: the voided epoch id, then its link
pub const VOIDED_LEN: usize = 32 + LINK_LEN;

/// hs = HKDF(R, salt = S, LBL("history") || cid || prev): the epoch's history secret, which seals its
/// history link. a joiner derives it from its root and walks back from there
pub fn history_secret(root: &Key, salt: &[u8; 16], cid: &Cid, prev: &Id) -> Zeroizing<Key> {
    link_key("history", root, salt, cid, prev)
}

fn seal_back(key: &Key, cid: &Cid, id: &Id, ck: &Key, hs: &Key) -> [u8; LINK_LEN] {
    let mut pt = Zeroizing::new([0u8; 64]);
    pt[..32].copy_from_slice(ck);
    pt[32..].copy_from_slice(hs);
    let ct = aead_seal(key, &*pt, &aad(cid, id));
    let mut out = [0u8; LINK_LEN];
    out.copy_from_slice(&ct);
    out
}

fn open_back(key: &Key, cid: &Cid, id: &Id, ct: &[u8]) -> Result<(Zeroizing<Key>, Zeroizing<Key>)> {
    let pt = aead_open(key, ct, &aad(cid, id))?;
    if pt.len() != 64 {
        return Err(Error::Value);
    }
    let (mut ck, mut hs) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    ck.copy_from_slice(&pt[..32]);
    hs.copy_from_slice(&pt[32..]);
    Ok((ck, hs))
}

/// the history link: the previous epoch's content key and history secret, sealed under this epoch's
/// history secret, aad cid || prev. each link opens the one before it, back to the first keying
pub fn seal_history_link(hs: &Key, cid: &Cid, prev: &Id, prev_ck: &Key, prev_hs: &Key) -> [u8; LINK_LEN] {
    seal_back(hs, cid, prev, prev_ck, prev_hs)
}

/// the previous epoch's content key and history secret
pub fn open_history_link(
    hs: &Key,
    cid: &Cid,
    prev: &Id,
    link: &[u8; LINK_LEN],
) -> Result<(Zeroizing<Key>, Zeroizing<Key>)> {
    open_back(hs, cid, prev, link)
}

/// a voided epoch link item: voided epoch id, then its content key and history secret sealed under the
/// voided epoch link key, from the repair's history secret hs, with its own label so it never meets a
/// history key. a joiner after the next rekey gets hs from the chain, never the root, and still opens it; the
/// voided epoch's history secret keeps the chain going through the repair
pub fn seal_voided_link(
    hs_key: &Key,
    salt: &[u8; 16],
    cid: &Cid,
    voided: &Id,
    ck: &Key,
    hs: &Key,
) -> [u8; VOIDED_LEN] {
    let ct = seal_back(
        &link_key("voided link", hs_key, salt, cid, voided),
        cid,
        voided,
        ck,
        hs,
    );
    let mut out = [0u8; VOIDED_LEN];
    out[..32].copy_from_slice(voided);
    out[32..].copy_from_slice(&ct);
    out
}

/// the voided epoch id, its content key and its history secret, from the repair's history secret
pub fn open_voided_link(
    hs_key: &Key,
    salt: &[u8; 16],
    cid: &Cid,
    item: &[u8; VOIDED_LEN],
) -> Result<(Id, Zeroizing<Key>, Zeroizing<Key>)> {
    let mut voided = [0u8; 32];
    voided.copy_from_slice(&item[..32]);
    let (ck, hs) = open_back(
        &link_key("voided link", hs_key, salt, cid, &voided),
        cid,
        &voided,
        &item[32..],
    )?;
    Ok((voided, ck, hs))
}

pub(crate) fn open32(key: &Key, ct: &[u8], aad: &[u8]) -> Result<Zeroizing<Key>> {
    let pt = aead_open(key, ct, aad)?;
    if pt.len() != 32 {
        return Err(Error::Value);
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&pt);
    Ok(k)
}
