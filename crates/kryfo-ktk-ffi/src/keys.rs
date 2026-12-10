//! version info and the keys of an epoch: content, log, mention, rooms and posts

use ktk::epoch;
use ktk::label;
use ktk::types::Er;
use zeroize::Zeroizing;

use crate::door::history;
use crate::wire::{Reader, Writer};
use crate::{Code, Out};

/// rooms one call keys
pub(crate) const ROOMS: usize = 256;

pub(crate) fn version(inp: &[u8]) -> Result<Out, Code> {
    Reader::new(inp).end()?;
    let mut w = Writer::default();
    w.u32(crate::KTK_ABI_VERSION)
        .u32(crate::KTK_PROTOCOL_VERSION)
        .bytes(env!("CARGO_PKG_VERSION").as_bytes());
    Ok(w.done())
}

pub(crate) fn epoch_keys(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let held = crate::tree::Member::parse(&cid, h, r.bytes()?)?;
    let epoch = r.array()?;
    let rooms = r.arrays::<16>(ROOMS)?;
    r.end()?;
    // only the epoch the path is at: a newer id over an older root would hand out a root a removed member holds
    if epoch != held.epoch {
        return Err(ktk::Error::Epoch.into());
    }
    let m = held.path;
    let k = m.epoch_keys(epoch);
    let er = Er {
        epoch,
        period: m.period(),
    };
    let rk: Vec<Zeroizing<[u8; 32]>> = rooms
        .iter()
        .map(|id| epoch::room_key(m.root(), &cid, id, &er))
        .collect();
    let mut w = Writer::default();
    w.bytes(&*k.content)
        .bytes(&*k.log)
        .bytes(&*k.mention)
        .list(rk.iter().map(|x| &x[..]));
    Ok(w.done())
}

/// 8.6: K_post = HKDF(CK, salt = empty, LBL("post") || cid || stream id || ER || post id), commitment =
/// HMAC(K_post, LBL("commit")). the core has no post code yet; this is the spec's rule over its labels
pub(crate) fn post_key(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let ck: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let cid: [u8; 32] = r.array()?;
    let stream: [u8; 16] = r.array()?;
    let er = Er {
        epoch: r.array()?,
        period: r.u32()?,
    };
    let post: [u8; 16] = r.array()?;
    r.end()?;
    let mut e = Vec::with_capacity(Er::LEN);
    er.put(&mut e);
    let k = Zeroizing::new(label::hkdf(&*ck, &[], "post", &[&cid, &stream, &e, &post]));
    let commit = label::hmac(&*k, &[&label::lbl("commit")]);
    let mut w = Writer::default();
    w.bytes(&*k).bytes(&commit);
    Ok(w.done())
}

/// the read-auth key pair of 8.5 from a read-auth seed a member or reader holds: sk for NIP-42, and the
/// x-only public key the keeper's rekey carries at offset 60
pub(crate) fn read_auth_key(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    r.end()?;
    let (sk, pk) = epoch::read_auth_key(&seed, &cid);
    let mut w = Writer::default();
    w.bytes(&*sk).bytes(&pk);
    Ok(w.done())
}
