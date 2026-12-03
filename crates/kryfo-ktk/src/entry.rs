//! the chain entry (5): 169 B header, wire form, trailer, entry id (SIG-2) and sealed bodies (5.3).

use crate::caps;
use crate::codec::{Put, Reader};
use crate::error::{Error, Result};
use crate::label::{hkdf, hl, kid};
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Id, Kid, Pos};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const HEADER_LEN: usize = 169;
pub const PREFIX_LEN: usize = 133;
pub const SIG_LEN: usize = 64;
/// header, signature and trailer length
pub const OVERHEAD: usize = HEADER_LEN + SIG_LEN + 2;
pub const SALT_LEN: usize = 16;
pub const TAG_LEN: usize = 16;

pub mod types {
    pub const GENESIS: u8 = 0x01;
    pub const ROTATION: u8 = 0x02;
    pub const TERM_START: u8 = 0x03;
    pub const REQUESTS: u8 = 0x04;
    pub const CHECKPOINT: u8 = 0x05;
    pub const CONTINUITY: u8 = 0x06;
    pub const DISPUTE: u8 = 0x07;
    pub const TRANSFER: u8 = 0x08;
    pub const REKEY: u8 = 0x0A;
    pub const OWNER_VOID: u8 = 0x0D;
    pub const PERIOD_CORRECTION: u8 = 0x0E;
    pub const RESERVED_0F: u8 = 0x0F;
    pub const NOTICE_KEY: u8 = 0x80;
}

/// what a version 1 device does with an entry type (5.4, outline 12)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeClass {
    /// a type this version reads
    Known,
    /// 0x80 and up: kept in order, body not read
    Skippable,
    /// reserved and refused (0x0D to 0x0F)
    Refused,
    /// unknown below 0x80: stop, update needed
    Unknown,
}

pub fn type_class(t: u8) -> TypeClass {
    match t {
        0x01..=0x08 | 0x0A => TypeClass::Known,
        0x0D..=0x0F => TypeClass::Refused,
        0x80..=0xFF => TypeClass::Skippable,
        _ => TypeClass::Unknown,
    }
}

/// sealed under the epoch's log key (5.3); every other known type is clear
pub fn is_sealed(t: u8) -> bool {
    matches!(
        t,
        types::REQUESTS | types::CHECKPOINT | types::CONTINUITY | types::DISPUTE
    )
}

/// header fields before the body length and hash: the 133 B header prefix
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub etype: u8,
    pub flags: u8,
    pub cid: Cid,
    pub pos: Pos,
    pub prev: Id,
    pub time: u64,
    pub epoch: Id,
    pub period: u32,
    pub signer: Kid,
}

impl Prefix {
    pub fn encode(&self) -> [u8; PREFIX_LEN] {
        let mut v = Vec::with_capacity(PREFIX_LEN);
        v.put_u8(1);
        v.put_u8(self.etype);
        v.put_u8(self.flags);
        v.put(&self.cid);
        self.pos.put(&mut v);
        v.put(&self.prev);
        v.put_u64(self.time);
        v.put(&self.epoch);
        v.put_u32(self.period);
        v.put(&self.signer);
        let mut a = [0u8; PREFIX_LEN];
        a.copy_from_slice(&v);
        a
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub prefix: Prefix,
    pub body_len: u32,
    pub body_hash: [u8; 32],
}

pub fn body_hash(body: &[u8]) -> [u8; 32] {
    hl("body", &[body])
}

impl Header {
    pub fn for_body(prefix: Prefix, body: &[u8]) -> Self {
        Header {
            prefix,
            body_len: body.len() as u32,
            body_hash: body_hash(body),
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut a = [0u8; HEADER_LEN];
        a[..PREFIX_LEN].copy_from_slice(&self.prefix.encode());
        a[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&self.body_len.to_be_bytes());
        a[PREFIX_LEN + 4..].copy_from_slice(&self.body_hash);
        a
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() != HEADER_LEN {
            return Err(if b.len() < HEADER_LEN {
                Error::Truncated
            } else {
                Error::Trailing
            });
        }
        let mut r = Reader::new(b);
        Self::read(&mut r)
    }

    pub fn read(r: &mut Reader) -> Result<Self> {
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let etype = r.u8()?;
        let flags = r.u8()?;
        if flags & !1 != 0 {
            return Err(Error::Reserved);
        }
        let prefix = Prefix {
            etype,
            flags,
            cid: r.array()?,
            pos: Pos::read(r)?,
            prev: r.array()?,
            time: r.u64()?,
            epoch: r.array()?,
            period: r.u32()?,
            signer: r.array()?,
        };
        let body_len = r.u32()?;
        if body_len as usize > caps::ENTRY_BODY {
            return Err(Error::Cap);
        }
        Ok(Header {
            prefix,
            body_len,
            body_hash: r.array()?,
        })
    }

    pub fn etype(&self) -> u8 {
        self.prefix.etype
    }

    pub fn pos(&self) -> Pos {
        self.prefix.pos
    }
}

/// trigger proof in a quorum start trailer (tag 3), header fields rebuilt from the start
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    HandOff { sig: Sig },
    LostReport { signer: Kid, time: u64, sig: Sig },
}

/// signed objects that prove an entry valid but are outside its id (5.2)
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Trailer {
    pub cosig: Option<(Kid, Sig)>,
    /// (voter index into the parent owner start's list, signature), sorted by index
    pub votes: Vec<(u8, Sig)>,
    pub trigger: Option<Trigger>,
    /// an owner transfer's pin (tag 4): the new owner's first start, with an empty trailer (4.3)
    pub pin: Option<alloc::boxed::Box<Entry>>,
}

impl Trailer {
    pub fn is_empty(&self) -> bool {
        self.cosig.is_none() && self.votes.is_empty() && self.trigger.is_none() && self.pin.is_none()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        if let Some((k, s)) = &self.cosig {
            v.put_u8(1);
            v.put_u16(72);
            v.put(k);
            v.put(s);
        }
        if !self.votes.is_empty() {
            v.put_u8(2);
            v.put_u16((1 + 65 * self.votes.len()) as u16);
            v.put_u8(self.votes.len() as u8);
            for (i, s) in &self.votes {
                v.put_u8(*i);
                v.put(s);
            }
        }
        if let Some(t) = &self.trigger {
            v.put_u8(3);
            match t {
                Trigger::HandOff { sig } => {
                    v.put_u16(65);
                    v.put_u8(1);
                    v.put(sig);
                }
                // bytes 39 to 118 of the standalone report as they are: time, signer kid, signature
                Trigger::LostReport { signer, time, sig } => {
                    v.put_u16(81);
                    v.put_u8(2);
                    v.put_u64(*time);
                    v.put(signer);
                    v.put(sig);
                }
            }
        }
        if let Some(pin) = &self.pin {
            let w = pin.encode();
            v.put_u8(4);
            v.put_u16(w.len() as u16);
            v.put(&w);
        }
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() > caps::ENTRY_TRAILER {
            return Err(Error::Cap);
        }
        let mut t = Trailer::default();
        let mut r = Reader::new(b);
        let mut last = 0u8;
        while r.remaining() > 0 {
            let tag = r.u8()?;
            if tag <= last {
                return Err(Error::Tag);
            }
            last = tag;
            let n = r.u16()? as usize;
            let mut item = Reader::new(r.bytes(n)?);
            match tag {
                1 => t.cosig = Some((item.array()?, item.array()?)),
                2 => {
                    let count = item.u8()? as usize;
                    if count == 0 || count > caps::VOTERS {
                        return Err(Error::Votes);
                    }
                    for _ in 0..count {
                        let i = item.u8()?;
                        if i as usize >= caps::VOTERS {
                            return Err(Error::Votes);
                        }
                        if let Some((p, _)) = t.votes.last()
                            && *p >= i
                        {
                            return Err(Error::Order);
                        }
                        t.votes.push((i, item.array()?));
                    }
                }
                3 => {
                    t.trigger = Some(match item.u8()? {
                        1 => Trigger::HandOff { sig: item.array()? },
                        2 => {
                            let time = item.u64()?;
                            Trigger::LostReport {
                                signer: item.array()?,
                                time,
                                sig: item.array()?,
                            }
                        }
                        _ => return Err(Error::Trigger),
                    })
                }
                4 => {
                    let pin = Entry::read(&mut item)?;
                    // the pin travels alone: a trailer inside a trailer is refused
                    if !pin.trailer.is_empty() {
                        return Err(Error::Trailer);
                    }
                    t.pin = Some(alloc::boxed::Box::new(pin));
                }
                _ => return Err(Error::Tag),
            }
            item.finish()?;
        }
        Ok(t)
    }
}

/// one entry in wire form: header || body || signature || trailer length u16 || trailer
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub header: Header,
    pub body: Vec<u8>,
    pub sig: Sig,
    pub trailer: Trailer,
}

impl Entry {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let e = Self::read(&mut r)?;
        r.finish()?;
        Ok(e)
    }

    pub fn read(r: &mut Reader) -> Result<Self> {
        let header = Header::read(r)?;
        let body = r.bytes(header.body_len as usize)?.to_vec();
        if body_hash(&body) != header.body_hash {
            return Err(Error::Body);
        }
        let sig = r.array()?;
        let n = r.len_u16(caps::ENTRY_TRAILER)?;
        let trailer = Trailer::parse(r.bytes(n)?)?;
        let e = Entry {
            header,
            body,
            sig,
            trailer,
        };
        // one meaning, one encoding: a trailer must re-encode to the bytes it came from
        if e.trailer.encode().len() != n {
            return Err(Error::Trailer);
        }
        Ok(e)
    }

    pub fn encode(&self) -> Vec<u8> {
        let t = self.trailer.encode();
        let mut v = Vec::with_capacity(OVERHEAD + self.body.len() + t.len());
        v.put(&self.header.encode());
        v.put(&self.body);
        v.put(&self.sig);
        v.put_u16(t.len() as u16);
        v.put(&t);
        v
    }

    /// H(LBL("entry") || header || body); signature and trailer are not in it (SIG-2)
    pub fn id(&self) -> Id {
        entry_id(&self.header.encode(), &self.body)
    }

    /// checks the signer kid and the entry signature under 2.1
    pub fn verify_sig(&self, signer: &PublicKey) -> Result<()> {
        if kid(signer) != self.header.prefix.signer {
            return Err(Error::Signer);
        }
        sig::verify(signer, "entry sig", &self.header.encode(), &self.sig)
    }

    /// same entry: equal unsigned bytes (SIG-2); signature and trailer may differ
    pub fn same_entry(&self, other: &Entry) -> bool {
        self.header == other.header && self.body == other.body
    }

    pub fn pos(&self) -> Pos {
        self.header.pos()
    }

    pub fn etype(&self) -> u8 {
        self.header.etype()
    }
}

pub fn entry_id(header: &[u8; HEADER_LEN], body: &[u8]) -> Id {
    hl("entry", &[header, body])
}

/// builds and signs an entry with a clear body
pub fn build(prefix: Prefix, body: Vec<u8>, signer: &Keypair, trailer: Trailer) -> Entry {
    let header = Header::for_body(prefix, &body);
    let sig = signer.sign("entry sig", &header.encode());
    Entry {
        header,
        body,
        sig,
        trailer,
    }
}

/// HKDF(ikm = LK(E, p), salt, LBL("log entry") || cid || pos) (5.3)
pub fn entry_key(log_key: &[u8; 32], salt: &[u8; 16], cid: &Cid, pos: Pos) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hkdf(log_key, salt, "log entry", &[cid, &pos.bytes()]))
}

fn aead_key(k: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(k.into())
}

/// AES-256-GCM with the zero nonce: every aead key seals one plaintext only (1.2)
pub fn aead_seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce = Nonce::from([0u8; 12]);
    aead_key(key)
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .expect("aes-gcm seal of a bounded plaintext")
}

pub fn aead_open(key: &[u8; 32], ct: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = Nonce::from([0u8; 12]);
    aead_key(key)
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Aead)
}

/// sealed body: salt || AEAD(entry key, plaintext, aad = header prefix)
pub fn seal_body(log_key: &[u8; 32], salt: &[u8; 16], prefix: &Prefix, plaintext: &[u8]) -> Vec<u8> {
    let k = entry_key(log_key, salt, &prefix.cid, prefix.pos);
    let mut body = Vec::with_capacity(SALT_LEN + plaintext.len() + TAG_LEN);
    body.put(salt);
    body.put(&aead_seal(&k, plaintext, &prefix.encode()));
    body
}

pub fn open_body(log_key: &[u8; 32], header: &Header, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() < SALT_LEN + TAG_LEN {
        return Err(Error::Truncated);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&body[..SALT_LEN]);
    let p = &header.prefix;
    let k = entry_key(log_key, &salt, &p.cid, p.pos);
    aead_open(&k, &body[SALT_LEN..], &p.encode())
}

/// builds, seals and signs an entry; the salt is the caller's random bytes
pub fn build_sealed(
    prefix: Prefix,
    log_key: &[u8; 32],
    salt: &[u8; 16],
    plaintext: &[u8],
    signer: &Keypair,
) -> Entry {
    let body = seal_body(log_key, salt, &prefix, plaintext);
    build(prefix, body, signer, Trailer::default())
}
