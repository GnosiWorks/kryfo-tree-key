//! reader capsule (10.8, Amendment 36), 4,455 B: the read keys of a public community sealed under a key from
//! the link's reader key L, signed by the term key. one size, whatever it lists.

use crate::codec::{Put, Reader, check_text};
use crate::door::PostKey;
use crate::entry::{aead_open, aead_seal};
use crate::epoch::Key;
use crate::error::{Error, Result};
use crate::label::{hkdf, kid};
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::tree::History;
use crate::types::{Cid, Er, Head, Kid};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const LEN: usize = 4_455;
/// bytes 0 to 150, the AEAD's AAD
pub const CLEAR_LEN: usize = 151;
pub const PLAIN_LEN: usize = 4_224;
pub const SEALED_LEN: usize = PLAIN_LEN + 16;
pub const ROOMS: usize = 8;
pub const ISSUERS: usize = 8;
pub const POST_KEYS: usize = 50;
pub const ROOM_LEN: usize = 91;
pub const ISSUER_LEN: usize = 38;
pub const POST_KEY_LEN: usize = 49;
/// the room slot value (7.3)
pub const SLOT_LEN: usize = 90;
/// where the listed fields begin in the plaintext
const ROOMS_AT: usize = 738;

const _: () = assert!(CLEAR_LEN + SEALED_LEN + 64 == LEN);
// the most a capsule lists still fits, with at least one byte of padding
const _: () = assert!(
    ROOMS_AT + ROOMS * ROOM_LEN + 1 + ISSUERS * ISSUER_LEN + 2 + POST_KEYS * POST_KEY_LEN < PLAIN_LEN
);

/// an open room as the capsule lists it: slot index, then the slot value
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Room {
    pub slot: u8,
    pub value: [u8; SLOT_LEN],
}

/// a term whose certificates a reader may take: rotations, term, its term key
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issuer {
    pub rotations: u16,
    pub term: u32,
    pub key: PublicKey,
}

/// the sealed part
#[derive(Clone)]
pub struct Contents {
    pub content_key: Zeroizing<Key>,
    pub read_auth_seed: Zeroizing<Key>,
    /// history on: of ER's epoch; history off: zero
    pub history_secret: Zeroizing<Key>,
    pub name: [u8; 64],
    pub about: [u8; 512],
    pub avatar: [u8; 64],
    pub rooms: Vec<Room>,
    pub issuers: Vec<Issuer>,
    /// history off only
    pub post_keys: Vec<PostKey>,
}

impl core::fmt::Debug for Contents {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Contents")
            .field("rooms", &self.rooms)
            .field("issuers", &self.issuers)
            .field("post_keys", &self.post_keys.len())
            .finish_non_exhaustive()
    }
}

impl Contents {
    /// counts, issuer order, text and the history fields (10.8 reader checks)
    fn check(&self, history: History) -> Result<()> {
        if self.rooms.len() > ROOMS || self.post_keys.len() > POST_KEYS {
            return Err(Error::Cap);
        }
        if self.issuers.is_empty() || self.issuers.len() > ISSUERS {
            return Err(Error::Cap);
        }
        let order = |i: &Issuer| (i.rotations, i.term);
        if self.issuers.windows(2).any(|w| order(&w[0]) >= order(&w[1])) {
            return Err(Error::Order);
        }
        for i in &self.issuers {
            sig::check_key(&i.key)?;
        }
        check_text(&self.name)?;
        check_text(&self.about)?;
        for r in &self.rooms {
            check_text(&r.value[26..])?;
        }
        match history {
            History::Off if *self.history_secret != [0u8; 32] => Err(Error::Value),
            History::On if !self.post_keys.is_empty() => Err(Error::Value),
            _ => Ok(()),
        }
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
        v.put_u8(1);
        v.put(&*self.content_key);
        v.put(&*self.read_auth_seed);
        v.put(&*self.history_secret);
        v.put(&self.name);
        v.put(&self.about);
        v.put(&self.avatar);
        v.put_u8(self.rooms.len() as u8);
        for r in &self.rooms {
            v.put_u8(r.slot);
            v.put(&r.value);
        }
        v.put_u8(self.issuers.len() as u8);
        for i in &self.issuers {
            v.put_u16(i.rotations);
            v.put_u32(i.term);
            v.put(&i.key);
        }
        v.put_u16(self.post_keys.len() as u16);
        for p in &self.post_keys {
            v.put_u8(p.room);
            v.put(&p.post_id);
            v.put(&*p.key);
        }
        v.resize(PLAIN_LEN, 0);
        v
    }

    fn parse(b: &[u8], history: History) -> Result<Contents> {
        if b.len() != PLAIN_LEN {
            return Err(Error::Value);
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let content_key = Zeroizing::new(r.array()?);
        let read_auth_seed = Zeroizing::new(r.array()?);
        let history_secret = Zeroizing::new(r.array()?);
        let name = r.array()?;
        let about = r.array()?;
        let avatar = r.array()?;
        let m = r.u8()? as usize;
        if m > ROOMS {
            return Err(Error::Cap);
        }
        let mut rooms = Vec::with_capacity(m);
        for _ in 0..m {
            rooms.push(Room {
                slot: r.u8()?,
                value: r.array()?,
            });
        }
        let n = r.u8()? as usize;
        if n == 0 || n > ISSUERS {
            return Err(Error::Cap);
        }
        let mut issuers = Vec::with_capacity(n);
        for _ in 0..n {
            issuers.push(Issuer {
                rotations: r.u16()?,
                term: r.u32()?,
                key: r.array()?,
            });
        }
        let k = r.u16()? as usize;
        if k > POST_KEYS {
            return Err(Error::Cap);
        }
        let mut post_keys = Vec::with_capacity(k);
        for _ in 0..k {
            post_keys.push(PostKey {
                room: r.u8()?,
                post_id: r.array()?,
                key: Zeroizing::new(r.array()?),
            });
        }
        r.zeros(r.remaining()).map_err(|_| Error::Padding)?;
        let c = Contents {
            content_key,
            read_auth_seed,
            history_secret,
            name,
            about,
            avatar,
            rooms,
            issuers,
            post_keys,
        };
        c.check(history)?;
        Ok(c)
    }
}

/// KR = HKDF(L, salt = capsule salt, LBL("reader") || cid || ER || capsule sequence u32)
fn reader_key(l: &Key, salt: &[u8; 16], cid: &Cid, er: &Er, seq: u32) -> Zeroizing<Key> {
    let mut e = Vec::with_capacity(Er::LEN);
    er.put(&mut e);
    Zeroizing::new(hkdf(l, salt, "reader", &[cid, &e, &seq.to_be_bytes()]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capsule {
    pub cid: Cid,
    /// the newest entry the keeper held; its (rotations, term) names the term
    pub head: Head,
    pub er: Er,
    pub seq: u32,
    pub time: u64,
    pub salt: [u8; 16],
    pub signer: Kid,
    pub sealed: Vec<u8>,
    pub sig: Sig,
}

/// what a keeper seals a capsule from
pub struct Seal<'a> {
    pub cid: Cid,
    pub head: Head,
    pub er: Er,
    pub seq: u32,
    pub time: u64,
    pub history: History,
    /// the clock period P in seconds; 0 with history on
    pub period_seconds: u16,
    /// random per capsule, the caller's draw
    pub salt: [u8; 16],
    pub l: &'a Key,
    pub contents: &'a Contents,
}

/// ER period 0 with history on, floor(time / P) with history off (10.8)
fn check_period(er: &Er, time: u64, history: History, p: u16) -> Result<()> {
    let want = match history {
        History::On => 0,
        History::Off if p == 0 => return Err(Error::Value),
        History::Off => u32::try_from(time / u64::from(p)).map_err(|_| Error::Period)?,
    };
    if er.period != want {
        return Err(Error::Period);
    }
    Ok(())
}

impl Capsule {
    fn clear(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(LEN);
        v.put_u8(1);
        v.put(&self.cid);
        self.head.put(&mut v);
        self.er.put(&mut v);
        v.put_u32(self.seq);
        v.put_u64(self.time);
        v.put(&self.salt);
        v.put(&self.signer);
        v
    }

    /// seals and signs. the sequence starts at 1 in a term; the capsule's own term must be among the issuers
    /// under the signing key
    pub fn seal(s: &Seal, term_key: &Keypair) -> Result<Capsule> {
        if s.seq == 0 {
            return Err(Error::Value);
        }
        check_period(&s.er, s.time, s.history, s.period_seconds)?;
        s.contents.check(s.history)?;
        let own = Issuer {
            rotations: s.head.pos.rotations,
            term: s.head.pos.term,
            key: term_key.public(),
        };
        if !s.contents.issuers.contains(&own) {
            return Err(Error::Value);
        }
        // open rooms only: members-only and archived rooms stay out (flags bits 0 and 1, 7.3)
        if s.contents.rooms.iter().any(|r| r.value[17] & 0b11 != 0) {
            return Err(Error::Value);
        }
        let mut c = Capsule {
            cid: s.cid,
            head: s.head,
            er: s.er,
            seq: s.seq,
            time: s.time,
            salt: s.salt,
            signer: term_key.kid(),
            sealed: Vec::new(),
            sig: [0; 64],
        };
        let aad = c.clear();
        let kr = reader_key(s.l, &s.salt, &s.cid, &s.er, s.seq);
        c.sealed = aead_seal(&kr, &s.contents.encode(), &aad);
        let mut m = aad;
        m.put(&c.sealed);
        c.sig = term_key.sign("reader capsule", &m);
        Ok(c)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.clear();
        v.put(&self.sealed);
        v.put(&self.sig);
        v
    }

    /// the clear fields; nothing is opened or verified
    pub fn parse(b: &[u8]) -> Result<Capsule> {
        if b.len() != LEN {
            return Err(Error::Value);
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let c = Capsule {
            cid: r.array()?,
            head: Head::read(&mut r)?,
            er: Er::read(&mut r)?,
            seq: r.u32()?,
            time: r.u64()?,
            salt: r.array()?,
            signer: r.array()?,
            sealed: r.bytes(SEALED_LEN)?.to_vec(),
            sig: r.array()?,
        };
        r.finish()?;
        Ok(c)
    }

    /// the term key of the start at the head's (rotations, term) (Signer), then the signature (Signature)
    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        if kid(term_key) != self.signer {
            return Err(Error::Signer);
        }
        let b = self.encode();
        sig::verify(term_key, "reader capsule", &b[..LEN - 64], &self.sig)
    }

    /// the reader's side after verify: the period rule, KR from L, the plaintext and its checks
    pub fn open(&self, l: &Key, history: History, period_seconds: u16) -> Result<Contents> {
        check_period(&self.er, self.time, history, period_seconds)?;
        let kr = reader_key(l, &self.salt, &self.cid, &self.er, self.seq);
        let p = aead_open(&kr, &self.sealed, &self.clear())?;
        Contents::parse(&p, history)
    }
}
