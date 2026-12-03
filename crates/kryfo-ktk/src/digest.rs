//! the digest header (9.1): daily and running digests, their id, signature and sealed extras.

use crate::caps::CLOCK_AHEAD;
use crate::codec::{Put, Reader};
use crate::entry::{TAG_LEN, aead_open, aead_seal};
use crate::epoch::{Key, kcv};
use crate::error::{Error, Result};
use crate::label::{hkdf, hl};
use crate::owner::Genesis;
use crate::part::{LIST_PART_MAX, LIST_PARTS};
use crate::sig::{self, Keypair, PublicKey};
use crate::tree::MAX_DEPTH;
use crate::types::{Cid, Er, Head, Id};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const HEADER_LEN: usize = 428;
/// bytes 0 to 363: what the signature and the digest id cover
pub const SIGNED_LEN: usize = 364;
/// bytes 0 to 237: the extras' AAD
const EXTRAS_AT: usize = 238;
pub const EXTRAS_PLAIN: usize = 96;
pub const EXTRAS_LEN: usize = EXTRAS_PLAIN + TAG_LEN;

pub const DIGEST_DAILY: u8 = 1;
pub const DIGEST_RUNNING: u8 = 2;

pub const DAY: u64 = 86_400;
const HOUR: u64 = 3_600;

/// what the extras carry, sealed under the window end's root
#[derive(Clone, PartialEq, Eq)]
pub struct Extras {
    /// read-auth seed of the last rekey at or below the end head
    pub read_auth_seed: Zeroizing<Key>,
    /// the next day's mention seed for a daily digest, zero for a running one
    pub mention_seed: Zeroizing<Key>,
    /// the newest checkpoint at or below the end head
    pub checkpoint: Id,
}

impl core::fmt::Debug for Extras {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Extras")
            .field("checkpoint", &self.checkpoint)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestHeader {
    pub dtype: u8,
    pub cid: Cid,
    pub rotations: u16,
    pub term: u32,
    pub start_er: Er,
    pub end_er: Er,
    pub start_time: u64,
    pub end_time: u64,
    pub end_head: Head,
    pub salt: [u8; 16],
    pub parts_root: Id,
    pub kcv: [u8; 16],
    pub extras: [u8; EXTRAS_LEN],
    pub list: bool,
    pub depth: u8,
    pub list_len: u32,
    pub signer: [u8; 8],
    pub sig: [u8; 64],
}

/// what the keeper builds a digest header from (9.1)
pub struct Build<'a> {
    pub dtype: u8,
    pub cid: Cid,
    pub start_time: u64,
    pub end_time: u64,
    pub start_er: Er,
    /// the newest entry the keeper holds as it builds; for a daily digest the checkpoint written for it
    pub end_head: Head,
    /// the epoch in force at the end head
    pub end_epoch: Id,
    /// the period of the keeper's corrected clock as it builds
    pub build_period: u32,
    /// R(end epoch, build period)
    pub end_root: &'a Key,
    pub salt: [u8; 16],
    pub parts_root: Id,
    /// tree depth at the window end
    pub depth: u8,
    /// the list length, None when the digest carries no list
    pub list: Option<u32>,
    pub extras: &'a Extras,
}

/// a running digest carries the list only when its window ends at 03:00, 06:00 and so on to 21:00 (9.4)
pub fn list_hour(end_time: u64) -> bool {
    let hour = end_time % DAY / HOUR;
    hour.is_multiple_of(3) && hour != 0
}

/// HKDF(R(window end), salt = S, LBL("digest extra") || cid || window end ER)
fn extras_key(root: &Key, salt: &[u8; 16], cid: &Cid, end: &Er) -> Zeroizing<Key> {
    let mut e = Vec::with_capacity(Er::LEN);
    end.put(&mut e);
    Zeroizing::new(hkdf(root, salt, "digest extra", &[cid, &e]))
}

impl DigestHeader {
    fn signed(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN);
        v.put_u8(1);
        v.put_u8(self.dtype);
        v.put(&self.cid);
        v.put_u16(self.rotations);
        v.put_u32(self.term);
        self.start_er.put(&mut v);
        self.end_er.put(&mut v);
        v.put_u64(self.start_time);
        v.put_u64(self.end_time);
        self.end_head.put(&mut v);
        v.put(&self.salt);
        v.put(&self.parts_root);
        v.put(&self.kcv);
        v.put(&self.extras);
        v.put_u8(u8::from(self.list));
        v.put_u8(self.depth);
        v.put_u32(self.list_len);
        v.put(&self.signer);
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.signed();
        v.put(&self.sig);
        v
    }

    /// bytes 0 to 237, the extras' AAD
    fn extras_aad(&self) -> Vec<u8> {
        let mut v = self.signed();
        v.truncate(EXTRAS_AT);
        v
    }

    /// seals the extras under the window end's root R(end ER); every field before them must be set
    pub fn seal_extras(&mut self, end_root: &Key, x: &Extras) {
        let mut pt = Zeroizing::new(Vec::with_capacity(EXTRAS_PLAIN));
        pt.put(&*x.read_auth_seed);
        pt.put(&*x.mention_seed);
        pt.put(&x.checkpoint);
        let k = extras_key(end_root, &self.salt, &self.cid, &self.end_er);
        let ct = aead_seal(&k, &pt, &self.extras_aad());
        self.extras.copy_from_slice(&ct);
    }

    pub fn open_extras(&self, end_root: &Key) -> Result<Extras> {
        let k = extras_key(end_root, &self.salt, &self.cid, &self.end_er);
        let pt = aead_open(&k, &self.extras, &self.extras_aad())?;
        let mut r = Reader::new(&pt);
        let x = Extras {
            read_auth_seed: Zeroizing::new(r.array()?),
            mention_seed: Zeroizing::new(r.array()?),
            checkpoint: r.array()?,
        };
        r.finish()?;
        Ok(x)
    }

    /// floor: the highest period the keeper signed with this term key (5.6), kept beside the key; a lower end
    /// ER period is refused, and a signed digest raises it. the app signs through keeper::Keeper, which
    /// stores the raised floor before the digest comes back
    pub fn sign(mut self, term_key: &Keypair, floor: &mut u32) -> Result<DigestHeader> {
        self.signer = term_key.kid();
        self.check()?;
        if self.end_er.period < *floor {
            return Err(Error::Period);
        }
        self.sig = term_key.sign("digest", &self.signed());
        *floor = self.end_er.period;
        Ok(self)
    }

    /// the keeper's digest (9.1): the end ER is the epoch in force at the end head at the period of the
    /// keeper's clock as it builds, never the end head's own period, so the end never comes before the start;
    /// rotations and term are the end head's
    pub fn build(b: &Build, term_key: &Keypair, floor: &mut u32) -> Result<DigestHeader> {
        let end_er = Er {
            epoch: b.end_epoch,
            period: b.build_period,
        };
        let mut d = DigestHeader {
            dtype: b.dtype,
            cid: b.cid,
            rotations: b.end_head.pos.rotations,
            term: b.end_head.pos.term,
            start_er: b.start_er,
            end_er,
            start_time: b.start_time,
            end_time: b.end_time,
            end_head: b.end_head,
            salt: b.salt,
            parts_root: b.parts_root,
            kcv: kcv(b.end_root, &b.cid, b.build_period),
            extras: [0u8; EXTRAS_LEN],
            list: b.list.is_some(),
            depth: b.depth,
            list_len: b.list.unwrap_or(0),
            signer: [0u8; 8],
            sig: [0u8; 64],
        };
        d.seal_extras(b.end_root, b.extras);
        d.sign(term_key, floor)
    }

    /// the time the clock hold reads (5.6): the window end time, or with history off the start of the end
    /// ER's period, whichever is later
    pub fn hold_time(&self, g: &Genesis) -> u64 {
        g.start_time(self.end_time, self.end_er.period)
    }

    /// more than D after the caller's corrected clock: kept, not used
    pub fn held(&self, g: &Genesis, now: u64) -> bool {
        self.hold_time(g) > now.saturating_add(CLOCK_AHEAD)
    }

    /// whether a running digest replaces the newest running digest kept (None for none): only when not held
    /// and its window ends later. a daily digest is refused here (Value)
    pub fn replaces(&self, newest: Option<&DigestHeader>, g: &Genesis, now: u64) -> Result<bool> {
        if self.dtype != DIGEST_RUNNING || newest.is_some_and(|n| n.dtype != DIGEST_RUNNING) {
            return Err(Error::Value);
        }
        Ok(!self.held(g, now) && newest.is_none_or(|n| self.end_time > n.end_time))
    }

    /// H(LBL("digest id") || bytes 0 to 363), without the signature (SIG-2)
    pub fn id(&self) -> Id {
        hl("digest id", &[&self.signed()])
    }

    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        if crate::label::kid(term_key) != self.signer {
            return Err(Error::Signer);
        }
        sig::verify(term_key, "digest", &self.signed(), &self.sig)
    }

    /// window times as 9.1 fixes them, the list fields as 9.4
    fn check(&self) -> Result<()> {
        if self.dtype != DIGEST_DAILY && self.dtype != DIGEST_RUNNING {
            return Err(Error::Value);
        }
        let (s, e) = (self.start_time, self.end_time);
        let mut ok = s.is_multiple_of(DAY) && e > s;
        if self.dtype == DIGEST_DAILY {
            ok = ok && s.checked_add(DAY) == Some(e);
        } else {
            ok = ok && e.is_multiple_of(HOUR) && e - s >= HOUR && e - s <= 23 * HOUR;
            // only the 3-hour ends carry the list
            ok = ok && (!self.list || list_hour(e));
        }
        // the window runs forward, and the keeper of the end head's term signs it
        ok = ok
            && self.start_er.period <= self.end_er.period
            && (self.end_head.pos.rotations, self.end_head.pos.term) == (self.rotations, self.term);
        // a list present with no entries (a window without a rekey) is not refused
        if !ok
            || self.depth == 0
            || self.depth > MAX_DEPTH
            || (!self.list && self.list_len != 0)
            || self.list_len > LIST_PART_MAX * LIST_PARTS
        {
            return Err(Error::Value);
        }
        Ok(())
    }

    /// reads a header in the relay checker's order: version, the length, then the field rules
    pub fn parse(b: &[u8]) -> Result<DigestHeader> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let dtype = r.u8()?;
        let cid = r.array()?;
        let rotations = r.u16()?;
        let term = r.u32()?;
        let start_er = Er::read(&mut r)?;
        let end_er = Er::read(&mut r)?;
        let start_time = r.u64()?;
        let end_time = r.u64()?;
        let end_head = Head::read(&mut r)?;
        let salt = r.array()?;
        let parts_root = r.array()?;
        let kcv = r.array()?;
        let extras = r.array()?;
        let list = r.u8()?;
        let depth = r.u8()?;
        let list_len = r.u32()?;
        let signer = r.array()?;
        let sig = r.array()?;
        r.finish()?;
        if list > 1 {
            return Err(Error::Value);
        }
        let x = DigestHeader {
            dtype,
            cid,
            rotations,
            term,
            start_er,
            end_er,
            start_time,
            end_time,
            end_head,
            salt,
            parts_root,
            kcv,
            extras,
            list: list == 1,
            depth,
            list_len,
            signer,
            sig,
        };
        x.check()?;
        Ok(x)
    }
}
