//! owner-signed profile objects carried by the keeper (5.5): the notice key certificate and the
//! period correction object (layout kept; type 0x0E is refused in version 1).

use crate::codec::{Put, Reader};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Kid};
use alloc::vec::Vec;

pub const NOTICE_LEN: usize = 159;
pub const CORRECTION_LEN: usize = 128;
/// expiry at most 366 days after not before
pub const NOTICE_LIFETIME: u64 = 366 * 86400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeKey {
    pub cid: Cid,
    pub rotations: u16,
    pub serial: u32,
    /// zero revokes the previous key without a successor
    pub key: PublicKey,
    pub not_before: u64,
    pub expiry: u64,
    pub signer: Kid,
    pub sig: Sig,
}

impl NoticeKey {
    /// bytes 1 to 94, the signed part
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(94);
        v.put(&self.cid);
        v.put_u16(self.rotations);
        v.put_u32(self.serial);
        v.put(&self.key);
        v.put_u64(self.not_before);
        v.put_u64(self.expiry);
        v.put(&self.signer);
        v
    }

    pub fn sign(mut self, owner: &Keypair) -> NoticeKey {
        self.signer = owner.kid();
        self.sig = owner.sign("notice key", &self.fields());
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(NOTICE_LEN);
        v.put_u8(1);
        v.put(&self.fields());
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<NoticeKey> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let n = NoticeKey {
            cid: r.array()?,
            rotations: r.u16()?,
            serial: r.u32()?,
            key: r.array()?,
            not_before: r.u64()?,
            expiry: r.u64()?,
            signer: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        if n.key != [0u8; 32] {
            sig::check_key(&n.key)?;
        }
        if n.expiry <= n.not_before || n.expiry - n.not_before > NOTICE_LIFETIME {
            return Err(Error::Value);
        }
        Ok(n)
    }

    pub fn verify(&self, owner: &PublicKey) -> Result<()> {
        if kid(owner) != self.signer {
            return Err(Error::Signer);
        }
        sig::verify(owner, "notice key", &self.fields(), &self.sig)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodCorrection {
    pub cid: Cid,
    pub rotations: u16,
    pub term: u32,
    pub highest_seen: u32,
    pub new_floor: u32,
    pub reason: u8,
    pub time: u64,
    pub signer: Kid,
    pub sig: Sig,
}

impl PeriodCorrection {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(63);
        v.put(&self.cid);
        v.put_u16(self.rotations);
        v.put_u32(self.term);
        v.put_u32(self.highest_seen);
        v.put_u32(self.new_floor);
        v.put_u8(self.reason);
        v.put_u64(self.time);
        v.put(&self.signer);
        v
    }

    pub fn sign(mut self, owner: &Keypair) -> PeriodCorrection {
        self.signer = owner.kid();
        self.sig = owner.sign("period correction", &self.fields());
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CORRECTION_LEN);
        v.put_u8(1);
        v.put(&self.fields());
        v.put(&self.sig);
        v
    }

    /// layout and the floor rule; a version 1 chain refuses the entry type that carries it
    pub fn parse(b: &[u8], period_seconds: u16) -> Result<PeriodCorrection> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let c = PeriodCorrection {
            cid: r.array()?,
            rotations: r.u16()?,
            term: r.u32()?,
            highest_seen: r.u32()?,
            new_floor: r.u32()?,
            reason: r.u8()?,
            time: r.u64()?,
            signer: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        if c.reason != 1 || period_seconds == 0 {
            return Err(Error::Value);
        }
        let now_period = c.time / period_seconds as u64;
        if c.new_floor >= c.highest_seen || (c.new_floor as u64) + 1 < now_period {
            return Err(Error::Period);
        }
        Ok(c)
    }

    pub fn verify(&self, owner: &PublicKey) -> Result<()> {
        if kid(owner) != self.signer {
            return Err(Error::Signer);
        }
        sig::verify(owner, "period correction", &self.fields(), &self.sig)
    }
}
