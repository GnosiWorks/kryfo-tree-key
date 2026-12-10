//! the dispute plaintext (10.7, entry type 0x07, sealed under the log key): two valid claims for one line,
//! the line it freezes and the keys whose leaves the next rekey removes.

use crate::certificate::{self, Certificate};
use crate::codec::{Put, Reader};
use crate::door::{self, ROLLOVER_LEN, Rollover};
use crate::error::{Error, Result};
use crate::sig::{PublicKey, check_key};
use crate::types::{Cid, Id};
use alloc::vec::Vec;

/// two claims for a live pseudonym
pub const KIND_LIVE: u8 = 1;
/// a claim for a pseudonym the line already rolled away from
pub const KIND_RETIRED: u8 = 2;
pub const REMOVED_MAX: usize = 4;
/// the plaintext without removed keys
pub const FIXED_LEN: usize = 393 + 2 * (2 + ROLLOVER_LEN);

#[derive(Clone, Debug)]
pub struct Dispute {
    pub kind: u8,
    /// the line's first pseudonym key
    pub line: [u8; 32],
    /// the old Mc both claims name
    pub claimed: PublicKey,
    pub certificate: Certificate,
    /// kind 2: the continuity entry that retired the claimed key; kind 1: zero
    pub continuity: Id,
    /// sorted, 1 to 4
    pub removed: Vec<PublicKey>,
    /// the rollover plaintexts as carried; claim A is the applied one for kind 2
    pub claims: [Vec<u8>; 2],
}

impl Dispute {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(FIXED_LEN + 32 * self.removed.len());
        v.put_u8(1);
        v.put_u8(self.kind);
        v.put(&self.line);
        v.put(&self.claimed);
        v.put(&self.certificate.encode());
        v.put(&self.continuity);
        v.put_u8(self.removed.len() as u8);
        for k in &self.removed {
            v.put(k);
        }
        for c in &self.claims {
            v.put_u16(c.len() as u16);
            v.put(c);
        }
        v
    }

    /// the layout: kind 1 or 2, continuity zero for kind 1 and not for kind 2, 1 to 4 removed keys sorted,
    /// two claims of 1,704 B. what the claims say is verify's
    pub fn parse(b: &[u8]) -> Result<Dispute> {
        if b.len() > FIXED_LEN + 32 * REMOVED_MAX {
            return Err(Error::Cap);
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let kind = r.u8()?;
        let line = r.array()?;
        let claimed: PublicKey = r.array()?;
        let certificate = Certificate::parse(r.bytes(certificate::LEN)?)?;
        let continuity: Id = r.array()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > REMOVED_MAX {
            return Err(Error::Value);
        }
        let removed: Vec<PublicKey> = (0..n).map(|_| r.array()).collect::<Result<_>>()?;
        if !removed.windows(2).all(|x| x[0] < x[1]) {
            return Err(Error::Order);
        }
        let mut claim = || -> Result<Vec<u8>> {
            if usize::from(r.u16()?) != ROLLOVER_LEN {
                return Err(Error::Value);
            }
            Ok(r.bytes(ROLLOVER_LEN)?.to_vec())
        };
        let claims = [claim()?, claim()?];
        r.finish()?;
        match kind {
            KIND_LIVE if continuity == [0; 32] => {}
            KIND_RETIRED if continuity != [0; 32] => {}
            _ => return Err(Error::Value),
        }
        for k in core::iter::once(&line).chain(&removed).chain([&claimed]) {
            check_key(k)?;
        }
        Ok(Dispute {
            kind,
            line,
            claimed,
            certificate,
            continuity,
            removed,
            claims,
        })
    }

    /// the 10.7 rules the bytes can show: both claims are rollovers for this cid naming the claimed key as
    /// old Mc, each with its three signatures; RK opens the certificate's rollover commitment; the certificate
    /// is for this cid and the claimed key and verifies under term_key (the key of the term it names, the
    /// caller's lookup); the claims differ. kind 2 also needs `applied`, the rollover the continuity entry
    /// named by `continuity` carries (the caller holds it): claim A must be those bytes. any failure is Value
    /// or the failing check's own code; a member skips such a dispute
    pub fn verify(&self, cid: &Cid, term_key: &PublicKey, applied: Option<&[u8]>) -> Result<()> {
        if &self.certificate.cid != cid {
            return Err(Error::Cid);
        }
        if self.certificate.mc != self.claimed {
            return Err(Error::Value);
        }
        self.certificate.verify(term_key)?;
        if self.claims[0] == self.claims[1] {
            return Err(Error::Value);
        }
        for c in &self.claims {
            let q = claim(c)?;
            if &q.cid != cid {
                return Err(Error::Cid);
            }
            if q.old_mc != self.claimed
                || door::rollover_commitment(&q.rk) != self.certificate.rollover_commitment
            {
                return Err(Error::Value);
            }
            q.verify()?;
        }
        match (self.kind, applied) {
            (KIND_LIVE, None) => Ok(()),
            (KIND_RETIRED, Some(a)) if a == self.claims[0].as_slice() => Ok(()),
            (KIND_RETIRED, None) => Err(Error::NotHeld),
            _ => Err(Error::Value),
        }
    }
}

fn claim(b: &[u8]) -> Result<Rollover> {
    match door::Request::parse(b)? {
        door::Request::Rollover(q) => Ok(q),
        door::Request::Join(_) => Err(Error::Value),
    }
}
