//! heartbeat (11.1), 211 B.

use crate::caps::CLOCK_AHEAD;
use crate::codec::{Put, Reader};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::owner::Genesis;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Er, Head, Kid};
use alloc::vec::Vec;

pub const LEN: usize = 211;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub cid: Cid,
    pub head: Head,
    pub er: Er,
    pub time: u64,
    /// key check value at the ER, zero in a community without a tree
    pub kcv: [u8; 16],
    /// the term key, or a keeper-capable admin key (AO-7)
    pub signer: Kid,
    pub sig: Sig,
}

impl Heartbeat {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(147);
        v.put_u8(1);
        v.put(&self.cid);
        self.head.put(&mut v);
        self.er.put(&mut v);
        v.put_u64(self.time);
        v.put(&self.kcv);
        v.put(&self.signer);
        v
    }

    /// floor: the highest period the keeper signed with its term key (5.6), kept beside the key; a lower ER
    /// period is refused, and a signed heartbeat raises it. the app signs through keeper::Keeper, which
    /// stores the raised floor before the heartbeat comes back
    pub fn sign(
        signer: &Keypair,
        cid: Cid,
        head: Head,
        er: Er,
        time: u64,
        kcv: [u8; 16],
        floor: &mut u32,
    ) -> Result<Heartbeat> {
        if er.period < *floor {
            return Err(Error::Period);
        }
        let mut hb = Heartbeat {
            cid,
            head,
            er,
            time,
            kcv,
            signer: signer.kid(),
            sig: [0u8; 64],
        };
        hb.sig = signer.sign("heartbeat", &hb.fields());
        *floor = er.period;
        Ok(hb)
    }

    /// the time the clock hold reads (5.6): its time, or with history off the start of its ER's period,
    /// whichever is later
    pub fn hold_time(&self, g: &Genesis) -> u64 {
        g.start_time(self.time, self.er.period)
    }

    /// more than D after the caller's corrected clock: kept, not used
    pub fn held(&self, g: &Genesis, now: u64) -> bool {
        self.hold_time(g) > now.saturating_add(CLOCK_AHEAD)
    }

    /// whether it replaces the newest heartbeat kept (None for none): only when not held and newer
    pub fn replaces(&self, newest: Option<&Heartbeat>, g: &Genesis, now: u64) -> bool {
        !self.held(g, now) && newest.is_none_or(|n| self.time > n.time)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Heartbeat> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let hb = Heartbeat {
            cid: r.array()?,
            head: Head::read(&mut r)?,
            er: Er::read(&mut r)?,
            time: r.u64()?,
            kcv: r.array()?,
            signer: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        Ok(hb)
    }

    pub fn verify(&self, signer: &PublicKey) -> Result<()> {
        if kid(signer) != self.signer {
            return Err(Error::Signer);
        }
        sig::verify(signer, "heartbeat", &self.fields(), &self.sig)
    }
}
