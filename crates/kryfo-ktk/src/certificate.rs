//! certificate (10.4), 294 B, signed by the term key of the term it names.

use crate::codec::{Put, Reader, check_text};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Kid};
use alloc::vec::Vec;

pub const LEN: usize = 294;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub cid: Cid,
    pub mc: PublicKey,
    pub mention_commitment: [u8; 32],
    pub rollover_commitment: [u8; 32],
    /// for display; authority comes from the chain (RO-1)
    pub role: u8,
    pub term: u32,
    pub issued: u64,
    pub issuer: Kid,
    pub name: [u8; 64],
    pub avatar_seed: [u8; 16],
    pub sig: Sig,
}

impl Certificate {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(230);
        v.put_u8(1);
        v.put(&self.cid);
        v.put(&self.mc);
        v.put(&self.mention_commitment);
        v.put(&self.rollover_commitment);
        v.put_u8(self.role);
        v.put_u32(self.term);
        v.put_u64(self.issued);
        v.put(&self.issuer);
        v.put(&self.name);
        v.put(&self.avatar_seed);
        v
    }

    pub fn sign(mut self, term_key: &Keypair) -> Certificate {
        self.issuer = term_key.kid();
        self.sig = term_key.sign("certificate", &self.fields());
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Certificate> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let c = Certificate {
            cid: r.array()?,
            mc: r.array()?,
            mention_commitment: r.array()?,
            rollover_commitment: r.array()?,
            role: r.u8()?,
            term: r.u32()?,
            issued: r.u64()?,
            issuer: r.array()?,
            name: r.array()?,
            avatar_seed: r.array()?,
            sig: r.array()?,
        };
        r.finish()?;
        sig::check_key(&c.mc)?;
        if crate::types::Role::from_u8(c.role).is_none() {
            return Err(Error::Value);
        }
        check_text(&c.name)?;
        Ok(c)
    }

    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        if kid(term_key) != self.issuer {
            return Err(Error::Signer);
        }
        sig::verify(term_key, "certificate", &self.fields(), &self.sig)
    }
}
