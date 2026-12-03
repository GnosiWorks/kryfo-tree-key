//! fork evidence (12, FK-8): two entries at one position, two votes by one voter for one term, or two owner
//! steps at one count (an owner dispute, 4.3).

use crate::caps;
use crate::codec::{Put, Reader};
use crate::entry::{Entry, HEADER_LEN, Header, SIG_LEN, types};
use crate::error::{Error, Result};
use crate::owner::{self, Rotation};
use crate::sig::{self, PublicKey, Sig};
use crate::term::{TermStart, Vote};
use crate::types::{Cid, Id};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// two entries at one position: headers and signatures, or whole term starts at seq 0
    Entries = 1,
    /// two standalone votes by one voter for one term
    Votes = 2,
    /// two owner steps at one count, at least one a transfer: whole wire entries, a transfer with its pin or
    /// with an empty trailer, as a descriptor carries it
    OwnerSteps = 3,
}

pub fn encode(kind: Kind, cid: &Cid, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(42 + a.len() + b.len());
    v.put_u8(1);
    v.put_u8(kind as u8);
    v.put(cid);
    v.put_u32(a.len() as u32);
    v.put(a);
    v.put_u32(b.len() as u32);
    v.put(b);
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub kind: Kind,
    pub cid: Cid,
    pub a: Vec<u8>,
    pub b: Vec<u8>,
}

impl Evidence {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let kind = match r.u8()? {
            1 => Kind::Entries,
            2 => Kind::Votes,
            3 => Kind::OwnerSteps,
            _ => return Err(Error::Value),
        };
        let cid = r.array()?;
        let n = r.len_u32(caps::FORK_EVIDENCE_ITEM)?;
        let a = r.bytes(n)?.to_vec();
        let n = r.len_u32(caps::FORK_EVIDENCE_ITEM)?;
        let bb = r.bytes(n)?.to_vec();
        r.finish()?;
        Ok(Evidence { kind, cid, a, b: bb })
    }

    pub fn encode(&self) -> Vec<u8> {
        encode(self.kind, &self.cid, &self.a, &self.b)
    }

    /// the two headers and signatures of evidence above seq 0, shape checked, signatures not
    pub fn entry_pair(&self) -> Result<((Header, Sig), (Header, Sig))> {
        let (ha, sa) = header_sig(&self.a)?;
        let (hb, sb) = header_sig(&self.b)?;
        let (pa, pb) = (&ha.prefix, &hb.prefix);
        if self.kind != Kind::Entries || pa.pos.seq == 0 {
            return Err(Error::Evidence);
        }
        if pa.cid != self.cid || pb.cid != self.cid || pa.pos != pb.pos || pa.signer != pb.signer {
            return Err(Error::Evidence);
        }
        if ha.encode() == hb.encode() {
            return Err(Error::Evidence);
        }
        Ok(((ha, sa), (hb, sb)))
    }

    /// two headers at one position above seq 0 by one signer: checkable by anyone holding the term key
    pub fn check_entries(&self, term_key: &PublicKey) -> Result<()> {
        let ((ha, sa), (hb, sb)) = self.entry_pair()?;
        let pa = &ha.prefix;
        sig::verify(term_key, "entry sig", &ha.encode(), &sa)?;
        sig::verify(term_key, "entry sig", &hb.encode(), &sb)?;
        if crate::label::kid(term_key) != pa.signer {
            return Err(Error::Signer);
        }
        Ok(())
    }

    /// two term starts at one term, both owner starts or both quorum starts: an owner start outranks a
    /// quorum start at its term, so such a pair is no evidence. Both must also be valid by FK-0, which the
    /// caller checks
    pub fn start_pair(&self) -> Result<(Entry, Entry)> {
        let a = Entry::parse(&self.a)?;
        let b = Entry::parse(&self.b)?;
        if self.kind != Kind::Entries || a.pos().seq != 0 || a.pos() != b.pos() || a.same_entry(&b) {
            return Err(Error::Evidence);
        }
        let owner = |e: &Entry| TermStart::parse(&e.body).map(|t| t.is_owner());
        if owner(&a)? != owner(&b)? {
            return Err(Error::Evidence);
        }
        if a.header.prefix.cid != self.cid || b.header.prefix.cid != self.cid {
            return Err(Error::Evidence);
        }
        Ok((a, b))
    }

    /// two owner steps at one count with different ids, at least one a transfer, shape checked: each step on
    /// its own (a transfer's signature and its pin where it carries one, a rotation's signature), not yet on the
    /// step below. A transfer without its pin still needs s_n, so the pair shows one seed signed two steps
    pub fn owner_steps(&self) -> Result<(Entry, Entry)> {
        let a = Entry::parse(&self.a)?;
        let b = Entry::parse(&self.b)?;
        if self.kind != Kind::OwnerSteps || a.id() == b.id() || a.pos() != b.pos() {
            return Err(Error::Evidence);
        }
        if a.etype() != types::TRANSFER && b.etype() != types::TRANSFER {
            return Err(Error::Evidence);
        }
        for e in [&a, &b] {
            if e.header.prefix.cid != self.cid {
                return Err(Error::Evidence);
            }
            match e.etype() {
                types::TRANSFER => {
                    owner::check_transfer_alone(e, &self.cid)?;
                }
                types::ROTATION => {
                    if !e.trailer.is_empty() {
                        return Err(Error::Trailer);
                    }
                    e.verify_sig(&Rotation::parse(&e.body)?.owner_key)?;
                }
                _ => return Err(Error::Evidence),
            }
        }
        Ok((a, b))
    }

    /// kind 3 against the step below: anyone holding it checks the commitment in force, that both rest on a
    /// version of it (`below`) and the key O(n-1) a transfer's new key must differ from
    pub fn check_owner_steps(
        &self,
        commitment: &[u8; 32],
        below: &[Id],
        prev_owner: &PublicKey,
    ) -> Result<()> {
        let (a, b) = self.owner_steps()?;
        for e in [&a, &b] {
            let prev = e.header.prefix.prev;
            if !below.contains(&prev) {
                return Err(Error::Predecessor);
            }
            if e.etype() == types::TRANSFER {
                owner::check_transfer(e, &self.cid, commitment, &prev, prev_owner)?;
            } else {
                owner::check_rotation(e, &self.cid, commitment, &prev)?;
            }
        }
        Ok(())
    }

    /// two votes by one voter for one term with different content
    pub fn check_votes(&self, voter: &PublicKey) -> Result<()> {
        let a = Vote::parse(&self.a)?;
        let b = Vote::parse(&self.b)?;
        if self.kind != Kind::Votes || a.cid() != self.cid || b.cid() != self.cid {
            return Err(Error::Evidence);
        }
        if a.rotations() != b.rotations()
            || a.term() != b.term()
            || a.voter != b.voter
            || a.fields == b.fields
        {
            return Err(Error::Evidence);
        }
        a.verify(voter)?;
        b.verify(voter)?;
        Ok(())
    }
}

fn header_sig(b: &[u8]) -> Result<(Header, Sig)> {
    if b.len() != HEADER_LEN + SIG_LEN {
        return Err(Error::Evidence);
    }
    let h = Header::parse(&b[..HEADER_LEN])?;
    let mut s = [0u8; 64];
    s.copy_from_slice(&b[HEADER_LEN..]);
    Ok((h, s))
}
