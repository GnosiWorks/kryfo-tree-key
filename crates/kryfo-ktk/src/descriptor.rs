//! descriptor (11.2): the one object a joiner and the relay read before they hold any key.

use crate::caps;
use crate::codec::{Put, Reader, size_class};
use crate::entry::{Entry, Trigger, types};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::owner::{self, Genesis, Rotation, Transfer};
use crate::request::Request;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::term::{self, OwnerContext, Parent, TermStart};
use crate::types::{Cid, Id, Kid, Pos};
use alloc::vec::Vec;

pub const GENESIS_WIRE: usize = 350;
pub const ROTATION_WIRE: usize = 375;
pub const TRANSFER_WIRE: usize = 489;
pub const DOOR_KEY_LEN: usize = 1294;
pub const XWING_PK: usize = 1216;
pub const KEM_XWING: u16 = 0x647a;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoorKey {
    pub day: u32,
    pub kem: u16,
    pub public: Vec<u8>,
    pub sig: Sig,
}

impl DoorKey {
    fn signed(cid: &Cid, day: u32, kem: u16, public: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(38 + public.len());
        v.put(cid);
        v.put_u32(day);
        v.put_u16(kem);
        v.put(public);
        v
    }

    pub fn sign(term_key: &Keypair, cid: &Cid, day: u32, public: Vec<u8>) -> DoorKey {
        let sig = term_key.sign("door key", &Self::signed(cid, day, KEM_XWING, &public));
        DoorKey {
            day,
            kem: KEM_XWING,
            public,
            sig,
        }
    }

    pub fn encode(&self, v: &mut Vec<u8>) {
        v.put(&kid(&self.public));
        v.put_u32(self.day);
        v.put_u16(self.kem);
        v.put(&self.public);
        v.put(&self.sig);
    }

    fn read(r: &mut Reader) -> Result<DoorKey> {
        let k: Kid = r.array()?;
        let d = DoorKey {
            day: r.u32()?,
            kem: r.u16()?,
            public: r.bytes(XWING_PK)?.to_vec(),
            sig: r.array()?,
        };
        if d.kem != KEM_XWING {
            return Err(Error::Value);
        }
        if kid(&d.public) != k {
            return Err(Error::Signer);
        }
        Ok(d)
    }

    pub fn verify(&self, term_key: &PublicKey, cid: &Cid) -> Result<()> {
        sig::verify(
            term_key,
            "door key",
            &Self::signed(cid, self.day, self.kem, &self.public),
            &self.sig,
        )
    }
}

/// the profile fields after the door keys
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub read_auth: [u8; 64],
    pub member_count: u32,
    pub pow_alone: u8,
    pub pow_with_token: u8,
    pub door_rate: u16,
    pub min_protocol: u8,
    pub entitlement: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub cid: Cid,
    pub seq: u64,
    pub genesis: Entry,
    /// the owner steps, rotations and transfers, each with an empty trailer (4.3)
    pub rotations: Vec<Entry>,
    pub starts: Vec<Entry>,
    pub door_keys: [DoorKey; 3],
    pub profile: Profile,
    pub sig: Sig,
}

/// two significant digits, rounded down; exact below 100 (11.2)
pub fn round_count(n: u32) -> u32 {
    if n < 100 {
        return n;
    }
    let digits = n.ilog10() + 1;
    let step = 10u32.pow(digits - 2);
    n / step * step
}

impl Descriptor {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.put_u8(1);
        v.put(&self.cid);
        v.put_u64(self.seq);
        v.put(&self.genesis.encode());
        v.put_u8(self.rotations.len() as u8);
        // a transfer is carried without its pin: the descriptor's owner start or the step above pins it
        for r in &self.rotations {
            v.put(&r.encode());
        }
        v.put_u8(self.starts.len() as u8);
        for s in &self.starts {
            let w = s.encode();
            v.put_u16(w.len() as u16);
            v.put(&w);
        }
        for d in &self.door_keys {
            d.encode(&mut v);
        }
        let p = &self.profile;
        v.put(&p.read_auth);
        v.put_u32(p.member_count);
        v.put_u8(p.pow_alone);
        v.put_u8(p.pow_with_token);
        v.put_u16(p.door_rate);
        v.put_u8(p.min_protocol);
        v.put_u16(p.entitlement.len() as u16);
        v.put(&p.entitlement);
        v
    }

    fn term_key(&self) -> Result<PublicKey> {
        let last = self.starts.last().ok_or(Error::TermStart)?;
        Ok(TermStart::parse(&last.body)?.term_key)
    }

    /// signs with the term key of the current term and pads to the size class
    pub fn sign(&mut self, term_key: &Keypair) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&term_key.kid());
        let total = size_class(v.len() + 64).unwrap_or(v.len() + 64);
        v.resize(total - 64, 0);
        self.sig = term_key.sign("descriptor", &v);
        v.put(&self.sig);
        v
    }

    /// parses in order with every length checked, then checks every signature and chain rule
    pub fn parse(b: &[u8]) -> Result<Descriptor> {
        if b.len() > caps::DESCRIPTOR {
            return Err(Error::Cap);
        }
        if size_class(b.len()) != Some(b.len()) || b.len() < 64 {
            return Err(Error::Padding);
        }
        let mut r = Reader::new(&b[..b.len() - 64]);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let cid: Cid = r.array()?;
        let seq = r.u64()?;
        if seq == 0 {
            return Err(Error::Value);
        }
        let genesis = Entry::read(&mut Reader::new(r.bytes(GENESIS_WIRE)?))?;
        let g: Genesis = owner::check_genesis(&genesis)?;
        if g.cid() != cid {
            return Err(Error::Cid);
        }
        let rc = r.u8()? as usize;
        if rc > caps::OWNER_ROTATIONS as usize {
            return Err(Error::Cap);
        }
        let mut rotations = Vec::with_capacity(rc);
        // O(0) to O(rc), the id each count pins, and the void position of step k at index k
        let mut owner_keys: Vec<PublicKey> = alloc::vec![g.owner_key];
        let mut pins: Vec<Id> = alloc::vec![genesis.id()];
        let mut voids: Vec<Option<Pos>> = alloc::vec![None];
        let mut newest_transfer: Option<Transfer> = None;
        let mut commitment = g.chain_head;
        for k in 1..=rc {
            // self-delimited by the header's body length and an empty trailer
            let e = Entry::read(&mut r)?;
            if e.pos().rotations as usize != k {
                return Err(Error::Position);
            }
            if !e.trailer.is_empty() {
                return Err(Error::Trailer);
            }
            newest_transfer = None;
            match e.etype() {
                types::ROTATION => {
                    let rot: Rotation = owner::check_rotation(&e, &cid, &commitment, &pins[k - 1])?;
                    owner_keys.push(rot.owner_key);
                    commitment = rot.next;
                    voids.push(Some(rot.void_pos(k as u16)?));
                }
                types::TRANSFER => {
                    let t = owner::check_transfer(&e, &cid, &commitment, &pins[k - 1], &owner_keys[k - 1])?;
                    owner_keys.push(t.new_owner);
                    commitment = t.new_head;
                    voids.push(Some(t.void_pos()?));
                    newest_transfer = Some(t);
                }
                _ => return Err(Error::Value),
            }
            pins.push(e.id());
            rotations.push(e);
        }
        let sc = r.u8()? as usize;
        if sc == 0 || sc > caps::DESCRIPTOR_STARTS {
            return Err(Error::Cap);
        }
        let mut starts: Vec<Entry> = Vec::with_capacity(sc);
        let mut parsed: Vec<TermStart> = Vec::with_capacity(sc);
        let mut list: Vec<PublicKey> = Vec::new();
        let mut in_set: Vec<usize> = Vec::new();
        // the starts' rotation count r, at most the rotations carried (Amendment 16); rotation r+1, if
        // carried, voids what O_r signed from its void position (OW-3, Amendment 21)
        let mut count = 0usize;
        for i in 0..sc {
            let n = r.len_u16(caps::ENTRY_BODY + caps::ENTRY_TRAILER + crate::entry::OVERHEAD)?;
            let e = Entry::parse(r.bytes(n)?)?;
            if i == 0 {
                count = e.pos().rotations as usize;
            }
            if count > rc || e.pos().rotations as usize != count {
                return Err(Error::Position);
            }
            let owner_key = owner_keys[count];
            let void = voids.get(count + 1).copied().flatten();
            let voided = |e: &Entry| void.is_some_and(|v| e.pos() >= v);
            let ts = if i == 0 {
                let pinned = pins[count];
                let ok = |x: &Id| *x == pinned;
                let ctx = OwnerContext {
                    cid: &cid,
                    owner_key: &owner_key,
                    base_term: None,
                    pinned_ok: &ok,
                };
                let ts = term::check_owner_start(&e, &ctx)?;
                if voided(&e) {
                    return Err(Error::TermStart);
                }
                // a transfer newest: the owner start is its pin, at its count (4.3, 11.2)
                if let Some(t) = &newest_transfer {
                    owner::check_pin(t, &pins[rc], &cid, rc as u16, &e)?;
                }
                list = ts.owner.as_ref().map(|o| o.voters.clone()).unwrap_or_default();
                ts
            } else {
                let pe = &starts[i - 1];
                let pt = &parsed[i - 1];
                let parent = Parent {
                    cid: &cid,
                    rotations: pe.pos().rotations,
                    term: pe.pos().term,
                    term_key: &pt.term_key,
                    keeper_admin: &pt.keeper_admin,
                    list: &list,
                    in_set: &in_set,
                    owner_key: &owner_key,
                };
                let ts = term::check_quorum_start(&e, &parent)?;
                let owner_report = matches!(&e.trailer.trigger,
                    Some(Trigger::LostReport { signer, .. }) if *signer == kid(&owner_key));
                if owner_report && voided(&e) {
                    return Err(Error::TermStart);
                }
                ts
            };
            in_set = term::set_after(&list, &in_set, &ts);
            starts.push(e);
            parsed.push(ts);
        }
        let term_key = parsed.last().ok_or(Error::TermStart)?.term_key;
        let d0 = DoorKey::read(&mut r)?;
        let d1 = DoorKey::read(&mut r)?;
        let d2 = DoorKey::read(&mut r)?;
        if d0.day.checked_add(1) != Some(d1.day) || d1.day.checked_add(1) != Some(d2.day) {
            return Err(Error::Value);
        }
        for d in [&d0, &d1, &d2] {
            d.verify(&term_key, &cid)?;
        }
        let read_auth = r.array()?;
        let member_count = r.u32()?;
        if round_count(member_count) != member_count {
            return Err(Error::Value);
        }
        let pow_alone = r.u8()?;
        let pow_with_token = r.u8()?;
        let door_rate = r.u16()?;
        let min_protocol = r.u8()?;
        if min_protocol == 0 {
            return Err(Error::Value);
        }
        let en = r.len_u16(caps::ENTITLEMENT)?;
        let entitlement = r.bytes(en)?.to_vec();
        let signer: Kid = r.array()?;
        if signer != kid(&term_key) {
            return Err(Error::Signer);
        }
        // one descriptor, one encoding: the smallest size class that fits
        if size_class(r.offset() + 64) != Some(b.len()) {
            return Err(Error::Padding);
        }
        r.zeros(r.remaining())?;
        let mut sg = [0u8; 64];
        sg.copy_from_slice(&b[b.len() - 64..]);
        sig::verify(&term_key, "descriptor", &b[..b.len() - 64], &sg)?;
        Ok(Descriptor {
            cid,
            seq,
            genesis,
            rotations,
            starts,
            door_keys: [d0, d1, d2],
            profile: Profile {
                read_auth,
                member_count,
                pow_alone,
                pow_with_token,
                door_rate,
                min_protocol,
                entitlement,
            },
            sig: sg,
        })
    }

    /// (rotations carried, then the rotations and term of the current start, sequence): never a relay
    /// timestamp. A start at a newer count may sit at a lower term than one at an older count
    pub fn order_key(&self) -> (usize, u16, u32, u64) {
        let at = self.starts.last().map(|s| s.pos()).unwrap_or_default();
        (self.rotations.len(), at.rotations, at.term, self.seq)
    }

    /// a newer descriptor carries the held steps as a prefix: by entry id below the newest held one, the
    /// newest by revealed key and commitment if a rotation, by entry id if a transfer; a rotation and a
    /// transfer are never the same step
    pub fn is_newer_than(&self, held: &Descriptor) -> Result<()> {
        if self.cid != held.cid {
            return Err(Error::Cid);
        }
        let n = held.rotations.len();
        if self.rotations.len() < n {
            return Err(Error::NotNewer);
        }
        for i in 0..n {
            let (a, b) = (&self.rotations[i], &held.rotations[i]);
            let same = if i + 1 < n || b.etype() == types::TRANSFER {
                a.id() == b.id()
            } else {
                a.etype() == types::ROTATION && a.body[..96] == b.body[..96]
            };
            if !same {
                return Err(Error::NotNewer);
            }
        }
        if self.order_key() <= held.order_key() {
            return Err(Error::NotNewer);
        }
        Ok(())
    }

    pub fn current_term_key(&self) -> Result<PublicKey> {
        self.term_key()
    }

    /// the count where two descriptors' lines split with a transfer there: neither is newer, and the two
    /// steps are an owner dispute the reader holds as evidence (4.3, 11.2)
    pub fn owner_dispute(&self, other: &Descriptor) -> Option<u16> {
        if self.cid != other.cid {
            return None;
        }
        let (a, b) = self
            .rotations
            .iter()
            .zip(&other.rotations)
            .find(|(a, b)| a.id() != b.id())?;
        let transfer = a.etype() == types::TRANSFER || b.etype() == types::TRANSFER;
        transfer.then(|| a.pos().rotations)
    }

    /// the owner key a request signed by an owner key verifies under, by the position it was made at
    /// (RO-1, 10.5): O(r), r that position's count, at most the steps carried; none at or after the void
    /// position of step r+1 where it is carried (OW-3), as for the starts
    pub fn owner_key_at(&self, made_at: Pos) -> Result<PublicKey> {
        let r = made_at.rotations as usize;
        if r > self.rotations.len() {
            return Err(Error::Position);
        }
        if let Some(next) = self.rotations.get(r)
            && made_at >= step_void(next, r as u16 + 1)?
        {
            return Err(Error::Position);
        }
        match r {
            0 => Ok(Genesis::parse(&self.genesis.body)?.owner_key),
            _ => step_key(&self.rotations[r - 1]),
        }
    }

    /// an owner grant in a join packet's state (10.5): signed by the owner key of the count it was made at,
    /// and made before the void position of the next rotation carried
    pub fn check_owner_request(&self, req: &Request) -> Result<()> {
        if req.cid != self.cid {
            return Err(Error::Cid);
        }
        req.verify(&self.owner_key_at(req.made_at.pos)?)
    }
}

/// O(k) of a carried step: the key a rotation reveals, the new owner key a transfer names
fn step_key(e: &Entry) -> Result<PublicKey> {
    match e.etype() {
        types::TRANSFER => Ok(Transfer::parse(&e.body)?.new_owner),
        _ => Ok(Rotation::parse(&e.body)?.owner_key),
    }
}

/// the void position of carried step k
fn step_void(e: &Entry, k: u16) -> Result<Pos> {
    match e.etype() {
        types::TRANSFER => Transfer::parse(&e.body)?.void_pos(),
        _ => Rotation::parse(&e.body)?.void_pos(k),
    }
}
