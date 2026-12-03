//! small composite fields (1.4).

use crate::codec::{Put, Reader};
use crate::error::Result;
use alloc::vec::Vec;

pub type Id = [u8; 32];
pub type Kid = [u8; 8];
pub type Cid = [u8; 32];

/// a chain position, ordered by (rotations, term, seq) as numbers
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pos {
    pub rotations: u16,
    pub term: u32,
    pub seq: u64,
}

impl Pos {
    pub const LEN: usize = 14;

    pub fn new(rotations: u16, term: u32, seq: u64) -> Self {
        Pos { rotations, term, seq }
    }

    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Pos {
            rotations: r.u16()?,
            term: r.u32()?,
            seq: r.u64()?,
        })
    }

    pub fn put(&self, v: &mut Vec<u8>) {
        v.put_u16(self.rotations);
        v.put_u32(self.term);
        v.put_u64(self.seq);
    }

    pub fn bytes(&self) -> [u8; 14] {
        let mut v = Vec::with_capacity(14);
        self.put(&mut v);
        let mut a = [0u8; 14];
        a.copy_from_slice(&v);
        a
    }
}

/// pos then the entry id at that position (46 B)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Head {
    pub pos: Pos,
    pub id: Id,
}

impl Head {
    pub const LEN: usize = 46;

    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Head {
            pos: Pos::read(r)?,
            id: r.array()?,
        })
    }

    pub fn put(&self, v: &mut Vec<u8>) {
        self.pos.put(v);
        v.put(&self.id);
    }
}

/// epoch reference: epoch id, then the period (36 B)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Er {
    pub epoch: Id,
    pub period: u32,
}

impl Er {
    pub const LEN: usize = 36;

    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Er {
            epoch: r.array()?,
            period: r.u32()?,
        })
    }

    pub fn put(&self, v: &mut Vec<u8>) {
        v.put(&self.epoch);
        v.put_u32(self.period);
    }
}

/// role codes (1.4); the owner is not a role
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Role {
    Member = 1,
    Poster = 2,
    Moderator = 3,
    Admin = 4,
    KeeperAdmin = 5,
}

impl Role {
    pub fn from_u8(x: u8) -> Option<Role> {
        Some(match x {
            1 => Role::Member,
            2 => Role::Poster,
            3 => Role::Moderator,
            4 => Role::Admin,
            5 => Role::KeeperAdmin,
            _ => return None,
        })
    }
}
