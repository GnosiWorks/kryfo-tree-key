//! the rekey header, entry type 0x0A (8.1).

use crate::codec::{Put, Reader};
use crate::epoch::LINK_LEN;
use crate::error::{Error, Result};
use crate::tree::MAX_DEPTH;
use crate::types::Id;
use alloc::vec::Vec;

pub const KIND_PATH: u8 = 1;
pub const KIND_REPAIR: u8 = 2;
pub const KIND_REBUILD: u8 = 3;
pub const KIND_GROW: u8 = 4;

pub const LEN_HISTORY_OFF: usize = 109;
pub const LEN_HISTORY_ON: usize = LEN_HISTORY_OFF + LINK_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyHeader {
    pub salt: [u8; 16],
    pub kind: u8,
    pub display_epoch: u32,
    pub depth: u8,
    pub wrap_count: u32,
    pub part_count: u16,
    pub parts_root: Id,
    /// profile: from the read-auth seed
    pub read_auth: [u8; 32],
    pub kcv: [u8; 16],
    pub history_link: Option<[u8; LINK_LEN]>,
}

impl RekeyHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(LEN_HISTORY_ON);
        v.put(&self.salt);
        v.put_u8(self.kind);
        v.put_u32(self.display_epoch);
        v.put_u8(self.depth);
        v.put_u32(self.wrap_count);
        v.put_u16(self.part_count);
        v.put(&self.parts_root);
        v.put(&self.read_auth);
        v.put(&self.kcv);
        match &self.history_link {
            Some(l) => {
                v.put_u8(LINK_LEN as u8);
                v.put(l);
            }
            None => v.put_u8(0),
        }
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() > LEN_HISTORY_ON {
            return Err(Error::Trailing);
        }
        let mut r = Reader::new(b);
        let salt = r.array()?;
        let kind = r.u8()?;
        if !(KIND_PATH..=KIND_GROW).contains(&kind) {
            return Err(Error::Value);
        }
        let display_epoch = r.u32()?;
        let depth = r.u8()?;
        if depth == 0 || depth > MAX_DEPTH {
            return Err(Error::Value);
        }
        let wrap_count = r.u32()?;
        let part_count = r.u16()?;
        // a repair's voided epoch link parts hold no wraps, so only the other kinds tie the two counts
        if kind != KIND_REPAIR
            && ((wrap_count == 0) != (part_count == 0) || u32::from(part_count) > wrap_count)
        {
            return Err(Error::Value);
        }
        if kind == KIND_GROW && (wrap_count != 2 || part_count != 1) {
            return Err(Error::Value);
        }
        // a repair wraps for at least one member, in parts of one wrap or more, beside at most one type 7 part
        if kind == KIND_REPAIR
            && (wrap_count == 0 || part_count == 0 || u32::from(part_count) > wrap_count.saturating_add(1))
        {
            return Err(Error::Value);
        }
        let parts_root = r.array()?;
        let read_auth = r.array()?;
        let kcv = r.array()?;
        let history_link = match r.u8()? {
            0 => None,
            n if usize::from(n) == LINK_LEN => Some(r.array()?),
            _ => return Err(Error::Value),
        };
        r.finish()?;
        Ok(RekeyHeader {
            salt,
            kind,
            display_epoch,
            depth,
            wrap_count,
            part_count,
            parts_root,
            read_auth,
            kcv,
            history_link,
        })
    }
}
