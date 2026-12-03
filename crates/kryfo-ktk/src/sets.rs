//! roots of state sets (9.2): H(LBL("set root") || kind || count || RFC 6962 tree hash of the items).

use crate::label::{hl, mth};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SetKind {
    Roles = 1,
    Settings = 2,
    Bans = 3,
    Removed = 4,
    Timeouts = 5,
}

/// items are sorted by bytes first; a repeat is the caller's bug
pub fn set_root(kind: SetKind, items: &[&[u8]]) -> [u8; 32] {
    let mut v: Vec<&[u8]> = items.to_vec();
    v.sort();
    v.dedup();
    hl(
        "set root",
        &[&[kind as u8], &(v.len() as u32).to_be_bytes(), &mth(&v)],
    )
}
