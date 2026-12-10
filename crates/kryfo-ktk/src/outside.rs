//! outside objects signed by the owner key O(r) (11.4, Kryfo profile): Discover listings and withdraws. each
//! opens with the cid (32) and the count r (u16) whose key signs it; the count rule is the verifier's.

use crate::caps;
use crate::error::{Error, Result};
use crate::sig::{self, Keypair, PublicKey, Sig};

pub const LISTING: &str = "discover listing";
pub const WITHDRAW: &str = "discover withdraw";
/// cid (32) and the count r (u16, big endian) at the start of every outside object
pub const HEAD: usize = 34;

/// the label of a code: 1 listing, 2 withdraw; any other code, chain labels included, is refused
pub fn label(code: u8) -> Result<&'static str> {
    match code {
        1 => Ok(LISTING),
        2 => Ok(WITHDRAW),
        _ => Err(Error::Value),
    }
}

/// at most the cap before the signature, and long enough to hold the head
fn fits(msg: &[u8]) -> Result<()> {
    if msg.len() > caps::OUTSIDE_OBJECT {
        return Err(Error::Cap);
    }
    if msg.len() < HEAD {
        return Err(Error::Truncated);
    }
    Ok(())
}

/// `Sign(O(r), label, msg)` under the label of `code`
pub fn sign(owner: &Keypair, code: u8, msg: &[u8]) -> Result<Sig> {
    let name = label(code)?;
    fits(msg)?;
    Ok(owner.sign(name, msg))
}

/// the check of `sign` under SIG-1; which key is O(r) is the caller's (the descriptor's owner key, 11.4)
pub fn verify(owner_key: &PublicKey, code: u8, msg: &[u8], sg: &Sig) -> Result<()> {
    let name = label(code)?;
    fits(msg)?;
    sig::verify(owner_key, name, msg, sg)
}
