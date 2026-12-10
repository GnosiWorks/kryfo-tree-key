//! admin channel card (7.1a, kryfo profile): a device's channel key and its signal card, bound to the role key
//! the roles log names, for one community. seat 1, the admin seat, is the only seat: its grant (7.1 action 1)
//! carries the card hash. moderators sit on no channel (amendment 38): seat 2 is refused like any other.

use crate::codec::{Put, Reader};
use crate::error::{Error, Result};
use crate::label::hl;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::Cid;
use alloc::vec::Vec;

/// the signature and hash label
pub const LABEL: &str = "admin channel card";
/// the signal card inside a card, at most (2.4)
pub const BUNDLE_MOST: usize = 8_192;
/// the fields before the bundle
pub const HEAD: usize = 108;

/// an admin seat: the grant carries this card's hash. the only seat
pub const SEAT_ADMIN: u8 = 1;

/// p = 2^255 - 19, little endian
const P: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// the canonical u of small order (2.3): 0, 1, p - 1 and the two of order 8
const SMALL: [[u8; 32]; 5] = [
    [0; 32],
    {
        let mut u = [0u8; 32];
        u[0] = 1;
        u
    },
    {
        let mut u = P;
        u[0] = 0xec;
        u
    },
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda,
        0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04,
        0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
    ],
];

/// an x25519 channel key: bit 255 clear, u below p, not of small order. refuses the 14 encodings of 2.3 and
/// every other non-canonical one
pub fn check_channel_key(k: &[u8; 32]) -> Result<()> {
    if k[31] & 0x80 != 0 {
        return Err(Error::KeyAtIssue);
    }
    // little endian compare with p, top byte first
    let below_p = k
        .iter()
        .rev()
        .zip(P.iter().rev())
        .find(|(a, b)| a != b)
        .is_some_and(|(a, b)| a < b);
    if !below_p || SMALL.contains(k) {
        return Err(Error::KeyAtIssue);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub seat: u8,
    pub cid: Cid,
    /// the ed25519 key the roles log names (for an admin seat, the grant's target)
    pub role_key: PublicKey,
    /// x25519: the device's signal identity and wrap key for this community
    pub channel_key: [u8; 32],
    pub made: u64,
    /// the device's signal card, opaque here
    pub bundle: Vec<u8>,
    pub sig: Sig,
}

impl Card {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEAD + self.bundle.len());
        v.put_u8(1);
        v.put_u8(self.seat);
        v.put(&self.cid);
        v.put(&self.role_key);
        v.put(&self.channel_key);
        v.put_u64(self.made);
        v.put_u16(self.bundle.len() as u16);
        v.put(&self.bundle);
        v
    }

    /// a card signed by the role key; refuses what parse would refuse
    pub fn sign(
        role: &Keypair,
        seat: u8,
        cid: Cid,
        channel_key: [u8; 32],
        made: u64,
        bundle: &[u8],
    ) -> Result<Card> {
        if seat != SEAT_ADMIN {
            return Err(Error::Value);
        }
        if bundle.len() > BUNDLE_MOST {
            return Err(Error::Cap);
        }
        if bundle.is_empty() {
            return Err(Error::Value);
        }
        check_channel_key(&channel_key)?;
        let mut c = Card {
            seat,
            cid,
            role_key: role.public(),
            channel_key,
            made,
            bundle: bundle.to_vec(),
            sig: [0; 64],
        };
        c.sig = role.sign(LABEL, &c.fields());
        Ok(c)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    /// shape only: version, seat kind, bundle length and cap, nothing left over. keys and signature are check's
    pub fn parse(b: &[u8]) -> Result<Card> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let seat = r.u8()?;
        if seat != SEAT_ADMIN {
            return Err(Error::Value);
        }
        let cid = r.array()?;
        let role_key = r.array()?;
        let channel_key = r.array()?;
        let made = r.u64()?;
        let n = r.len_u16(BUNDLE_MOST)?;
        if n == 0 {
            return Err(Error::Value);
        }
        let bundle = r.bytes(n)?.to_vec();
        let sig = r.array()?;
        r.finish()?;
        Ok(Card {
            seat,
            cid,
            role_key,
            channel_key,
            made,
            bundle,
            sig,
        })
    }

    /// `H(LBL("admin channel card") || card)`: what an admin seat's grant carries
    pub fn hash(&self) -> [u8; 32] {
        hl(LABEL, &[&self.encode()])
    }

    /// the checks after parse, in this order: cid (12), the role key is the one given (16) and a key at issue
    /// (15), the channel key (15), the signature (14), then the grant: it carries this card's hash, never zero
    /// (21 otherwise)
    pub fn check(&self, cid: &Cid, role_key: &PublicKey, grant_hash: &[u8; 32]) -> Result<()> {
        if self.cid != *cid {
            return Err(Error::Cid);
        }
        if self.role_key != *role_key {
            return Err(Error::Signer);
        }
        sig::check_key(&self.role_key)?;
        check_channel_key(&self.channel_key)?;
        sig::verify(&self.role_key, LABEL, &self.fields(), &self.sig)?;
        if *grant_hash == [0u8; 32] || *grant_hash != self.hash() {
            return Err(Error::Commitment);
        }
        Ok(())
    }
}
