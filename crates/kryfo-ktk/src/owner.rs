//! community identity and the owner chain (4): genesis, the pinned chain with the post-quantum
//! reserve, rotation k.

use crate::caps;
use crate::codec::{Put, Reader};
use crate::entry::{self, Entry, Prefix, Trailer, types};
use crate::error::{Error, Result};
use crate::label::{hkdf, hl, kid};
use crate::sig::{self, Keypair, PublicKey};
use crate::types::{Cid, Head, Id, Pos};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const GENESIS_BODY_LEN: usize = 115;
pub const ROTATION_BODY_LEN: usize = 140;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CommunityType {
    PrivateTree = 1,
    Public = 2,
    Official = 3,
}

/// clock periods a history-off community may use (4.1)
pub const PERIODS: [u16; 3] = [300, 900, 3600];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub owner_key: PublicKey,
    pub chain_head: [u8; 32],
    pub salt: [u8; 16],
    pub community_type: CommunityType,
    pub history_on: bool,
    /// clock period P in seconds; zero with history on
    pub period: u16,
}

impl Genesis {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(GENESIS_BODY_LEN);
        v.put(&self.owner_key);
        v.put(&self.chain_head);
        v.put(&self.salt);
        v.put_u8(self.community_type as u8);
        v.put_u8(1);
        v.put_u8(self.history_on as u8);
        v.put_u16(self.period);
        v.put(&[0u8; 30]);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let owner_key = r.array()?;
        let chain_head: [u8; 32] = r.array()?;
        let salt = r.array()?;
        let community_type = match r.u8()? {
            1 => CommunityType::PrivateTree,
            2 => CommunityType::Public,
            3 => CommunityType::Official,
            _ => return Err(Error::Value),
        };
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let history_on = r.bool()?;
        let period = r.u16()?;
        r.zeros(30)?;
        r.finish()?;
        sig::check_key(&owner_key)?;
        if chain_head == [0u8; 32] {
            return Err(Error::Commitment);
        }
        let period_ok = if history_on {
            period == 0
        } else {
            PERIODS.contains(&period)
        };
        if !period_ok {
            return Err(Error::Period);
        }
        Ok(Genesis {
            owner_key,
            chain_head,
            salt,
            community_type,
            history_on,
            period,
        })
    }

    /// cid = H(LBL("genesis") || genesis body)
    pub fn cid(&self) -> Cid {
        hl("genesis", &[&self.encode()])
    }

    /// the time a term start is stamped with: the signer's clock, moved forward to the start of the
    /// base's period where the clock is behind it, so the period never drops across a start (5.6). the new
    /// keeper stamps its later entries in the term the same way, with the start's period
    pub fn start_time(&self, clock: u64, base_period: u32) -> u64 {
        if self.history_on || self.period == 0 {
            return clock;
        }
        clock.max(self.period as u64 * base_period as u64)
    }

    /// the clock period of a time: floor(t / P) with history off, 0 with history on
    pub fn period_of(&self, time: u64) -> u32 {
        if self.history_on || self.period == 0 {
            0
        } else {
            (time / self.period as u64) as u32
        }
    }

    fn prefix(&self) -> Prefix {
        Prefix {
            etype: types::GENESIS,
            flags: 0,
            cid: [0u8; 32],
            pos: Pos::default(),
            prev: [0u8; 32],
            time: 0,
            epoch: [0u8; 32],
            period: 0,
            signer: kid(&self.owner_key),
        }
    }
}

/// builds the genesis entry; its header is fixed, so one body gives one entry id
pub fn build_genesis(g: &Genesis, owner: &Keypair) -> Entry {
    entry::build(g.prefix(), g.encode(), owner, Trailer::default())
}

/// checks a genesis entry on its own and returns the parsed body
pub fn check_genesis(e: &Entry) -> Result<Genesis> {
    if e.etype() != types::GENESIS {
        return Err(Error::Value);
    }
    let g = Genesis::parse(&e.body)?;
    if e.header.prefix != g.prefix() {
        return Err(Error::Position);
    }
    if !e.trailer.is_empty() {
        return Err(Error::Trailer);
    }
    e.verify_sig(&g.owner_key)?;
    Ok(g)
}

/// s_k, the RFC 8032 seed of O_k (OW-1)
pub fn owner_seed(chain_seed: &[u8; 32], g_salt: &[u8; 16], o0: &PublicKey, k: u32) -> Zeroizing<[u8; 32]> {
    let mut salt = Vec::with_capacity(48);
    salt.put(g_salt);
    salt.put(o0);
    Zeroizing::new(hkdf(chain_seed, &salt, "owner key", &[&k.to_be_bytes()]))
}

/// q_k, the ML-DSA-65 key generation seed of rotation k
pub fn pq_seed(s_k: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hkdf(s_k, &[], "owner pq key", &[]))
}

/// r_k = H(LBL("owner pq") || pk_k), pk_k the 1,952 B ML-DSA-65 public key
pub fn pq_hash(pk: &[u8]) -> [u8; 32] {
    hl("owner pq", &[pk])
}

/// an ml-dsa-65 public key (FIPS 204, table 2)
pub const PQ_PUBLIC_LEN: usize = 1952;

/// pk_k = ML-DSA-65.KeyGen_internal(q_k) (FIPS 204 alg. 6), the public half only; the signing key is
/// dropped (and zeroed) here
#[cfg(feature = "owner-pq")]
pub fn pq_public(q: &[u8; 32]) -> [u8; PQ_PUBLIC_LEN] {
    use ml_dsa::{Keypair as _, MlDsa65, Seed, SigningKey};
    use zeroize::Zeroize;
    let mut xi = Seed::from(*q);
    let sk = SigningKey::<MlDsa65>::from_seed(&xi);
    xi.zeroize();
    let mut pk = [0u8; PQ_PUBLIC_LEN];
    pk.copy_from_slice(&sk.verifying_key().encode());
    pk
}

/// pk_1 to pk_64 of the chain from S (4.2): q_k from s_k as pq_seed, s_k as owner_seed
#[cfg(feature = "owner-pq")]
pub fn pq_publics(chain_seed: &[u8; 32], g_salt: &[u8; 16], o0: &PublicKey) -> Vec<[u8; PQ_PUBLIC_LEN]> {
    (1..=u32::from(caps::OWNER_ROTATIONS))
        .map(|k| pq_public(&pq_seed(&owner_seed(chain_seed, g_salt, o0, k))))
        .collect()
}

/// c_k = H(LBL("owner chain") || O_k || r_k || c_k+1)
pub fn chain_link(o_k: &PublicKey, r_k: &[u8; 32], next: &[u8; 32]) -> [u8; 32] {
    hl("owner chain", &[o_k, r_k, next])
}

/// c_1 to c_65 from O_1..O_64 and r_1..r_64; index 0 is c_1, index 64 is c_65 = zero
pub fn chain_heads(keys: &[PublicKey; 64], pq: &[[u8; 32]; 64]) -> Vec<[u8; 32]> {
    let mut c = alloc::vec![[0u8; 32]; 65];
    for k in (0..64).rev() {
        c[k] = chain_link(&keys[k], &pq[k], &c[k + 1]);
    }
    c
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub owner_key: PublicKey,
    pub pq: [u8; 32],
    pub next: [u8; 32],
    /// with rotation count k-1: objects signed by O_k-1 at or after (k-1, term, seq) are void (OW-3)
    pub void_term: u32,
    pub void_seq: u64,
    pub predecessor: Id,
}

impl Rotation {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ROTATION_BODY_LEN);
        v.put(&self.owner_key);
        v.put(&self.pq);
        v.put(&self.next);
        v.put_u32(self.void_term);
        v.put_u64(self.void_seq);
        v.put(&self.predecessor);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let rot = Rotation {
            owner_key: r.array()?,
            pq: r.array()?,
            next: r.array()?,
            void_term: r.u32()?,
            void_seq: r.u64()?,
            predecessor: r.array()?,
        };
        r.finish()?;
        sig::check_key(&rot.owner_key)?;
        Ok(rot)
    }

    pub fn commitment(&self) -> [u8; 32] {
        chain_link(&self.owner_key, &self.pq, &self.next)
    }

    /// the position from which objects signed by the key before it are void; rotation k is 1 or more
    pub fn void_pos(&self, k: u16) -> Result<Pos> {
        let before = k.checked_sub(1).ok_or(Error::Position)?;
        Ok(Pos::new(before, self.void_term, self.void_seq))
    }
}

/// builds rotation k, signed by O_k from its seed s_k
pub fn build_rotation(cid: &Cid, k: u16, rot: &Rotation, time: u64, s_k: &[u8; 32]) -> Entry {
    let kp = Keypair::from_seed(s_k);
    let prefix = Prefix {
        etype: types::ROTATION,
        flags: 0,
        cid: *cid,
        pos: Pos::new(k, 0, 0),
        prev: rot.predecessor,
        time,
        epoch: [0u8; 32],
        period: 0,
        signer: kid(&rot.owner_key),
    };
    entry::build(prefix, rot.encode(), &kp, Trailer::default())
}

/// checks rotation k against the commitment c_k it must open and the id of the version before it
pub fn check_rotation(e: &Entry, cid: &Cid, commitment: &[u8; 32], predecessor: &Id) -> Result<Rotation> {
    let p = &e.header.prefix;
    if p.etype != types::ROTATION || p.flags != 0 {
        return Err(Error::Value);
    }
    let k = p.pos.rotations;
    if k == 0 || k > caps::OWNER_ROTATIONS || p.pos.term != 0 || p.pos.seq != 0 {
        return Err(Error::Position);
    }
    if p.cid != *cid {
        return Err(Error::Cid);
    }
    if p.epoch != [0u8; 32] || p.period != 0 {
        return Err(Error::Epoch);
    }
    let rot = Rotation::parse(&e.body)?;
    if p.prev != rot.predecessor || rot.predecessor != *predecessor {
        return Err(Error::Predecessor);
    }
    // c_65 is zero, so the commitment fixes a zero next for O_64 of a chain; after a transfer the count stops at
    // 64 before the new chain's last key, whose next is not zero (4.3)
    if rot.commitment() != *commitment {
        return Err(Error::Commitment);
    }
    if !e.trailer.is_empty() {
        return Err(Error::Trailer);
    }
    e.verify_sig(&rot.owner_key)?;
    Ok(rot)
}

pub const TRANSFER_BODY_LEN: usize = 254;

/// an owner transfer at count n (4.3): reveals O_n of the chain in force, names the new owner's key, chain head
/// and salt, and the head the hand-over rests on
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// O_n, the owner key of no count
    pub revealed: PublicKey,
    pub pq: [u8; 32],
    /// the old chain's next commitment, used only to check c_n
    pub next: [u8; 32],
    /// the entry the pin rests on, at count n-1; O(n-1) objects after it are void
    pub base: Head,
    pub predecessor: Id,
    pub new_owner: PublicKey,
    pub new_head: [u8; 32],
    pub new_salt: [u8; 16],
}

impl Transfer {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(TRANSFER_BODY_LEN);
        v.put(&self.revealed);
        v.put(&self.pq);
        v.put(&self.next);
        self.base.put(&mut v);
        v.put(&self.predecessor);
        v.put(&self.new_owner);
        v.put(&self.new_head);
        v.put(&self.new_salt);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let t = Transfer {
            revealed: r.array()?,
            pq: r.array()?,
            next: r.array()?,
            base: Head::read(&mut r)?,
            predecessor: r.array()?,
            new_owner: r.array()?,
            new_head: r.array()?,
            new_salt: r.array()?,
        };
        r.finish()?;
        sig::check_key(&t.revealed)?;
        sig::check_key(&t.new_owner)?;
        // a base at the last seq would leave the step without a void position
        if t.base.pos.seq == u64::MAX {
            return Err(Error::Position);
        }
        if t.next == [0u8; 32] || t.new_head == [0u8; 32] {
            return Err(Error::Commitment);
        }
        if t.new_owner == t.revealed {
            return Err(Error::Value);
        }
        Ok(t)
    }

    pub fn commitment(&self) -> [u8; 32] {
        chain_link(&self.revealed, &self.pq, &self.next)
    }

    /// one past the base head: what O(n-1) signs from there on is void (OW-3)
    pub fn void_pos(&self) -> Result<Pos> {
        let p = self.base.pos;
        Ok(Pos::new(
            p.rotations,
            p.term,
            p.seq.checked_add(1).ok_or(Error::Position)?,
        ))
    }

    fn prefix(&self, cid: &Cid, n: u16, time: u64) -> Prefix {
        Prefix {
            etype: types::TRANSFER,
            flags: 0,
            cid: *cid,
            pos: Pos::new(n, 0, 0),
            prev: self.predecessor,
            time,
            epoch: [0u8; 32],
            period: 0,
            signer: kid(&self.revealed),
        }
    }

    /// the entry id of the unsigned transfer, which the new owner's pin names before the transfer is signed
    pub fn entry_id(&self, cid: &Cid, n: u16, time: u64) -> Id {
        let body = self.encode();
        entry::entry_id(
            &entry::Header::for_body(self.prefix(cid, n, time), &body).encode(),
            &body,
        )
    }
}

/// signs transfer n with O_n from its seed s_n and carries the pin, checked first, in tag 4
pub fn build_transfer(
    cid: &Cid,
    n: u16,
    t: &Transfer,
    time: u64,
    s_n: &[u8; 32],
    pin: Entry,
) -> Result<Entry> {
    check_pin(t, &t.entry_id(cid, n, time), cid, n, &pin)?;
    let kp = Keypair::from_seed(s_n);
    if kp.public() != t.revealed {
        return Err(Error::Signer);
    }
    let trailer = Trailer {
        pin: Some(alloc::boxed::Box::new(pin)),
        ..Default::default()
    };
    Ok(entry::build(t.prefix(cid, n, time), t.encode(), &kp, trailer))
}

/// the pin of a transfer: an owner start at its count under the new owner key, naming the transfer and resting on
/// its base head, term above the base's; a later void of the start does not unpin it
pub fn check_pin(t: &Transfer, tid: &Id, cid: &Cid, n: u16, pin: &Entry) -> Result<crate::term::TermStart> {
    let p = &pin.header.prefix;
    if p.pos.rotations != n || p.prev != t.base.id {
        return Err(Error::TermStart);
    }
    let named = |x: &Id| x == tid;
    let ctx = crate::term::OwnerContext {
        cid,
        owner_key: &t.new_owner,
        base_term: Some(t.base.pos.term),
        pinned_ok: &named,
    };
    crate::term::check_owner_start(pin, &ctx)
}

/// checks a transfer on its own: structure, the base head at the count below, the signature under the key it
/// reveals, a trailer of the pin alone, and the pin where it is carried
pub fn check_transfer_alone(e: &Entry, cid: &Cid) -> Result<Transfer> {
    let p = &e.header.prefix;
    if p.etype != types::TRANSFER || p.flags != 0 {
        return Err(Error::Value);
    }
    let n = p.pos.rotations;
    if n == 0 || n >= caps::OWNER_ROTATIONS || p.pos.term != 0 || p.pos.seq != 0 {
        return Err(Error::Position);
    }
    if p.cid != *cid {
        return Err(Error::Cid);
    }
    if p.epoch != [0u8; 32] || p.period != 0 {
        return Err(Error::Epoch);
    }
    let t = Transfer::parse(&e.body)?;
    // the base is at the count below; at term 0 only the genesis, so a transfer above count 1 never rests on a
    // rotation, which no start can rest on (4.3)
    let genesis = Pos::new(0, 0, 0);
    if t.base.pos.rotations != n - 1
        || (t.base.pos.term == 0 && (n > 1 || t.base.pos != genesis || t.base.id != t.predecessor))
    {
        return Err(Error::Position);
    }
    if p.prev != t.predecessor {
        return Err(Error::Predecessor);
    }
    let pin_only = Trailer {
        pin: e.trailer.pin.clone(),
        ..Default::default()
    };
    if e.trailer != pin_only {
        return Err(Error::Trailer);
    }
    e.verify_sig(&t.revealed)?;
    if let Some(pin) = &e.trailer.pin {
        check_pin(&t, &e.id(), cid, n, pin)?;
    }
    Ok(t)
}

/// checks transfer n on the step before it: the commitment in force, the predecessor id and O(n-1), which its
/// new owner key must differ from. A transfer on the control stream must carry its pin
/// (`check_transfer_pinned`), one in a descriptor must not
pub fn check_transfer(
    e: &Entry,
    cid: &Cid,
    commitment: &[u8; 32],
    predecessor: &Id,
    prev_owner: &PublicKey,
) -> Result<Transfer> {
    let t = check_transfer_alone(e, cid)?;
    if t.predecessor != *predecessor {
        return Err(Error::Predecessor);
    }
    if t.commitment() != *commitment {
        return Err(Error::Commitment);
    }
    if t.new_owner == *prev_owner {
        return Err(Error::Value);
    }
    Ok(t)
}

/// a transfer as the control stream carries it: with its pin (4.3, 5.2)
pub fn check_transfer_pinned(
    e: &Entry,
    cid: &Cid,
    commitment: &[u8; 32],
    predecessor: &Id,
    prev_owner: &PublicKey,
) -> Result<Transfer> {
    if e.trailer.pin.is_none() {
        return Err(Error::Trailer);
    }
    check_transfer(e, cid, commitment, predecessor, prev_owner)
}

/// the chain heads c_1 to c_65 of a seed: O_j from s_j, r_j as the caller made them with ML-DSA-65 from q_j
/// (`pq_seed`); for a successor the salt is the new salt and o0 the new owner key O'_0 (4.3)
pub fn seed_chain(seed: &[u8; 32], salt: &[u8; 16], o0: &PublicKey, pq: &[[u8; 32]; 64]) -> Vec<[u8; 32]> {
    let mut keys = [[0u8; 32]; 64];
    for (j, k) in keys.iter_mut().enumerate() {
        *k = Keypair::from_seed(&owner_seed(seed, salt, o0, j as u32 + 1)).public();
    }
    chain_heads(&keys, pq)
}

/// the recovery check of a successor's file: S' with the transfer's new salt and new owner key derives the new
/// chain head the transfer names
pub fn check_successor_file(seed: &[u8; 32], pq: &[[u8; 32]; 64], t: &Transfer) -> Result<()> {
    if seed_chain(seed, &t.new_salt, &t.new_owner, pq)[0] != t.new_head {
        return Err(Error::Commitment);
    }
    Ok(())
}
