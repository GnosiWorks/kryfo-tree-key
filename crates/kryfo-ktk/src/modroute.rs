//! the moderator route (7.1a): a role without an admin seat sends its signed request (7.1) to the keeper as
//! door request type 3, sealed to the door key of the day like a join; the keeper answers applied or refused,
//! signed by the term key and sealed to the try's reply key, 2,048 B on the wire. which role may act, the
//! keeper's dedup by request id and the device's outbox row are the caller's.

use crate::adminlog::{LogRequest, TYPE_LOG};
use crate::codec::{Put, Reader};
use crate::door::{self, CONTENT_LEN, DoorContent, Gate, REQUEST_CAP, TOKEN_LEN};
use crate::error::{Error, Result};
use crate::label::{hl, kid};
use crate::request::Request;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Head, Id, Kid};
use crate::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN, SEED_LEN, TAG_LEN};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// door request type 3
pub const TYPE_MODERATOR: u8 = 3;
/// the plaintext without the request
pub const FIXED_LEN: usize = 1_284;
/// the smallest signed request the route carries (a one byte body)
pub const REQUEST_MIN: usize = 179;
/// what the door plaintext cap leaves for the request: a ban, lift or remove of 19
pub const REQUEST_MAX: usize = REQUEST_CAP - FIXED_LEN;
/// the moderator answer
pub const ANSWER_LEN: usize = 209;
/// enc and ciphertext of a sealed answer
pub const SEALED_LEN: usize = 2_048;
/// the answer and its zero padding inside the seal
const ANSWER_ROOM: usize = SEALED_LEN - ENC_LEN - TAG_LEN;

pub const APPLIED: u8 = 1;
pub const REFUSED: u8 = 2;
/// refused reasons: no permission, rank, nothing to act on, not valid, too old
pub const REASON_MAX: u8 = 5;

/// the first 16 B of H(LBL("reply") || cid || reply secret), the door answer's `r` tag (10.2)
pub fn reply_tag(cid: &Cid, secret: &[u8; 32]) -> [u8; 16] {
    let d = hl("reply", &[cid, secret]);
    let mut t = [0u8; 16];
    t.copy_from_slice(&d[..16]);
    t
}

/// the request room a gate leaves inside a 3,584 B door content
pub(crate) fn room(gate: &Gate) -> usize {
    let g = match gate {
        Gate::Work { .. } => 17,
        Gate::Token(_) => TOKEN_LEN,
    };
    CONTENT_LEN - 14 - g - ENC_LEN - TAG_LEN
}

/// door request type 3: one signed admin request, a reply key and secret made for this try
#[derive(Clone)]
pub struct ModRequest {
    pub cid: Cid,
    pub reply_secret: Zeroizing<[u8; 32]>,
    pub reply_key: [u8; PUBLIC_LEN],
    pub request: Request,
}

impl core::fmt::Debug for ModRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModRequest")
            .field("cid", &self.cid)
            .field("request", &self.request)
            .field("reply_secret", &"..")
            .finish_non_exhaustive()
    }
}

fn request_len(n: usize) -> Result<()> {
    if n > REQUEST_MAX {
        Err(Error::Cap)
    } else if n < REQUEST_MIN {
        Err(Error::Value)
    } else {
        Ok(())
    }
}

impl ModRequest {
    /// one try: the reply key from its seed; the request must name this cid and fit the route
    pub fn new(
        cid: Cid,
        reply_seed: &[u8; SEED_LEN],
        reply_secret: [u8; 32],
        request: Request,
    ) -> Result<Self> {
        if request.cid != cid {
            return Err(Error::Cid);
        }
        request_len(request.encode().len())?;
        Ok(ModRequest {
            cid,
            reply_secret: Zeroizing::new(reply_secret),
            reply_key: xwing::public_key(reply_seed)?,
            request,
        })
    }

    /// the plaintext without padding
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let q = self.request.encode();
        let mut v = Zeroizing::new(Vec::with_capacity(FIXED_LEN + q.len()));
        v.put_u8(1);
        v.put_u8(TYPE_MODERATOR);
        v.put(&self.cid);
        v.put(&*self.reply_secret);
        v.put(&self.reply_key);
        v.put_u16(q.len() as u16);
        v.put(&q);
        v
    }

    /// H(LBL("door request") || the plaintext without padding), as every door request (10.2)
    pub fn hash(&self) -> Id {
        door::request_hash(&self.encode())
    }

    pub fn reply_tag(&self) -> [u8; 16] {
        reply_tag(&self.cid, &self.reply_secret)
    }

    /// a plaintext without padding
    pub fn parse(b: &[u8]) -> Result<Self> {
        let (q, n) = Self::parse_padded(b)?;
        if n != b.len() {
            return Err(Error::Trailing);
        }
        Ok(q)
    }

    /// a plaintext followed by zero bytes; also returns its length without them. any type but 3 is Value
    pub fn parse_padded(b: &[u8]) -> Result<(Self, usize)> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        if r.u8()? != TYPE_MODERATOR {
            return Err(Error::Value);
        }
        let cid = r.array()?;
        let reply_secret = Zeroizing::new(r.array()?);
        let reply_key: [u8; PUBLIC_LEN] = r.array()?;
        xwing::check_public(&reply_key)?;
        let n = r.u16()? as usize;
        request_len(n)?;
        let raw = r.bytes(n)?;
        let request = Request::parse(raw)?;
        // one encoding: what was read is what is signed and hashed again
        if request.encode() != raw {
            return Err(Error::Value);
        }
        let used = r.offset();
        if r.bytes(r.remaining())?.iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        Ok((
            ModRequest {
                cid,
                reply_secret,
                reply_key,
                request,
            },
            used,
        ))
    }

    /// sealed to the door key of the day under the door info, zero-padded inside the seal to 3,584 B
    pub fn seal(
        &self,
        door_public: &[u8; PUBLIC_LEN],
        door_kid: Kid,
        day: u32,
        gate: Gate,
        rand: &[u8; RAND_LEN],
    ) -> Result<DoorContent> {
        let mut pt = self.encode();
        let n = room(&gate);
        if pt.len() > REQUEST_CAP.min(n) {
            return Err(Error::Cap);
        }
        pt.resize(n, 0);
        let (enc, ct) = xwing::seal(
            door_public,
            &xwing::door_info(&self.cid, &door_kid, day),
            &pt,
            rand,
        )?;
        Ok(DoorContent {
            door_kid,
            day,
            gate,
            enc,
            ct,
        })
    }

    /// the keeper's side: opens a door content with the door seed of its day; the plaintext and the request
    /// inside must name this cid. the actor's signature is checked by `check`, with the key its kid names
    pub fn open(content: &DoorContent, door_seed: &[u8; SEED_LEN], cid: &Cid) -> Result<Self> {
        let pt = xwing::open(
            door_seed,
            &content.enc,
            &xwing::door_info(cid, &content.door_kid, content.day),
            &content.ct,
        )?;
        let (q, _) = Self::parse_padded(&pt)?;
        q.check_cid(cid)?;
        Ok(q)
    }

    fn check_cid(&self, cid: &Cid) -> Result<()> {
        if &self.cid != cid || &self.request.cid != cid {
            return Err(Error::Cid);
        }
        Ok(())
    }

    /// the request is for this cid and signed by `actor`, the role key its signer kid names. a copy that
    /// fails here gets no answer
    pub fn check(&self, cid: &Cid, actor: &PublicKey) -> Result<()> {
        self.check_cid(cid)?;
        self.request.verify(actor)
    }
}

/// what a door content holds once opened: a join or rollover (10.2, 10.3), a moderator request or an admin
/// log page request
#[derive(Clone, Debug)]
pub enum DoorItem {
    Door(door::Request),
    Moderator(ModRequest),
    /// type 4, an admin log page request (7.1a point 10)
    Log(LogRequest),
}

/// the keeper opens every door event once and routes on the type: 1 and 2 as `DoorContent::open` reads
/// them (signatures checked), 3 as `ModRequest::open` (the actor's signature left to `check`), 4 as
/// `LogRequest::open` (the holder's signature left to `LogRequest::verify`)
pub fn open_door(content: &DoorContent, door_seed: &[u8; SEED_LEN], cid: &Cid) -> Result<DoorItem> {
    let pt = xwing::open(
        door_seed,
        &content.enc,
        &xwing::door_info(cid, &content.door_kid, content.day),
        &content.ct,
    )?;
    if pt.get(1) == Some(&TYPE_MODERATOR) {
        let (q, _) = ModRequest::parse_padded(&pt)?;
        q.check_cid(cid)?;
        return Ok(DoorItem::Moderator(q));
    }
    if pt.get(1) == Some(&TYPE_LOG) {
        let q = LogRequest::parse_padded(&pt)?;
        q.check_cid(cid)?;
        return Ok(DoorItem::Log(q));
    }
    let (q, _) = door::Request::parse_padded(&pt)?;
    if q.cid() != cid {
        return Err(Error::Cid);
    }
    q.verify()?;
    Ok(DoorItem::Door(q))
}

/// the moderator answer (7.1a), 209 B
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModAnswer {
    pub cid: Cid,
    pub request_hash: Id,
    pub request_id: [u8; 16],
    /// 1 applied, 2 refused
    pub verdict: u8,
    /// 0 with applied; 1 to 5 with refused
    pub reason: u8,
    /// applied: the head of the requests entry that carries it; refused: the keeper's head at the check
    pub head: Head,
    pub time: u64,
    pub signer: Kid,
    pub sig: Sig,
}

fn check_verdict(verdict: u8, reason: u8) -> Result<()> {
    match (verdict, reason) {
        (APPLIED, 0) => Ok(()),
        (REFUSED, 1..=REASON_MAX) => Ok(()),
        _ => Err(Error::Value),
    }
}

impl ModAnswer {
    fn fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ANSWER_LEN);
        v.put_u8(1);
        v.put(&self.cid);
        v.put(&self.request_hash);
        v.put(&self.request_id);
        v.put_u8(self.verdict);
        v.put_u8(self.reason);
        self.head.put(&mut v);
        v.put_u64(self.time);
        v.put(&self.signer);
        v
    }

    /// the keeper's answer to one copy: only for a request this cid's actor signed (no answer for bytes the
    /// actor did not sign), under the term key of the current term
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        term_key: &Keypair,
        cid: &Cid,
        q: &ModRequest,
        actor: &PublicKey,
        verdict: u8,
        reason: u8,
        head: Head,
        time: u64,
    ) -> Result<ModAnswer> {
        check_verdict(verdict, reason)?;
        q.check(cid, actor)?;
        let mut a = ModAnswer {
            cid: *cid,
            request_hash: q.hash(),
            request_id: q.request.id,
            verdict,
            reason,
            head,
            time,
            signer: term_key.kid(),
            sig: [0; 64],
        };
        a.sig = term_key.sign("moderator answer", &a.fields());
        Ok(a)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    pub fn parse(b: &[u8]) -> Result<ModAnswer> {
        let mut r = Reader::new(b);
        let a = Self::read(&mut r)?;
        r.finish()?;
        Ok(a)
    }

    fn read(r: &mut Reader) -> Result<ModAnswer> {
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let cid = r.array()?;
        let request_hash = r.array()?;
        let request_id = r.array()?;
        let verdict = r.u8()?;
        let reason = r.u8()?;
        check_verdict(verdict, reason)?;
        Ok(ModAnswer {
            cid,
            request_hash,
            request_id,
            verdict,
            reason,
            head: Head::read(r)?,
            time: r.u64()?,
            signer: r.array()?,
            sig: r.array()?,
        })
    }

    /// the signer kid names this term key and its signature verifies
    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        if kid(term_key) != self.signer {
            return Err(Error::Signer);
        }
        sig::verify(term_key, "moderator answer", &self.fields(), &self.sig)
    }

    /// sealed to the try's reply key under the join packet info (10.5), zero-padded inside the seal so that
    /// enc and ciphertext fill 2,048 B; enc, then the ciphertext
    pub fn seal(&self, q: &ModRequest, rand: &[u8; RAND_LEN]) -> Result<Vec<u8>> {
        if self.request_hash != q.hash() || self.cid != q.cid {
            return Err(Error::Value);
        }
        let mut pt = Zeroizing::new(self.encode());
        pt.resize(ANSWER_ROOM, 0);
        let (enc, ct) = xwing::seal(
            &q.reply_key,
            &xwing::join_packet_info(&self.cid, &self.request_hash),
            &pt,
            rand,
        )?;
        let mut v = Vec::with_capacity(SEALED_LEN);
        v.put(&enc);
        v.put(&ct);
        Ok(v)
    }

    /// the moderator's side: opens with the try's reply seed, and the answer must be for this copy and its
    /// request, signed by `term_key` (the term key of a start it holds at the head's rotations and term)
    pub fn open(
        reply_seed: &[u8; SEED_LEN],
        q: &ModRequest,
        sealed: &[u8],
        term_key: &PublicKey,
    ) -> Result<ModAnswer> {
        if sealed.len() != SEALED_LEN {
            return Err(Error::Padding);
        }
        let enc: [u8; ENC_LEN] = sealed[..ENC_LEN].try_into().map_err(|_| Error::Padding)?;
        let h = q.hash();
        let pt = xwing::open(
            reply_seed,
            &enc,
            &xwing::join_packet_info(&q.cid, &h),
            &sealed[ENC_LEN..],
        )?;
        let mut r = Reader::new(&pt);
        let a = Self::read(&mut r)?;
        if r.bytes(r.remaining())?.iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        if a.cid != q.cid {
            return Err(Error::Cid);
        }
        if a.request_hash != h || a.request_id != q.request.id {
            return Err(Error::Value);
        }
        a.verify(term_key)?;
        Ok(a)
    }
}
