//! the door (10.1), join request (10.2), rollover (10.3) and join packet (10.5) layouts with their
//! signatures. the proof of work, the token check, the single use of a key (JN-2), the join packet's
//! state items and the reply path are not here: the spec leaves them open or they are the caller's.

use crate::certificate::{self, Certificate};
use crate::codec::{Put, Reader, check_text, size_class};
use crate::epoch::tick_n;
use crate::error::{Error, Result};
use crate::fork::{OnChain, State};
use crate::label::hl;
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::tree::{History, KeeperTree, MAX_DEPTH, Rekey};
use crate::types::{Cid, Er, Head, Id, Kid};
use crate::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN, SEED_LEN, TAG_LEN};
use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// the whole door event content (10.1)
pub const CONTENT_LEN: usize = 3_584;
/// door request plaintext without padding (2.4)
pub const REQUEST_CAP: usize = 2_080;
pub const NOTE_CAP: usize = 256;
pub const JOIN_FIXED: usize = 1_580;
pub const ROLLOVER_LEN: usize = 1_704;
/// an RFC 9578 type 2 token
pub const TOKEN_LEN: usize = 354;
pub const PACKET_CAP: usize = 16_384;
pub const STATE_CAP: usize = 8_192;
pub const POST_KEYS_CAP: usize = 50;

const TYPE_JOIN: u8 = 1;
const TYPE_ROLLOVER: u8 = 2;

/// H(LBL("rollover") || RK), the commitment a join request or a rollover names
pub fn rollover_commitment(rk: &PublicKey) -> [u8; 32] {
    hl("rollover", &[rk])
}

/// H(LBL("door request") || the plaintext without padding)
/// the door's dedup by request hash, again after a void (FK-5, Amendment 43): a hash the door took before is
/// taken again only when the entry that applied it (the continuity entry of a rollover, the requests entry of
/// a join) is off the resolved chain. no applying entry stored yet, no state, an entry on the chain or not
/// proven off (a dispute, above the head): dropped. the row then stores the new applying entry in the same
/// transaction, so a replay of the same bytes is dropped again until that entry is voided in turn: one take
/// per void, and only a new term can void. the door checks run again on every take (rollover_check: a line
/// whose old rollover came back on the chain no longer holds old Mc live)
pub fn take_again(st: Option<&State>, applied: Option<Head>) -> Result<bool> {
    let (Some(st), Some(h)) = (st, applied) else {
        return Ok(false);
    };
    Ok(st.on_chain(h.pos, &h.id)? == OnChain::Off)
}

pub fn request_hash(plaintext: &[u8]) -> Id {
    hl("door request", &[plaintext])
}

#[derive(Clone)]
pub struct JoinRequest {
    pub cid: Cid,
    pub invite_token: [u8; 32],
    pub mc: PublicKey,
    pub rollover_commitment: [u8; 32],
    pub mention_commitment: [u8; 32],
    pub xwing_public: [u8; PUBLIC_LEN],
    pub reply_secret: Zeroizing<[u8; 32]>,
    pub name: [u8; 64],
    pub avatar_seed: [u8; 16],
    pub time: u64,
    pub nonce: [u8; 16],
    pub note: Vec<u8>,
    pub sig: Sig,
}

fn check_note(n: &[u8]) -> Result<()> {
    if n.len() > NOTE_CAP {
        return Err(Error::Cap);
    }
    // a length-prefixed note has no padding: no zero byte at all
    if n.contains(&0) {
        return Err(Error::Text);
    }
    check_text(n)
}

impl core::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("cid", &self.cid)
            .field("mc", &self.mc)
            .field("time", &self.time)
            .field("reply_secret", &"..")
            .finish_non_exhaustive()
    }
}

impl JoinRequest {
    fn fields(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(JOIN_FIXED + self.note.len()));
        v.put_u8(1);
        v.put_u8(TYPE_JOIN);
        v.put(&self.cid);
        v.put(&self.invite_token);
        v.put(&self.mc);
        v.put(&self.rollover_commitment);
        v.put(&self.mention_commitment);
        v.put(&self.xwing_public);
        v.put(&*self.reply_secret);
        v.put(&self.name);
        v.put(&self.avatar_seed);
        v.put_u64(self.time);
        v.put(&self.nonce);
        v.put_u16(self.note.len() as u16);
        v.put(&self.note);
        v
    }

    /// signs with the pseudonym key; mc is set from it
    pub fn sign(mut self, pseudonym: &Keypair) -> Result<JoinRequest> {
        check_note(&self.note)?;
        self.mc = pseudonym.public();
        self.sig = pseudonym.sign("join request", &self.fields());
        Ok(self)
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    fn read(r: &mut Reader) -> Result<JoinRequest> {
        let q = JoinRequest {
            cid: r.array()?,
            invite_token: r.array()?,
            mc: r.array()?,
            rollover_commitment: r.array()?,
            mention_commitment: r.array()?,
            xwing_public: r.array()?,
            reply_secret: Zeroizing::new(r.array()?),
            name: r.array()?,
            avatar_seed: r.array()?,
            time: r.u64()?,
            nonce: r.array()?,
            note: {
                let n = r.len_u16(NOTE_CAP)?;
                r.bytes(n)?.to_vec()
            },
            sig: r.array()?,
        };
        sig::check_key(&q.mc)?;
        xwing::check_public(&q.xwing_public)?;
        check_text(&q.name)?;
        check_note(&q.note)?;
        Ok(q)
    }

    /// the pseudonym's signature over bytes 0 to 1,515 + n
    pub fn verify(&self) -> Result<()> {
        sig::verify(&self.mc, "join request", &self.fields(), &self.sig)
    }
}

#[derive(Clone)]
pub struct Rollover {
    pub cid: Cid,
    pub old_mc: PublicKey,
    pub rk: PublicKey,
    pub new_mc: PublicKey,
    pub new_rollover_commitment: [u8; 32],
    pub new_mention_commitment: [u8; 32],
    pub xwing_public: [u8; PUBLIC_LEN],
    pub reply_secret: Zeroizing<[u8; 32]>,
    pub last_head: Head,
    pub time: u64,
    pub nonce: [u8; 16],
    /// old Mc, RK, Mc', in that order
    pub sigs: [Sig; 3],
}

impl core::fmt::Debug for Rollover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rollover")
            .field("cid", &self.cid)
            .field("old_mc", &self.old_mc)
            .field("new_mc", &self.new_mc)
            .field("time", &self.time)
            .field("reply_secret", &"..")
            .finish_non_exhaustive()
    }
}

impl Rollover {
    fn fields(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(ROLLOVER_LEN));
        v.put_u8(1);
        v.put_u8(TYPE_ROLLOVER);
        v.put(&self.cid);
        v.put(&self.old_mc);
        v.put(&self.rk);
        v.put(&self.new_mc);
        v.put(&self.new_rollover_commitment);
        v.put(&self.new_mention_commitment);
        v.put(&self.xwing_public);
        v.put(&*self.reply_secret);
        self.last_head.put(&mut v);
        v.put_u64(self.time);
        v.put(&self.nonce);
        v
    }

    /// signs with the three keys; the public keys are set from them
    pub fn sign(mut self, old: &Keypair, rk: &Keypair, new: &Keypair) -> Rollover {
        self.old_mc = old.public();
        self.rk = rk.public();
        self.new_mc = new.public();
        let f = self.fields();
        self.sigs = [old, rk, new].map(|k| k.sign("rollover", &f));
        self
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = self.fields();
        for s in &self.sigs {
            v.put(s);
        }
        v
    }

    fn read(r: &mut Reader) -> Result<Rollover> {
        let q = Rollover {
            cid: r.array()?,
            old_mc: r.array()?,
            rk: r.array()?,
            new_mc: r.array()?,
            new_rollover_commitment: r.array()?,
            new_mention_commitment: r.array()?,
            xwing_public: r.array()?,
            reply_secret: Zeroizing::new(r.array()?),
            last_head: Head::read(r)?,
            time: r.u64()?,
            nonce: r.array()?,
            sigs: [r.array()?, r.array()?, r.array()?],
        };
        for k in [&q.old_mc, &q.rk, &q.new_mc] {
            sig::check_key(k)?;
        }
        xwing::check_public(&q.xwing_public)?;
        Ok(q)
    }

    /// all three signatures over bytes 0 to 1,511. that RK matches old Mc's certificate and old Mc is live
    /// are the caller's checks (10.3)
    pub fn verify(&self) -> Result<()> {
        let f = self.fields();
        for (k, s) in [&self.old_mc, &self.rk, &self.new_mc].into_iter().zip(&self.sigs) {
            sig::verify(k, "rollover", &f, s)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub enum Request {
    Join(JoinRequest),
    Rollover(Rollover),
}

impl Request {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Request::Join(j) => j.encode(),
            Request::Rollover(r) => r.encode(),
        }
    }

    pub fn cid(&self) -> &Cid {
        match self {
            Request::Join(j) => &j.cid,
            Request::Rollover(r) => &r.cid,
        }
    }

    pub fn xwing_public(&self) -> &[u8; PUBLIC_LEN] {
        match self {
            Request::Join(j) => &j.xwing_public,
            Request::Rollover(r) => &r.xwing_public,
        }
    }

    /// a request without padding
    pub fn parse(b: &[u8]) -> Result<Request> {
        let (q, n) = Self::parse_padded(b)?;
        if n != b.len() {
            return Err(Error::Trailing);
        }
        Ok(q)
    }

    /// a request followed by zero bytes; also returns its length without them
    pub fn parse_padded(b: &[u8]) -> Result<(Request, usize)> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let q = match r.u8()? {
            TYPE_JOIN => Request::Join(JoinRequest::read(&mut r)?),
            TYPE_ROLLOVER => Request::Rollover(Rollover::read(&mut r)?),
            _ => return Err(Error::RefusedType),
        };
        let n = r.offset();
        if n > REQUEST_CAP {
            return Err(Error::Cap);
        }
        if r.bytes(r.remaining())?.iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        Ok((q, n))
    }

    pub fn verify(&self) -> Result<()> {
        match self {
            Request::Join(j) => j.verify(),
            Request::Rollover(r) => r.verify(),
        }
    }

    pub fn hash(&self) -> Id {
        request_hash(&self.encode())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// type 1: nonce and difficulty; the caller checks the work rule of 10.1
    Work { nonce: [u8; 16], difficulty: u8 },
    /// type 2: an RFC 9578 type 2 token, checked by the caller
    Token(Box<[u8; TOKEN_LEN]>),
}

impl Gate {
    fn len(&self) -> usize {
        match self {
            Gate::Work { .. } => 17,
            Gate::Token(_) => TOKEN_LEN,
        }
    }
}

/// the door event content (10.1), 3,584 B
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoorContent {
    pub door_kid: Kid,
    pub day: u32,
    pub gate: Gate,
    pub enc: [u8; ENC_LEN],
    pub ct: Vec<u8>,
}

/// the request room inside the seal for a gate: what the whole content leaves after the tag
fn room(gate: &Gate) -> usize {
    CONTENT_LEN - 14 - gate.len() - ENC_LEN - TAG_LEN
}

impl DoorContent {
    /// seals a request to the door key of the day, zero-padded inside the seal to 3,584 B in all
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        door_public: &[u8; PUBLIC_LEN],
        cid: &Cid,
        door_kid: Kid,
        day: u32,
        gate: Gate,
        request: &Request,
        rand: &[u8; RAND_LEN],
    ) -> Result<DoorContent> {
        if request.cid() != cid {
            return Err(Error::Cid);
        }
        let mut pt = request.encode();
        let n = room(&gate);
        if pt.len() > REQUEST_CAP.min(n) {
            return Err(Error::Cap);
        }
        pt.resize(n, 0);
        let (enc, ct) = xwing::seal(door_public, &xwing::door_info(cid, &door_kid, day), &pt, rand)?;
        Ok(DoorContent {
            door_kid,
            day,
            gate,
            enc,
            ct,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CONTENT_LEN);
        v.put_u8(1);
        v.put(&self.door_kid);
        v.put_u32(self.day);
        match &self.gate {
            Gate::Work { nonce, difficulty } => {
                v.put_u8(1);
                v.put(nonce);
                v.put_u8(*difficulty);
            }
            Gate::Token(t) => {
                v.put_u8(2);
                v.put(&**t);
            }
        }
        v.put(&self.enc);
        v.put(&self.ct);
        v
    }

    pub fn parse(b: &[u8]) -> Result<DoorContent> {
        if b.len() != CONTENT_LEN {
            return Err(if b.len() < CONTENT_LEN {
                Error::Truncated
            } else {
                Error::Trailing
            });
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let door_kid = r.array()?;
        let day = r.u32()?;
        let gate = match r.u8()? {
            1 => Gate::Work {
                nonce: r.array()?,
                difficulty: r.u8()?,
            },
            2 => Gate::Token(Box::new(r.array()?)),
            _ => return Err(Error::RefusedType),
        };
        let enc = r.array()?;
        let ct = r.bytes(r.remaining())?.to_vec();
        Ok(DoorContent {
            door_kid,
            day,
            gate,
            enc,
            ct,
        })
    }

    /// opens with the door key's seed; the request must name this cid and carry its signatures
    pub fn open(&self, door_seed: &[u8; SEED_LEN], cid: &Cid) -> Result<Request> {
        let pt = xwing::open(
            door_seed,
            &self.enc,
            &xwing::door_info(cid, &self.door_kid, self.day),
            &self.ct,
        )?;
        let (q, _) = Request::parse_padded(&pt)?;
        if q.cid() != cid {
            return Err(Error::Cid);
        }
        q.verify()?;
        Ok(q)
    }
}

/// enc and ciphertext of a join packet of n bytes: the smallest size class (8.7) that holds them
fn sealed_len(n: usize) -> Result<usize> {
    size_class(ENC_LEN + n + TAG_LEN).ok_or(Error::Cap)
}

/// one post key a history-off join packet carries
#[derive(Clone)]
pub struct PostKey {
    pub room: u8,
    pub post_id: [u8; 16],
    pub key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for PostKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PostKey")
            .field("room", &self.room)
            .field("post_id", &self.post_id)
            .field("key", &"..")
            .finish()
    }
}

/// the join packet plaintext (10.5). the state items are kept as bytes: checking them is 7.1's
#[derive(Clone)]
pub struct JoinPacket {
    pub cid: Cid,
    pub leaf: u32,
    pub er: Er,
    pub display_epoch: u32,
    pub depth: u8,
    /// leaf first, depth + 1 keys
    pub path: Zeroizing<Vec<[u8; 32]>>,
    pub certificate: Certificate,
    pub head: Head,
    pub read_auth_seed: Zeroizing<[u8; 32]>,
    pub mention_seed: Zeroizing<[u8; 32]>,
    pub request_hash: Id,
    pub state: Vec<Vec<u8>>,
    pub post_keys: Vec<PostKey>,
    pub sig: Sig,
}

/// the request's keys a certificate must name: its pseudonym and commitments, the new ones for a rollover
fn certificate_matches(c: &Certificate, request: &Request) -> bool {
    let want = match request {
        Request::Join(j) => (j.mc, j.mention_commitment, j.rollover_commitment),
        Request::Rollover(r) => (r.new_mc, r.new_mention_commitment, r.new_rollover_commitment),
    };
    (c.mc, c.mention_commitment, c.rollover_commitment) == want
}

/// what a keeper puts in a join packet besides what it takes from the tree
pub struct PacketInput<'a> {
    pub er: Er,
    pub display_epoch: u32,
    pub certificate: Certificate,
    pub head: Head,
    pub mention_seed: &'a [u8; 32],
    pub state: Vec<Vec<u8>>,
    /// history off only, at most 50
    pub post_keys: Vec<PostKey>,
}

impl JoinPacket {
    /// the keeper's side, unsigned: the member's path at the packet's period, the read-auth seed of the
    /// rekey in force, the request's hash. the rekey must be the tree's newest and the leaf a member; with
    /// history on the packet carries no post keys
    pub fn build(
        tree: &KeeperTree,
        rekey: &Rekey,
        leaf: u32,
        request: &Request,
        x: PacketInput,
    ) -> Result<JoinPacket> {
        let cid = *tree.cid();
        if request.cid() != &cid || x.certificate.cid != cid {
            return Err(Error::Cid);
        }
        if !certificate_matches(&x.certificate, request) {
            return Err(Error::Value);
        }
        if tree.history() == History::On && !x.post_keys.is_empty() {
            return Err(Error::Value);
        }
        let p = x.er.period;
        if p < rekey.period || rekey.depth != tree.depth() {
            return Err(Error::Value);
        }
        let path = tree.path_keys(leaf, p)?;
        if path[tree.depth() as usize] != *tick_n(&cid, &rekey.root, p - rekey.period)? {
            return Err(Error::Value);
        }
        let packet = JoinPacket {
            cid,
            leaf,
            er: x.er,
            display_epoch: x.display_epoch,
            depth: tree.depth(),
            path,
            certificate: x.certificate,
            head: x.head,
            read_auth_seed: rekey.read_auth_seed.clone(),
            mention_seed: Zeroizing::new(*x.mention_seed),
            request_hash: request.hash(),
            state: x.state,
            post_keys: x.post_keys,
            sig: [0; 64],
        };
        packet.fields()?;
        Ok(packet)
    }

    fn fields(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.depth == 0 || self.depth > MAX_DEPTH || self.path.len() != self.depth as usize + 1 {
            return Err(Error::Value);
        }
        if self.leaf >= 1 << self.depth {
            return Err(Error::Value);
        }
        if self.post_keys.len() > POST_KEYS_CAP || self.state.len() > u16::MAX as usize {
            return Err(Error::Cap);
        }
        let mut st = Vec::new();
        st.put_u16(self.state.len() as u16);
        for it in &self.state {
            if it.len() > crate::caps::REQUEST {
                return Err(Error::Cap);
            }
            st.put_u16(it.len() as u16);
            st.put(it);
        }
        if st.len() > STATE_CAP {
            return Err(Error::Cap);
        }
        let mut v = Zeroizing::new(Vec::new());
        v.put_u8(1);
        v.put(&self.cid);
        v.put_u32(self.leaf);
        self.er.put(&mut v);
        v.put_u32(self.display_epoch);
        v.put_u8(self.depth);
        for k in self.path.iter() {
            v.put(k);
        }
        v.put(&self.certificate.encode());
        self.head.put(&mut v);
        v.put(&*self.read_auth_seed);
        v.put(&*self.mention_seed);
        v.put(&self.request_hash);
        v.put_u32(st.len() as u32);
        v.put(&st);
        v.put_u16(self.post_keys.len() as u16);
        for p in &self.post_keys {
            v.put_u8(p.room);
            v.put(&p.post_id);
            v.put(&*p.key);
        }
        if v.len() + 64 > PACKET_CAP {
            return Err(Error::Cap);
        }
        Ok(v)
    }

    pub fn sign(mut self, term_key: &Keypair) -> Result<JoinPacket> {
        self.sig = term_key.sign("join packet sig", &self.fields()?);
        Ok(self)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut v = self.fields()?;
        v.put(&self.sig);
        Ok(v)
    }

    pub fn parse(b: &[u8]) -> Result<JoinPacket> {
        if b.len() > PACKET_CAP {
            return Err(Error::Cap);
        }
        let (p, n) = Self::read(b)?;
        if n != b.len() {
            return Err(Error::Trailing);
        }
        Ok(p)
    }

    /// the plaintext a seal carries: the packet, then zero bytes up to its class (10.5)
    fn parse_padded(b: &[u8]) -> Result<JoinPacket> {
        let (p, n) = Self::read(&b[..b.len().min(PACKET_CAP)])?;
        if b.len() != sealed_len(n)? - ENC_LEN - TAG_LEN || b[n..].iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        Ok(p)
    }

    /// the packet at the start of b and its length
    fn read(b: &[u8]) -> Result<(JoinPacket, usize)> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let cid = r.array()?;
        let leaf = r.u32()?;
        let er = Er::read(&mut r)?;
        let display_epoch = r.u32()?;
        let depth = r.u8()?;
        if depth == 0 || depth > MAX_DEPTH || leaf >= 1 << depth {
            return Err(Error::Value);
        }
        let mut path = Zeroizing::new(Vec::with_capacity(depth as usize + 1));
        for _ in 0..=depth {
            path.push(r.array()?);
        }
        let certificate = Certificate::parse(r.bytes(certificate::LEN)?)?;
        let head = Head::read(&mut r)?;
        let read_auth_seed = Zeroizing::new(r.array()?);
        let mention_seed = Zeroizing::new(r.array()?);
        let request_hash = r.array()?;
        let s = r.len_u32(STATE_CAP)?;
        let mut sr = Reader::new(r.bytes(s)?);
        let count = sr.u16()?;
        let mut state = Vec::with_capacity(count.min(64) as usize);
        for _ in 0..count {
            let n = sr.len_u16(crate::caps::REQUEST)?;
            state.push(sr.bytes(n)?.to_vec());
        }
        sr.finish()?;
        let pc = r.len_u16(POST_KEYS_CAP)?;
        let mut post_keys = Vec::with_capacity(pc);
        for _ in 0..pc {
            post_keys.push(PostKey {
                room: r.u8()?,
                post_id: r.array()?,
                key: Zeroizing::new(r.array()?),
            });
        }
        let sig = r.array()?;
        let used = b.len() - r.remaining();
        if certificate.cid != cid {
            return Err(Error::Cid);
        }
        let p = JoinPacket {
            cid,
            leaf,
            er,
            display_epoch,
            depth,
            path,
            certificate,
            head,
            read_auth_seed,
            mention_seed,
            request_hash,
            state,
            post_keys,
            sig,
        };
        Ok((p, used))
    }

    /// the keeper's signature under the term key; the certificate's own signature is checked too
    pub fn verify(&self, term_key: &PublicKey) -> Result<()> {
        sig::verify(term_key, "join packet sig", &self.fields()?, &self.sig)?;
        self.certificate.verify(term_key)
    }

    /// sealed to the request's X-Wing key under the join packet info (2.3); enc, then the ciphertext. the
    /// packet is zero-padded inside the seal so that the two fill the smallest size class that holds them
    pub fn seal(&self, request: &Request, rand: &[u8; RAND_LEN]) -> Result<([u8; ENC_LEN], Vec<u8>)> {
        if request.hash() != self.request_hash || request.cid() != &self.cid {
            return Err(Error::Value);
        }
        let mut pt = self.encode()?;
        let n = sealed_len(pt.len())? - ENC_LEN - TAG_LEN;
        pt.resize(n, 0);
        xwing::seal(
            request.xwing_public(),
            &xwing::join_packet_info(&self.cid, &self.request_hash),
            &pt,
            rand,
        )
    }

    /// the joiner's side: opens with its seed and checks that the packet answers its own request; with
    /// history on it carries no post keys
    pub fn open(
        seed: &[u8; SEED_LEN],
        request: &Request,
        enc: &[u8; ENC_LEN],
        ct: &[u8],
        term_key: &PublicKey,
        history: History,
    ) -> Result<JoinPacket> {
        let h = request.hash();
        let pt = xwing::open(seed, enc, &xwing::join_packet_info(request.cid(), &h), ct)?;
        let p = JoinPacket::parse_padded(&pt)?;
        if p.request_hash != h || &p.cid != request.cid() {
            return Err(Error::Value);
        }
        // the certificate names the keys the request asked for
        if !certificate_matches(&p.certificate, request) {
            return Err(Error::Value);
        }
        if history == History::On && !p.post_keys.is_empty() {
            return Err(Error::Value);
        }
        p.verify(term_key)?;
        Ok(p)
    }
}
