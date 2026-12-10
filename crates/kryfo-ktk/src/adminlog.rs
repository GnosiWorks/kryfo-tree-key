//! admin log pages (7.1a point 10): a holder of bit 10 asks the keeper for a page of its admin log as door
//! request type 4, signed by its role key with the reply key and secret under the signature, sealed to the door
//! key of the day like a join; the keeper answers with one page of at most 8 entries, signed by the term key and
//! sealed to the try's reply key, 2,048 B on the wire. the keeper's log, its roles view, the ids it answered and
//! the rate per holder are the caller's: the checks here take them as inputs.

use crate::caps::CLOCK_AHEAD;
use crate::codec::{Put, Reader};
use crate::door::{self, DoorContent, Gate};
use crate::error::{Error, Result};
use crate::label::kid;
use crate::modroute::{self, SEALED_LEN};
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Head, Id, Kid};
use crate::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN, SEED_LEN, TAG_LEN};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// door request type 4
pub const TYPE_LOG: u8 = 4;
/// the request, one size
pub const REQUEST_LEN: usize = 1_435;
/// the bytes the holder signs
const SIGNED_LEN: usize = 1_371;
/// a page holds at most this many entries
pub const ENTRIES_MAX: usize = 8;
/// and at most this many bytes of entries
pub const ENTRIES_LEN_MAX: usize = 692;
/// an entry without text and reason
pub const ENTRY_MIN: usize = 83;
pub const TEXT_MAX: usize = 64;
pub const REASON_LEN_MAX: usize = 160;
/// the page without its entries
pub const PAGE_FIXED: usize = 220;
/// the page and its zero padding inside the seal
const PAGE_ROOM: usize = SEALED_LEN - ENC_LEN - TAG_LEN;
/// a request older than this is refused, too old (W)
pub const FRESH: u64 = 3_600;

pub const FILTER_ALL: u8 = 0;
/// entries whose subject is the filter key
pub const FILTER_ABOUT: u8 = 1;
/// entries whose actor kid is the filter key's kid
pub const FILTER_DONE_BY: u8 = 2;

/// joined at the door, the keeper's own entry kind
pub const KIND_JOINED: u8 = 0x80;

pub const PAGE: u8 = 1;
pub const REFUSED: u8 = 2;
pub const NO_PERMISSION: u8 = 1;
pub const NOT_VALID: u8 = 4;
pub const TOO_OLD: u8 = 5;

/// what a request asks for: entries at or below a cursor, a filter and time bounds
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Query {
    /// 0: from the newest entry
    pub cursor: u64,
    pub filter: u8,
    /// zero with filter 0
    pub key: [u8; 32],
    /// 0: no bound
    pub from: u64,
    /// 0: no bound
    pub to: u64,
}

impl Query {
    fn check(&self) -> Result<()> {
        if self.filter > FILTER_DONE_BY || (self.filter == FILTER_ALL) != (self.key == [0; 32]) {
            return Err(Error::Value);
        }
        if self.from != 0 && self.to != 0 && self.from > self.to {
            return Err(Error::Value);
        }
        Ok(())
    }

    /// the entry matches the filter and lies in the bounds (the cursor is not looked at)
    pub fn matches(&self, e: &Entry) -> bool {
        let f = match self.filter {
            FILTER_ABOUT => e.subject == self.key,
            FILTER_DONE_BY => e.actor == kid(&self.key),
            _ => true,
        };
        f && (self.from == 0 || e.time >= self.from) && (self.to == 0 || e.time <= self.to)
    }
}

/// door request type 4: one try, a reply key and secret made for it, signed by the holder's role key
#[derive(Clone)]
pub struct LogRequest {
    pub cid: Cid,
    pub reply_secret: Zeroizing<[u8; 32]>,
    pub reply_key: [u8; PUBLIC_LEN],
    pub holder: Kid,
    pub id: [u8; 16],
    pub time: u64,
    pub query: Query,
    pub sig: Sig,
}

impl core::fmt::Debug for LogRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LogRequest")
            .field("cid", &self.cid)
            .field("holder", &self.holder)
            .field("id", &self.id)
            .field("time", &self.time)
            .field("query", &self.query)
            .field("reply_secret", &"..")
            .finish_non_exhaustive()
    }
}

impl LogRequest {
    /// one try: the reply key from its seed, a new id and secret per try
    pub fn sign(
        holder: &Keypair,
        cid: Cid,
        reply_seed: &[u8; SEED_LEN],
        reply_secret: [u8; 32],
        id: [u8; 16],
        time: u64,
        query: Query,
    ) -> Result<Self> {
        query.check()?;
        let mut q = LogRequest {
            cid,
            reply_secret: Zeroizing::new(reply_secret),
            reply_key: xwing::public_key(reply_seed)?,
            holder: holder.kid(),
            id,
            time,
            query,
            sig: [0; 64],
        };
        q.sig = holder.sign("admin log request", &q.fields());
        Ok(q)
    }

    fn fields(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(REQUEST_LEN));
        v.put_u8(1);
        v.put_u8(TYPE_LOG);
        v.put(&self.cid);
        v.put(&*self.reply_secret);
        v.put(&self.reply_key);
        v.put(&self.holder);
        v.put(&self.id);
        v.put_u64(self.time);
        v.put_u64(self.query.cursor);
        v.put_u8(self.query.filter);
        v.put(&self.query.key);
        v.put_u64(self.query.from);
        v.put_u64(self.query.to);
        debug_assert_eq!(v.len(), SIGNED_LEN);
        v
    }

    /// the 1,435 B request
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    /// H(LBL("door request") || the 1,435 B), as every door request (10.2)
    pub fn hash(&self) -> Id {
        door::request_hash(&self.encode())
    }

    pub fn reply_tag(&self) -> [u8; 16] {
        modroute::reply_tag(&self.cid, &self.reply_secret)
    }

    /// the request as sent, 1,435 B
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() > REQUEST_LEN {
            return Err(Error::Trailing);
        }
        Self::parse_padded(b)
    }

    /// an opened door plaintext: the request, then zero bytes. any type but 4 is Value; the signature is
    /// checked by `verify`, with the key the holder kid names
    pub fn parse_padded(b: &[u8]) -> Result<Self> {
        // the type first: another door request is Value whatever its length
        match b {
            [v, ..] if *v != 1 => return Err(Error::Version),
            [_, t, ..] if *t != TYPE_LOG => return Err(Error::Value),
            _ => {}
        }
        if b.len() < REQUEST_LEN {
            return Err(Error::Truncated);
        }
        if b[REQUEST_LEN..].iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        let mut r = Reader::new(&b[2..REQUEST_LEN]);
        let cid = r.array()?;
        let reply_secret = Zeroizing::new(r.array()?);
        let reply_key: [u8; PUBLIC_LEN] = r.array()?;
        xwing::check_public(&reply_key)?;
        let holder = r.array()?;
        let id = r.array()?;
        let time = r.u64()?;
        let query = Query {
            cursor: r.u64()?,
            filter: r.u8()?,
            key: r.array()?,
            from: r.u64()?,
            to: r.u64()?,
        };
        query.check()?;
        let sig = r.array()?;
        r.finish()?;
        Ok(LogRequest {
            cid,
            reply_secret,
            reply_key,
            holder,
            id,
            time,
            query,
            sig,
        })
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
        pt.resize(modroute::room(&gate), 0);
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

    /// the keeper's side: opens a door content with the door seed of its day; the request must name this cid
    pub fn open(content: &DoorContent, door_seed: &[u8; SEED_LEN], cid: &Cid) -> Result<Self> {
        let pt = xwing::open(
            door_seed,
            &content.enc,
            &xwing::door_info(cid, &content.door_kid, content.day),
            &content.ct,
        )?;
        let q = Self::parse_padded(&pt)?;
        q.check_cid(cid)?;
        Ok(q)
    }

    /// the request names this cid
    pub fn check_cid(&self, cid: &Cid) -> Result<()> {
        if &self.cid != cid {
            return Err(Error::Cid);
        }
        Ok(())
    }

    /// the holder kid names this key and its signature verifies. a request that fails here gets no answer
    pub fn verify(&self, holder: &PublicKey) -> Result<()> {
        if kid(holder) != self.holder {
            return Err(Error::Signer);
        }
        sig::verify(holder, "admin log request", &self.fields(), &self.sig)
    }

    /// the keeper's verdict for a request it may answer (signature checked, not a replay): too far ahead
    /// (reason 4), older than W (reason 5), no bit 10 at the keeper's current roles (reason 1), else a page
    pub fn verdict(&self, now: u64, may_read: bool) -> (u8, u8) {
        if let Some(r) = self.time_refusal(now) {
            (REFUSED, r)
        } else if !may_read {
            (REFUSED, NO_PERMISSION)
        } else {
            (PAGE, 0)
        }
    }

    /// reason 4 or 5 when the request's time is out of rule at `now`
    pub fn time_refusal(&self, now: u64) -> Option<u8> {
        if self.time > now.saturating_add(CLOCK_AHEAD) {
            Some(NOT_VALID)
        } else if self.time.saturating_add(FRESH) < now {
            Some(TOO_OLD)
        } else {
            None
        }
    }
}

/// one entry of the keeper's admin log (7.1a point 10 c), 83 to 307 B
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Entry {
    pub seq: u64,
    pub time: u64,
    /// zero for kind 0x80
    pub request_id: [u8; 16],
    /// the 7.1 action 1 to 15, or 0x80 joined at the door
    pub kind: u8,
    /// zero for kind 0x80
    pub actor: Kid,
    pub subject: [u8; 32],
    pub value: u64,
    /// kinds 3 and 11 only
    pub text: Vec<u8>,
    /// empty until a reason path is decided (7.1a point 10 f)
    pub reason: Vec<u8>,
}

/// utf-8 in nfc with no zero byte (1.1)
fn check_name(b: &[u8]) -> Result<()> {
    if b.contains(&0) {
        return Err(Error::Text);
    }
    let s = core::str::from_utf8(b).map_err(|_| Error::Text)?;
    if !unicode_normalization::is_nfc(s) {
        return Err(Error::Text);
    }
    Ok(())
}

impl Entry {
    /// its encoded size
    pub fn size(&self) -> usize {
        ENTRY_MIN + self.text.len() + self.reason.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.size());
        self.put(&mut v);
        v
    }

    fn put(&self, v: &mut Vec<u8>) {
        v.put_u64(self.seq);
        v.put_u64(self.time);
        v.put(&self.request_id);
        v.put_u8(self.kind);
        v.put(&self.actor);
        v.put(&self.subject);
        v.put_u64(self.value);
        v.put_u8(self.text.len() as u8);
        v.put(&self.text);
        v.put_u8(self.reason.len() as u8);
        v.put(&self.reason);
    }

    /// one entry on its own
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let e = Self::read(&mut r)?;
        r.finish()?;
        Ok(e)
    }

    fn read(r: &mut Reader) -> Result<Self> {
        if r.remaining() < ENTRY_MIN {
            return Err(Error::Truncated);
        }
        let seq = r.u64()?;
        let time = r.u64()?;
        let request_id: [u8; 16] = r.array()?;
        let kind = r.u8()?;
        let actor: Kid = r.array()?;
        let subject = r.array()?;
        let value = r.u64()?;
        if !(1..=15).contains(&kind) && kind != KIND_JOINED {
            return Err(Error::Value);
        }
        if kind == KIND_JOINED && (request_id != [0; 16] || actor != [0; 8]) {
            return Err(Error::Value);
        }
        let tl = r.u8()? as usize;
        if tl > TEXT_MAX {
            return Err(Error::Cap);
        }
        if tl != 0 && kind != 3 && kind != 11 {
            return Err(Error::Value);
        }
        let text = r.bytes(tl)?.to_vec();
        let rl = r.u8()? as usize;
        if rl > REASON_LEN_MAX {
            return Err(Error::Cap);
        }
        let reason = r.bytes(rl)?.to_vec();
        check_name(&text)?;
        check_name(&reason)?;
        Ok(Entry {
            seq,
            time,
            request_id,
            kind,
            actor,
            subject,
            value,
            text,
            reason,
        })
    }
}

/// the keeper's page for a query out of its log (any order): newest first, entries with seq at or below a
/// non-zero cursor that match, as many as fit (8 and 692 B); the next cursor is the seq of the next older
/// matching entry that did not fit, else 0. a seq twice in the log is Order
pub fn select(log: &[Entry], query: &Query) -> Result<(Vec<Entry>, u64)> {
    let mut idx: Vec<usize> = (0..log.len()).collect();
    idx.sort_unstable_by(|&a, &b| log[b].seq.cmp(&log[a].seq));
    if idx.windows(2).any(|w| log[w[0]].seq == log[w[1]].seq) {
        return Err(Error::Order);
    }
    let mut out = Vec::new();
    let mut used = 0;
    for i in idx {
        let e = &log[i];
        if (query.cursor != 0 && e.seq > query.cursor) || !query.matches(e) {
            continue;
        }
        if out.len() == ENTRIES_MAX || used + e.size() > ENTRIES_LEN_MAX {
            return Ok((out, e.seq));
        }
        used += e.size();
        out.push(e.clone());
    }
    Ok((out, 0))
}

/// the admin log page (7.1a point 10 d), 220 B plus the entries
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub cid: Cid,
    pub request_hash: Id,
    pub request_id: [u8; 16],
    /// 1 page, 2 refused
    pub verdict: u8,
    /// 0 with a page; 1, 4 or 5 with refused
    pub reason: u8,
    /// the keeper's head when it read the log
    pub head: Head,
    /// the keeper's clock
    pub time: u64,
    pub next: u64,
    pub entries: Vec<Entry>,
    pub signer: Kid,
    pub sig: Sig,
}

fn check_verdict(verdict: u8, reason: u8) -> Result<()> {
    match (verdict, reason) {
        (PAGE, 0) | (REFUSED, NO_PERMISSION | NOT_VALID | TOO_OLD) => Ok(()),
        _ => Err(Error::Value),
    }
}

/// count and length first, then (refused) nothing at all
fn check_shape(verdict: u8, reason: u8, n: usize, l: usize, next: u64) -> Result<()> {
    check_verdict(verdict, reason)?;
    if n > ENTRIES_MAX || l > ENTRIES_LEN_MAX {
        return Err(Error::Cap);
    }
    if verdict == REFUSED && (n != 0 || l != 0 || next != 0) {
        return Err(Error::Value);
    }
    Ok(())
}

/// the entries answer this query: seq strictly falling and at or below a non-zero cursor, each matching
fn check_entries(es: &[Entry], query: &Query) -> Result<()> {
    for (i, e) in es.iter().enumerate() {
        if (i > 0 && e.seq >= es[i - 1].seq) || (query.cursor != 0 && e.seq > query.cursor) {
            return Err(Error::Order);
        }
        if !query.matches(e) {
            return Err(Error::Value);
        }
    }
    Ok(())
}

impl Page {
    fn fields(&self) -> Vec<u8> {
        let l: usize = self.entries.iter().map(Entry::size).sum();
        let mut v = Vec::with_capacity(PAGE_FIXED + l);
        v.put_u8(1);
        v.put(&self.cid);
        v.put(&self.request_hash);
        v.put(&self.request_id);
        v.put_u8(self.verdict);
        v.put_u8(self.reason);
        self.head.put(&mut v);
        v.put_u64(self.time);
        v.put_u64(self.next);
        v.put_u8(self.entries.len() as u8);
        v.put_u16(l as u16);
        for e in &self.entries {
            e.put(&mut v);
        }
        v.put(&self.signer);
        v
    }

    /// the keeper's answer to one request (signature checked by the caller with `LogRequest::verify`), under
    /// the term key of the current term. entries carry no reason until a reason path is decided (Value)
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        term_key: &Keypair,
        q: &LogRequest,
        verdict: u8,
        reason: u8,
        head: Head,
        time: u64,
        next: u64,
        entries: Vec<Entry>,
    ) -> Result<Page> {
        let l: usize = entries.iter().map(Entry::size).sum();
        check_shape(verdict, reason, entries.len(), l, next)?;
        for e in &entries {
            if !e.reason.is_empty() {
                return Err(Error::Value);
            }
            Entry::parse(&e.encode())?;
        }
        check_entries(&entries, &q.query)?;
        let mut p = Page {
            cid: q.cid,
            request_hash: q.hash(),
            request_id: q.id,
            verdict,
            reason,
            head,
            time,
            next,
            entries,
            signer: term_key.kid(),
            sig: [0; 64],
        };
        p.sig = term_key.sign("admin log page", &p.fields());
        Ok(p)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.fields();
        v.put(&self.sig);
        v
    }

    /// sealed to the try's reply key under the join packet info (10.5), zero-padded inside the seal so that
    /// enc and ciphertext fill 2,048 B; enc, then the ciphertext
    pub fn seal(&self, q: &LogRequest, rand: &[u8; RAND_LEN]) -> Result<Vec<u8>> {
        if self.request_hash != q.hash() || self.cid != q.cid {
            return Err(Error::Value);
        }
        let mut pt = Zeroizing::new(self.encode());
        pt.resize(PAGE_ROOM, 0);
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

    /// the holder's side: opens with the try's reply seed; the page must answer this request, its entries its
    /// query, signed by `term_key` (the term key of a start it holds at the head's rotations and term)
    pub fn open(
        reply_seed: &[u8; SEED_LEN],
        q: &LogRequest,
        sealed: &[u8],
        term_key: &PublicKey,
    ) -> Result<Page> {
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
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let cid: Cid = r.array()?;
        if cid != q.cid {
            return Err(Error::Cid);
        }
        let request_hash: Id = r.array()?;
        let request_id: [u8; 16] = r.array()?;
        if request_hash != h || request_id != q.id {
            return Err(Error::Value);
        }
        let verdict = r.u8()?;
        let reason = r.u8()?;
        let head = Head::read(&mut r)?;
        let time = r.u64()?;
        let next = r.u64()?;
        let n = r.u8()? as usize;
        let l = r.u16()? as usize;
        check_shape(verdict, reason, n, l, next)?;
        if r.remaining() < l + 72 {
            return Err(Error::Truncated);
        }
        let mut er = Reader::new(r.bytes(l)?);
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(Entry::read(&mut er)?);
        }
        if er.remaining() != 0 {
            return Err(Error::Trailing);
        }
        check_entries(&entries, &q.query)?;
        let p = Page {
            cid,
            request_hash,
            request_id,
            verdict,
            reason,
            head,
            time,
            next,
            entries,
            signer: r.array()?,
            sig: r.array()?,
        };
        if kid(term_key) != p.signer {
            return Err(Error::Signer);
        }
        sig::verify(term_key, "admin log page", &p.fields(), &p.sig)?;
        if r.bytes(r.remaining())?.iter().any(|&x| x != 0) {
            return Err(Error::Padding);
        }
        Ok(p)
    }
}
