//! posts (8.6) in their padding class (8.7): an 85 B clear header, then the plaintext sealed under the post
//! key, the whole post one size class. the sender is only who the certificate the signature verifies under
//! says (PO-1).

use crate::certificate::{self, Certificate};
use crate::codec::{Put, Reader, size_class};
use crate::entry::{aead_open, aead_seal};
use crate::epoch::Key;
use crate::error::{Error, Result};
use crate::label::{hkdf, hl, hmac, lbl};
use crate::sig::{self, Keypair, PublicKey, Sig};
use crate::types::{Cid, Er, Id};
use alloc::vec::Vec;
use zeroize::Zeroizing;

pub const HEADER_LEN: usize = 85;
pub const TAG_LEN: usize = 16;
/// a post never passes the largest size class (8.7)
pub const MAX: usize = 65_536;
pub const MENTION_KEY_LEN: usize = 1_216;
pub const FLAG_CERT: u8 = 1;
pub const FLAG_MENTION: u8 = 2;
pub const FLAG_NOTICE: u8 = 4;

/// H(LBL("certificate hash") || certificate), what a post names when it does not carry the certificate
pub fn certificate_hash(cert: &[u8]) -> Id {
    hl("certificate hash", &[cert])
}

fn er_bytes(er: &Er) -> Vec<u8> {
    let mut v = Vec::with_capacity(Er::LEN);
    er.put(&mut v);
    v
}

/// K_post = HKDF(CK, salt = empty, LBL("post") || cid || stream id || ER || post id)
pub fn post_key(ck: &Key, cid: &Cid, stream: &[u8; 16], er: &Er, post_id: &[u8; 16]) -> Zeroizing<Key> {
    Zeroizing::new(hkdf(ck, &[], "post", &[cid, stream, &er_bytes(er), post_id]))
}

/// HMAC(K_post, LBL("commit"))
pub fn commitment(k: &Key) -> Id {
    hmac(k, &[&lbl("commit")])
}

/// the clear header
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub er: Er,
    pub post_id: [u8; 16],
    pub commitment: Id,
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN);
        v.put_u8(1);
        self.er.put(&mut v);
        v.put(&self.post_id);
        v.put(&self.commitment);
        v
    }

    pub fn parse(b: &[u8]) -> Result<Header> {
        if b.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::Truncated);
        }
        if b.len() > MAX {
            return Err(Error::Cap);
        }
        if size_class(b.len()) != Some(b.len()) {
            return Err(Error::Padding);
        }
        let mut r = Reader::new(&b[..HEADER_LEN]);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let h = Header {
            er: Er::read(&mut r)?,
            post_id: r.array()?,
            commitment: r.array()?,
        };
        r.finish()?;
        Ok(h)
    }
}

/// the signed fields: cid || stream id || ER || post id || counter || certificate hash || head prefix ||
/// time || body length || body
#[allow(clippy::too_many_arguments)]
fn signed(
    cid: &Cid,
    stream: &[u8; 16],
    h: &Header,
    counter: u64,
    cert_hash: &Id,
    head_prefix: &[u8; 16],
    time: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + 16 + Er::LEN + 16 + 8 + 32 + 16 + 8 + 2 + body.len());
    v.put(cid);
    v.put(stream);
    h.er.put(&mut v);
    v.put(&h.post_id);
    v.put_u64(counter);
    v.put(cert_hash);
    v.put(head_prefix);
    v.put_u64(time);
    v.put_u16(body.len() as u16);
    v.put(body);
    v
}

/// what a sender seals
pub struct Seal<'a> {
    pub cid: Cid,
    pub stream: [u8; 16],
    pub er: Er,
    /// random per send, edit and retry: the caller's draw
    pub post_id: [u8; 16],
    pub certificate: &'a [u8],
    /// carry the whole certificate (flags bit 0) or only its hash
    pub full_certificate: bool,
    /// the sender's mention public key (flags bit 1)
    pub mention_key: Option<&'a [u8; MENTION_KEY_LEN]>,
    pub counter: u64,
    pub head_prefix: [u8; 16],
    pub time: u64,
    pub body: &'a [u8],
}

/// a sealed post and the key it is under
pub struct Sealed {
    pub post: Vec<u8>,
    pub key: Zeroizing<Key>,
}

/// seals under CK; the pseudonym must be the certificate's Mc. a notice key (official communities, 5.5)
/// adds the second signature last
pub fn seal(s: &Seal, ck: &Key, pseudonym: &Keypair, notice: Option<&Keypair>) -> Result<Sealed> {
    let cert = Certificate::parse(s.certificate)?;
    if cert.cid != s.cid {
        return Err(Error::Cid);
    }
    if cert.mc != pseudonym.public() {
        return Err(Error::Signer);
    }
    if let Some(k) = s.mention_key
        && hl("mention key", &[k]) != cert.mention_commitment
    {
        return Err(Error::Value);
    }
    if s.body.len() > u16::MAX as usize {
        return Err(Error::Cap);
    }
    let key = post_key(ck, &s.cid, &s.stream, &s.er, &s.post_id);
    let h = Header {
        er: s.er,
        post_id: s.post_id,
        commitment: commitment(&key),
    };
    let ch = certificate_hash(s.certificate);
    let m = signed(
        &s.cid,
        &s.stream,
        &h,
        s.counter,
        &ch,
        &s.head_prefix,
        s.time,
        s.body,
    );
    let bit = |on: bool, f: u8| if on { f } else { 0 };
    let flags = bit(s.full_certificate, FLAG_CERT)
        | bit(s.mention_key.is_some(), FLAG_MENTION)
        | bit(notice.is_some(), FLAG_NOTICE);
    let mut p = Zeroizing::new(Vec::new());
    p.put_u8(flags);
    if s.full_certificate {
        p.put(s.certificate);
    } else {
        p.put(&ch);
    }
    if let Some(k) = s.mention_key {
        p.put(k);
    }
    p.put_u64(s.counter);
    p.put(&s.head_prefix);
    p.put_u64(s.time);
    p.put_u16(s.body.len() as u16);
    p.put(s.body);
    let tail = 64 * (1 + usize::from(notice.is_some()));
    let total = size_class(HEADER_LEN + p.len() + tail + TAG_LEN).ok_or(Error::Cap)?;
    // zero padding between the body and the signatures, inside the AEAD (8.7)
    p.resize(total - HEADER_LEN - TAG_LEN - tail, 0);
    p.put(&pseudonym.sign("post sig", &m));
    if let Some(n) = notice {
        p.put(&n.sign("notice sig", &m));
    }
    let mut aad = h.encode();
    aad.put(&s.stream);
    let mut post = h.encode();
    post.put(&aead_seal(&key, &p, &aad));
    debug_assert_eq!(post.len(), total);
    Ok(Sealed { post, key })
}

/// a term that issues certificates: rotations, term, its term key
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issuer {
    pub rotations: u16,
    pub term: u32,
    pub key: PublicKey,
}

/// an opened post
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub flags: u8,
    pub header: Header,
    pub certificate: Vec<u8>,
    pub mention_key: Option<Vec<u8>>,
    pub counter: u64,
    pub head_prefix: [u8; 16],
    pub time: u64,
    pub body: Vec<u8>,
    /// flags bit 2: the notice signature, checked only when a notice key was given
    pub notice_sig: Option<Sig>,
    pub notice_checked: bool,
}

/// what a reader passes to open a post
pub struct Open<'a> {
    pub cid: Cid,
    pub stream: [u8; 16],
    /// the certificate a hash-only post names, as the reader holds it; unused when the post carries it
    pub certificate: Option<&'a [u8]>,
    /// the terms whose certificates the reader takes (its starts, or a capsule's issuers)
    pub issuers: &'a [Issuer],
    pub notice_key: Option<&'a PublicKey>,
}

/// the post key under CK, or as a mention wrap or a key list gives it
pub enum KeyIn<'a> {
    Content(&'a Key),
    Post(&'a Key),
}

/// the commitment first, then the AEAD, the plaintext rules, the certificate under its issuer (term and kid
/// both), and the pseudonym's signature
pub fn open(b: &[u8], key: KeyIn, o: &Open) -> Result<Opened> {
    let h = Header::parse(b)?;
    let k = match key {
        KeyIn::Content(ck) => post_key(ck, &o.cid, &o.stream, &h.er, &h.post_id),
        KeyIn::Post(k) => Zeroizing::new(*k),
    };
    if commitment(&k) != h.commitment {
        return Err(Error::Aead);
    }
    let mut aad = b[..HEADER_LEN].to_vec();
    aad.put(&o.stream);
    let p = aead_open(&k, &b[HEADER_LEN..], &aad)?;
    let mut r = Reader::new(&p);
    let flags = r.u8()?;
    if flags & !(FLAG_CERT | FLAG_MENTION | FLAG_NOTICE) != 0 {
        return Err(Error::Reserved);
    }
    let (cert_bytes, ch) = if flags & FLAG_CERT != 0 {
        let c = r.bytes(certificate::LEN)?.to_vec();
        let ch = certificate_hash(&c);
        (c, ch)
    } else {
        let ch: Id = r.array()?;
        let c = o.certificate.ok_or(Error::NotHeld)?.to_vec();
        if certificate_hash(&c) != ch {
            return Err(Error::NotHeld);
        }
        (c, ch)
    };
    let cert = Certificate::parse(&cert_bytes)?;
    if cert.cid != o.cid {
        return Err(Error::Cid);
    }
    let mention_key = if flags & FLAG_MENTION != 0 {
        let k = r.bytes(MENTION_KEY_LEN)?;
        if hl("mention key", &[k]) != cert.mention_commitment {
            return Err(Error::Value);
        }
        Some(k.to_vec())
    } else {
        None
    };
    let counter = r.u64()?;
    let head_prefix = r.array()?;
    let time = r.u64()?;
    let n = r.u16()? as usize;
    let body = r.bytes(n)?.to_vec();
    let tail = 64 * (1 + usize::from(flags & FLAG_NOTICE != 0));
    let pad = r.remaining().checked_sub(tail).ok_or(Error::Truncated)?;
    r.zeros(pad).map_err(|_| Error::Padding)?;
    let sig: Sig = r.array()?;
    let notice_sig: Option<Sig> = if flags & FLAG_NOTICE != 0 {
        Some(r.array()?)
    } else {
        None
    };
    r.finish()?;
    // the certificate's issuer: the term it names and its kid both (10.8, 10.4)
    let issuer = o
        .issuers
        .iter()
        .find(|i| i.term == cert.term && crate::label::kid(&i.key) == cert.issuer)
        .ok_or(Error::Signer)?;
    cert.verify(&issuer.key)?;
    let m = signed(&o.cid, &o.stream, &h, counter, &ch, &head_prefix, time, &body);
    sig::verify(&cert.mc, "post sig", &m, &sig)?;
    let mut notice_checked = false;
    if let (Some(s), Some(nk)) = (&notice_sig, o.notice_key) {
        sig::verify(nk, "notice sig", &m, s)?;
        notice_checked = true;
    }
    Ok(Opened {
        flags,
        header: h,
        certificate: cert_bytes,
        mention_key,
        counter,
        head_prefix,
        time,
        body,
        notice_sig,
        notice_checked,
    })
}
