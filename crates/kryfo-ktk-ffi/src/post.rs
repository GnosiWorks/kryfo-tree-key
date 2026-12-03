//! posts (8.6, 8.7): sealed by a member, opened by a member or a reader

use ktk::post::{self, FLAG_NOTICE, Issuer, KeyIn, MENTION_KEY_LEN, Open, Seal};
use ktk::sig::Keypair;
use ktk::types::Er;
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, FRAMING, Out, VALUE, rand};

fn seed(b: &[u8]) -> Result<Option<Keypair>, Code> {
    match b {
        [] => Ok(None),
        s => {
            let s: Zeroizing<[u8; 32]> = Zeroizing::new(s.try_into().map_err(|_| FRAMING)?);
            Ok(Some(Keypair::from_seed(&s)))
        }
    }
}

pub(crate) fn post_seal(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let ck: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let cid = r.array()?;
    let stream = r.array()?;
    let er = Er {
        epoch: r.array()?,
        period: r.u32()?,
    };
    let pseudonym = seed(r.bytes()?)?.ok_or(FRAMING)?;
    let certificate = r.bytes()?;
    let full = match r.u32()? {
        0 => false,
        1 => true,
        _ => return Err(VALUE),
    };
    let mention: Option<[u8; MENTION_KEY_LEN]> = match r.bytes()? {
        [] => None,
        b => Some(b.try_into().map_err(|_| FRAMING)?),
    };
    let counter = r.u64()?;
    let head_prefix = r.array()?;
    let time = r.u64()?;
    let body = r.bytes()?;
    let notice = seed(r.bytes()?)?;
    r.end()?;
    let post_id = rand::bytes::<16>()?;
    let s = Seal {
        cid,
        stream,
        er,
        post_id: *post_id,
        certificate,
        full_certificate: full,
        mention_key: mention.as_ref(),
        counter,
        head_prefix,
        time,
        body,
    };
    let x = post::seal(&s, &ck, &pseudonym, notice.as_ref())?;
    let mut w = Writer::default();
    w.bytes(&x.post)
        .bytes(&*post_id)
        .bytes(&*x.key)
        .bytes(&post::commitment(&x.key));
    Ok(w.done())
}

pub(crate) fn post_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let kind = r.u32()?;
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let cid = r.array()?;
    let stream = r.array()?;
    let b = r.bytes()?;
    let cert = r.bytes()?;
    let issuers: Vec<Issuer> = r
        .list(ktk::capsule::ISSUERS)?
        .iter()
        .map(|i| {
            if i.len() != 38 {
                return Err(FRAMING);
            }
            Ok(Issuer {
                rotations: u16::from_be_bytes([i[0], i[1]]),
                term: u32::from_be_bytes(i[2..6].try_into().expect("4 of 38")),
                key: i[6..].try_into().expect("32 of 38"),
            })
        })
        .collect::<Result<_, _>>()?;
    let notice: Option<[u8; 32]> = match r.bytes()? {
        [] => None,
        k => Some(k.try_into().map_err(|_| FRAMING)?),
    };
    r.end()?;
    let k = match kind {
        1 => KeyIn::Content(&key),
        2 => KeyIn::Post(&key),
        _ => return Err(VALUE),
    };
    let o = Open {
        cid,
        stream,
        certificate: (!cert.is_empty()).then_some(cert),
        issuers: &issuers,
        notice_key: notice.as_ref(),
    };
    let x = post::open(b, k, &o)?;
    let notice_state = match (x.flags & FLAG_NOTICE != 0, x.notice_checked) {
        (false, _) => 0,
        (true, true) => 1,
        (true, false) => 2,
    };
    let mut w = Writer::default();
    w.u32(u32::from(x.flags))
        .bytes(&x.header.post_id)
        .bytes(&x.header.er.epoch)
        .u32(x.header.er.period)
        .bytes(&x.certificate)
        .opt(x.mention_key.as_deref())
        .u64(x.counter)
        .bytes(&x.head_prefix)
        .u64(x.time)
        .bytes(&x.body)
        .u32(notice_state);
    Ok(w.done())
}
