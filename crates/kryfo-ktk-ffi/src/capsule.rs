//! the reader capsule (10.8): sealed by the keeper of a public community, opened by anyone with the link

use ktk::Error;
use ktk::capsule::{
    Capsule, Contents, ISSUER_LEN, ISSUERS, Issuer, POST_KEY_LEN, POST_KEYS, ROOM_LEN, ROOMS, Room, Seal,
};
use ktk::descriptor::Descriptor;
use ktk::door::PostKey;
use ktk::epoch::EpochKeys;
use ktk::owner::Genesis;
use ktk::sig::Keypair;
use ktk::term::TermStart;
use ktk::tree::History;
use ktk::types::Er;
use zeroize::Zeroizing;

use crate::chain::head_of;
use crate::door::{history, text};
use crate::wire::{Reader, Writer};
use crate::{Code, FRAMING, Out, VALUE, rand};

fn rooms(items: &[&[u8]]) -> Result<Vec<Room>, Code> {
    items
        .iter()
        .map(|b| {
            if b.len() != ROOM_LEN {
                return Err(FRAMING);
            }
            Ok(Room {
                slot: b[0],
                value: b[1..].try_into().expect("90 of 91"),
            })
        })
        .collect()
}

fn issuers(items: &[&[u8]]) -> Result<Vec<Issuer>, Code> {
    items
        .iter()
        .map(|b| {
            if b.len() != ISSUER_LEN {
                return Err(FRAMING);
            }
            Ok(Issuer {
                rotations: u16::from_be_bytes([b[0], b[1]]),
                term: u32::from_be_bytes(b[2..6].try_into().expect("4 of 38")),
                key: b[6..].try_into().expect("32 of 38"),
            })
        })
        .collect()
}

fn post_keys(items: &[&[u8]]) -> Result<Vec<PostKey>, Code> {
    items
        .iter()
        .map(|b| {
            if b.len() != POST_KEY_LEN {
                return Err(FRAMING);
            }
            Ok(PostKey {
                room: b[0],
                post_id: b[1..17].try_into().expect("16 of 49"),
                key: Zeroizing::new(b[17..].try_into().expect("32 of 49")),
            })
        })
        .collect()
}

/// ER period: 0 with history on, floor(time / P) with history off
fn period_at(h: History, time: u64, p: u32) -> Result<u32, Code> {
    match h {
        History::On => Ok(0),
        History::Off if p == 0 => Err(VALUE),
        History::Off => u32::try_from(time / u64::from(p)).map_err(|_| Error::Period.into()),
    }
}

pub(crate) fn capsule_seal(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let community = r.u32()?;
    let h = history(r.u32()?)?;
    // the keeper blob is opened below, once the period is known
    let kb = r.bytes()?;
    let tk = Keypair::from_seed(&Zeroizing::new(r.array()?));
    let l: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let head = head_of(&mut r)?;
    let time = r.u64()?;
    let p = r.u16()?;
    let seq = r.u32()?;
    let name = text::<64>(r.bytes()?)?;
    let about = text::<512>(r.bytes()?)?;
    let avatar = match r.bytes()? {
        [] => [0u8; 64],
        b => b.try_into().map_err(|_| FRAMING)?,
    };
    let rooms = rooms(&r.list(ROOMS)?)?;
    let issuers = issuers(&r.list(ISSUERS)?)?;
    let post_keys = post_keys(&r.list(POST_KEYS)?)?;
    r.end()?;
    // a private tree has no capsule (10.8)
    if community == 1 {
        return Err(VALUE);
    }
    let period = period_at(h, time, u32::from(p))?;
    let k = crate::tree::capsule_keys(kb, &cid, community, h, period)?;
    let er = Er {
        epoch: k.epoch,
        period,
    };
    let keys = EpochKeys::derive(&k.root, &cid, &er);
    let contents = Contents {
        content_key: keys.content.clone(),
        read_auth_seed: k.read_auth_seed.clone(),
        history_secret: match h {
            History::On => k.history_secret.clone(),
            History::Off => Zeroizing::new([0; 32]),
        },
        name,
        about,
        avatar,
        rooms,
        issuers,
        post_keys,
    };
    let salt = rand::bytes::<16>()?;
    let s = Seal {
        cid,
        head,
        er,
        seq,
        time,
        history: h,
        period_seconds: p,
        salt: *salt,
        l: &l,
        contents: &contents,
    };
    let c = Capsule::seal(&s, &tk)?;
    let mut w = Writer::default();
    w.bytes(&c.encode()).bytes(&er.epoch).u32(er.period);
    Ok(w.done())
}

/// the term key of the start the descriptor carries at (rotations, term)
fn start_key(d: &Descriptor, rotations: u16, term: u32) -> Result<[u8; 32], Code> {
    let e = d
        .starts
        .iter()
        .find(|s| s.pos().rotations == rotations && s.pos().term == term)
        .ok_or(Error::Signer)?;
    Ok(TermStart::parse(&e.body)?.term_key)
}

pub(crate) fn capsule_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let d = Descriptor::parse(r.bytes()?)?;
    let l: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let b = r.bytes()?;
    r.end()?;
    if d.cid != cid {
        return Err(Error::Cid.into());
    }
    let g = Genesis::parse(&d.genesis.body)?;
    if g.community_type as u8 == 1 {
        return Err(VALUE);
    }
    let h = if g.history_on { History::On } else { History::Off };
    let c = Capsule::parse(b)?;
    if c.cid != cid {
        return Err(Error::Cid.into());
    }
    c.verify(&start_key(&d, c.head.pos.rotations, c.head.pos.term)?)?;
    let x = c.open(&l, h, g.period)?;
    let rooms: Vec<Vec<u8>> = x
        .rooms
        .iter()
        .map(|m| {
            let mut v = Vec::with_capacity(ROOM_LEN);
            v.push(m.slot);
            v.extend_from_slice(&m.value);
            v
        })
        .collect();
    let issuers: Vec<Vec<u8>> = x
        .issuers
        .iter()
        .map(|i| {
            let mut v = i.rotations.to_be_bytes().to_vec();
            v.extend_from_slice(&i.term.to_be_bytes());
            v.extend_from_slice(&i.key);
            v
        })
        .collect();
    let posts: Vec<Zeroizing<Vec<u8>>> = x
        .post_keys
        .iter()
        .map(|k| {
            let mut v = Zeroizing::new(Vec::with_capacity(POST_KEY_LEN));
            v.push(k.room);
            v.extend_from_slice(&k.post_id);
            v.extend_from_slice(&*k.key);
            v
        })
        .collect();
    let mut w = Writer::default();
    w.bytes(&c.head.pos.bytes())
        .bytes(&c.head.id)
        .bytes(&c.er.epoch)
        .u32(c.er.period)
        .u32(c.seq)
        .u64(c.time)
        .bytes(&*x.content_key)
        .bytes(&*x.read_auth_seed)
        .bytes(&*x.history_secret)
        .bytes(&x.name)
        .bytes(&x.about)
        .bytes(&x.avatar)
        .list(rooms.iter().map(|v| v.as_slice()))
        .list(issuers.iter().map(|v| v.as_slice()))
        .list(posts.iter().map(|v| v.as_slice()));
    Ok(w.done())
}
