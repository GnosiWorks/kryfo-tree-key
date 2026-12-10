//! the door: door keys, join requests, door content and the joiner's side of the join packet

use ktk::descriptor::DoorKey;
use ktk::door::{self, DoorContent, Gate, JoinPacket, JoinRequest, Request};
use ktk::label;
use ktk::sig::Keypair;
use ktk::tree::{History, MemberPath};
use ktk::xwing::{self, ENC_LEN, PUBLIC_LEN, RAND_LEN};
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, FRAMING, Out, rand};

/// a text field of up to N bytes, zero-padded to N
pub(crate) fn text<const N: usize>(b: &[u8]) -> Result<[u8; N], Code> {
    if b.len() > N {
        return Err(crate::CAP);
    }
    let mut a = [0u8; N];
    a[..b.len()].copy_from_slice(b);
    Ok(a)
}

pub(crate) fn history(x: u32) -> Result<History, Code> {
    Ok(History::from_genesis(u8::try_from(x).map_err(|_| crate::VALUE)?)?)
}

fn seed(r: &mut Reader) -> Result<Zeroizing<[u8; 32]>, Code> {
    Ok(Zeroizing::new(r.array()?))
}

pub(crate) fn door_key(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let day = r.u32()?;
    let term = seed(&mut r)?;
    r.end()?;
    let s = rand::bytes::<32>()?;
    let public = xwing::public_key(&s)?;
    let k = DoorKey::sign(&Keypair::from_seed(&term), &cid, day, public.to_vec());
    let mut item = Vec::new();
    k.encode(&mut item);
    let mut w = Writer::default();
    w.bytes(&*s).bytes(&public).bytes(&item);
    Ok(w.done())
}

pub(crate) fn join_request(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let invite_token = r.array()?;
    let mention_commitment = r.array()?;
    let name = text::<64>(r.bytes()?)?;
    let avatar_seed = r.array()?;
    let time = r.u64()?;
    let note = r.bytes()?.to_vec();
    r.end()?;
    let mc = rand::bytes::<32>()?;
    let rk = rand::bytes::<32>()?;
    let xw = rand::bytes::<32>()?;
    let reply = rand::bytes::<32>()?;
    let nonce = rand::bytes::<16>()?;
    let q = JoinRequest {
        cid,
        invite_token,
        mc: [0; 32],
        rollover_commitment: door::rollover_commitment(&Keypair::from_seed(&rk).public()),
        mention_commitment,
        xwing_public: xwing::public_key(&xw)?,
        reply_secret: reply.clone(),
        name,
        avatar_seed,
        time,
        nonce: *nonce,
        note,
        sig: [0; 64],
    }
    .sign(&Keypair::from_seed(&mc))?;
    let req = Request::Join(q);
    let b = req.encode();
    // the parser's rules (text, caps) hold for what is handed out
    Request::parse(&b)?;
    let mut w = Writer::default();
    w.bytes(&b)
        .bytes(&door::request_hash(&b))
        .bytes(&*mc)
        .bytes(&*rk)
        .bytes(&*xw)
        .bytes(&*reply);
    Ok(w.done())
}

/// in: cid, reply secret (32). out: reply tag (16)
pub(crate) fn reply_tag(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let secret = Zeroizing::new(r.array::<32>()?);
    r.end()?;
    let mut w = Writer::default();
    w.bytes(&ktk::modroute::reply_tag(&cid, &secret));
    Ok(w.done())
}

pub(crate) fn gate(kind: u32, b: &[u8]) -> Result<Gate, Code> {
    match kind {
        1 => {
            let a: [u8; 17] = b.try_into().map_err(|_| FRAMING)?;
            Ok(Gate::Work {
                nonce: a[..16].try_into().expect("16 of 17"),
                difficulty: a[16],
            })
        }
        2 => Ok(Gate::Token(Box::new(b.try_into().map_err(|_| FRAMING)?))),
        _ => Err(crate::VALUE),
    }
}

pub(crate) fn gate_out(g: &Gate) -> (u32, Vec<u8>) {
    match g {
        Gate::Work { nonce, difficulty } => {
            let mut v = nonce.to_vec();
            v.push(*difficulty);
            (1, v)
        }
        Gate::Token(t) => (2, t.to_vec()),
    }
}

pub(crate) fn door_seal(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let public: [u8; PUBLIC_LEN] = r.array()?;
    let day = r.u32()?;
    let kind = r.u32()?;
    let g = gate(kind, r.bytes()?)?;
    let req = Request::parse(r.bytes()?)?;
    r.end()?;
    let rnd = rand::bytes::<RAND_LEN>()?;
    let c = DoorContent::seal(&public, &cid, label::kid(&public), day, g, &req, &rnd)?;
    Ok(Zeroizing::new(c.encode()))
}

fn pseudonym(q: &Request) -> [u8; 32] {
    match q {
        Request::Join(j) => j.mc,
        Request::Rollover(x) => x.new_mc,
    }
}

pub(crate) fn door_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let s = seed(&mut r)?;
    let c = DoorContent::parse(r.bytes()?)?;
    r.end()?;
    let q = c.open(&s, &cid)?;
    let kind = match q {
        Request::Join(_) => 1,
        Request::Rollover(_) => 2,
    };
    let (gk, gb) = gate_out(&c.gate);
    let mut w = Writer::default();
    w.bytes(&q.encode())
        .bytes(&q.hash())
        .u32(kind)
        .bytes(&pseudonym(&q))
        .u32(c.day)
        .u32(gk)
        .bytes(&gb);
    Ok(w.done())
}

pub(crate) fn join_packet_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let s = seed(&mut r)?;
    let req = Request::parse(r.bytes()?)?;
    let enc: [u8; ENC_LEN] = r.array()?;
    let ct = r.bytes()?;
    let term = r.array()?;
    r.end()?;
    if req.cid() != &cid {
        return Err(ktk::Error::Cid.into());
    }
    let p = JoinPacket::open(&s, &req, &enc, ct, &term, h)?;
    let m = MemberPath::from_join(cid, h, p.depth, p.leaf, p.er.period, &p.path)?;
    let post: Vec<Zeroizing<Vec<u8>>> = p
        .post_keys
        .iter()
        .map(|k| {
            let mut v = Zeroizing::new(Vec::with_capacity(49));
            v.push(k.room);
            v.extend_from_slice(&k.post_id);
            v.extend_from_slice(&*k.key);
            v
        })
        .collect();
    let mut w = Writer::default();
    w.bytes(
        &crate::tree::Member {
            path: m,
            epoch: p.er.epoch,
            at: p.head.pos,
            kid: label::kid(&term),
            start: None,
            // the keeper's newest rekey's seed; the one before it a joiner never saw
            seeds: Some(crate::tree::Seeds {
                current: p.read_auth_seed.clone(),
                previous: None,
            }),
        }
        .encode(),
    )
    .bytes(&p.er.epoch)
    .u32(p.er.period)
    .u32(p.display_epoch)
    .u32(p.leaf)
    .u32(u32::from(p.depth))
    .bytes(&p.certificate.encode())
    .bytes(&p.head.pos.bytes())
    .bytes(&p.head.id)
    .bytes(&*p.read_auth_seed)
    .bytes(&*p.mention_seed)
    .list(p.state.iter().map(|x| x.as_slice()))
    .list(post.iter().map(|x| x.as_slice()));
    Ok(w.done())
}
