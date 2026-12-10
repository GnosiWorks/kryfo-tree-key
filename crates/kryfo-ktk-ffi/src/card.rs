//! admin channel cards (7.1a): made and checked here, so no binding signs with an admin key under a label of
//! its own choosing

use ktk::card::Card;
use ktk::sig::Keypair;
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE};

fn seat(r: &mut Reader) -> Result<u8, Code> {
    u8::try_from(r.u32()?).map_err(|_| VALUE)
}

/// in: cid, role seed (the key the roles log names), seat u32 (1, the admin seat; any other is 6), channel key (32,
/// x25519), made u64, bundle. out: card, card hash
pub(crate) fn card_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let s = Zeroizing::new(r.array::<32>()?);
    let seat = seat(&mut r)?;
    let channel_key = r.array()?;
    let made = r.u64()?;
    let bundle = r.bytes()?;
    r.end()?;
    let c = Card::sign(&Keypair::from_seed(&s), seat, cid, channel_key, made, bundle)?;
    let b = c.encode();
    // what is handed out is what a check takes
    let back = Card::parse(&b)?;
    back.check(&cid, &c.role_key, &back.hash())?;
    let mut w = Writer::default();
    w.bytes(&b).bytes(&back.hash());
    Ok(w.done())
}

/// in: cid, role key (32, the grant's target), grant card hash (32, as the grant in force carries it; zero
/// never passes), card. out: seat u32, channel key, made u64, bundle, card hash
pub(crate) fn card_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let role_key = r.array()?;
    let grant: [u8; 32] = r.array()?;
    let b = r.bytes()?;
    r.end()?;
    let c = Card::parse(b)?;
    c.check(&cid, &role_key, &grant)?;
    let mut w = Writer::default();
    w.u32(u32::from(c.seat))
        .bytes(&c.channel_key)
        .u64(c.made)
        .bytes(&c.bundle)
        .bytes(&c.hash());
    Ok(w.done())
}
