//! the descriptor (11.2): checked for a joiner or a relay, compared with the one held, signed by the keeper

use ktk::Error;
use ktk::descriptor::{DOOR_KEY_LEN, Descriptor, DoorKey, Profile, round_count};
use ktk::entry::{Entry, Trailer, types};
use ktk::fork::{self, State, Store};
use ktk::owner::Genesis;
use ktk::sig::Keypair;
use ktk::term::TermStart;
use zeroize::Zeroizing;

use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE};

fn parse_for(cid: &[u8; 32], b: &[u8]) -> Result<Descriptor, Code> {
    let d = Descriptor::parse(b)?;
    if &d.cid != cid {
        return Err(Error::Cid.into());
    }
    Ok(d)
}

/// in: cid, descriptor. Every length, signature and chain rule of 11.2 is checked. out: sequence u64,
/// genesis id, community type u32, history u32, period u32, owner steps carried u32, term rotations u32,
/// term u32, term key, keeper admin key, list of door keys (day u32, public key 1,216 B), read-auth public
/// keys (64), rounded member count u32, door difficulty alone u32, beside a token u32, door rate u32,
/// minimum protocol u32, entitlement
pub(crate) fn descriptor_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let b = r.bytes()?;
    r.end()?;
    let d = parse_for(&cid, b)?;
    let g = Genesis::parse(&d.genesis.body)?;
    let last = d.starts.last().ok_or(Error::TermStart)?;
    let ts = TermStart::parse(&last.body)?;
    let doors: Vec<Vec<u8>> = d
        .door_keys
        .iter()
        .map(|k| {
            let mut v = k.day.to_le_bytes().to_vec();
            v.extend_from_slice(&k.public);
            v
        })
        .collect();
    let p = &d.profile;
    let mut w = Writer::default();
    w.u64(d.seq)
        .bytes(&d.genesis.id())
        .u32(g.community_type as u32)
        .u32(u32::from(g.history_on))
        .u32(u32::from(g.period))
        .u32(d.rotations.len() as u32)
        .u32(u32::from(last.pos().rotations))
        .u32(last.pos().term)
        .bytes(&ts.term_key)
        .bytes(&ts.keeper_admin)
        .list(doors.iter().map(|x| x.as_slice()))
        .bytes(&p.read_auth)
        .u32(p.member_count)
        .u32(u32::from(p.pow_alone))
        .u32(u32::from(p.pow_with_token))
        .u32(u32::from(p.door_rate))
        .u32(u32::from(p.min_protocol))
        .bytes(&p.entitlement);
    Ok(w.done())
}

/// in: cid, offered descriptor, held descriptor (empty for none). Both are checked as ktk_descriptor_check.
/// out: newer u32 (1: take the offered one), dispute count? u32 (the count where the two lines split with a
/// transfer there: neither is newer, and the two steps there are an owner dispute to hold as evidence, 4.3)
pub(crate) fn descriptor_newer(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let offered = parse_for(&cid, r.bytes()?)?;
    let held = r.bytes()?;
    r.end()?;
    let mut w = Writer::default();
    if held.is_empty() {
        w.u32(1).bytes(&[]);
        return Ok(w.done());
    }
    let held = parse_for(&cid, held)?;
    if let Some(c) = offered.owner_dispute(&held) {
        w.u32(0).u32(u32::from(c));
        return Ok(w.done());
    }
    let newer = match offered.is_newer_than(&held) {
        Ok(()) => 1,
        Err(Error::NotNewer) => 0,
        Err(e) => return Err(e.into()),
    };
    w.u32(newer).bytes(&[]);
    Ok(w.done())
}

fn held(s: &Store, id: &[u8; 32]) -> Result<Entry, Code> {
    s.copies(id).first().cloned().ok_or(Error::NotHeld.into())
}

fn bare(mut e: Entry) -> Entry {
    e.trailer = Trailer::default();
    e
}

/// the owner start of the chain in force and each quorum start after it, in term order (11.2)
fn starts(s: &Store, st: &State) -> Result<Vec<Entry>, Code> {
    let mut out = Vec::new();
    for id in st.path.iter().rev() {
        let e = held(s, id)?;
        if e.etype() != types::TERM_START {
            continue;
        }
        let owner = TermStart::parse(&e.body)?.is_owner();
        out.push(e);
        if owner {
            out.reverse();
            return Ok(out);
        }
    }
    Err(Error::TermStart.into())
}

/// in: cid, store blob, now u64, term key seed (the term in force's, 16 otherwise), sequence u64 (one above
/// the last this term signed, 1 in a new term), list of 3 door key items (1,294 B each, yesterday, today,
/// tomorrow: ktk_door_key's third field), read-auth public keys (64: current, then previous), member count
/// u32 (rounded here, 11.2), door difficulty alone u32, beside a token u32, door rate u32, minimum protocol
/// u32, entitlement (up to 512 B). The genesis, every owner step the line holds (empty trailers) and the start
/// chain come from the store. Handed out only when it checks as a reader checks it. out: descriptor
pub(crate) fn descriptor_sign(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let blob = r.bytes()?;
    let now = r.u64()?;
    let tk = Keypair::from_seed(&Zeroizing::new(r.array()?));
    let seq = r.u64()?;
    let doors = r.list(3)?;
    let read_auth = r.array()?;
    let members = r.u32()?;
    let pow_alone = r.u8()?;
    let pow_with_token = r.u8()?;
    let door_rate = r.u16()?;
    let min_protocol = r.u8()?;
    let entitlement = r.bytes()?.to_vec();
    r.end()?;
    if doors.len() != 3 {
        return Err(crate::FRAMING);
    }
    let s = Store::from_bytes(blob, &cid)?;
    let st = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if st.frozen || st.term_key != Some(tk.public()) {
        return Err(Error::Signer.into());
    }
    let starts = starts(&s, &st)?;
    let pinned = TermStart::parse(&starts[0].body)?
        .owner
        .map(|o| o.pinned_rotation)
        .ok_or(Error::TermStart)?;
    let mut rotations = Vec::new();
    for k in 1..=usize::from(st.owners.newest) {
        let v = st.owners.versions.get(k).ok_or(Error::NotHeld)?;
        let id = match v.as_slice() {
            [one] => *one,
            more if more.contains(&pinned) => pinned,
            _ => return Err(Error::NotHeld.into()),
        };
        rotations.push(bare(held(&s, &id)?));
    }
    let mut keys = Vec::with_capacity(3);
    for b in doors {
        if b.len() != DOOR_KEY_LEN {
            return Err(crate::FRAMING);
        }
        keys.push(door_item(b)?);
    }
    let door_keys: [DoorKey; 3] = keys.try_into().map_err(|_| VALUE)?;
    let mut d = Descriptor {
        cid,
        seq,
        genesis: bare(held(&s, &st.genesis)?),
        rotations,
        starts,
        door_keys,
        profile: Profile {
            read_auth,
            member_count: round_count(members),
            pow_alone,
            pow_with_token,
            door_rate,
            min_protocol,
            entitlement,
        },
        sig: [0; 64],
    };
    let b = d.sign(&tk);
    parse_for(&cid, &b)?;
    Ok(Zeroizing::new(b))
}

/// a door key item as ktk_door_key makes it: kid, day, kem, public, signature
fn door_item(b: &[u8]) -> Result<DoorKey, Code> {
    let day = u32::from_be_bytes(b[8..12].try_into().expect("4 of 1,294"));
    let kem = u16::from_be_bytes(b[12..14].try_into().expect("2 of 1,294"));
    let public = b[14..14 + ktk::descriptor::XWING_PK].to_vec();
    if ktk::label::kid(&public) != b[..8] {
        return Err(Error::Signer.into());
    }
    let sig = b[DOOR_KEY_LEN - 64..].try_into().expect("64 of 1,294");
    Ok(DoorKey {
        day,
        kem,
        public,
        sig,
    })
}
