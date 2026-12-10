//! creating a community on the owner's device: the genesis from the owner seed (4.1, 4.2), and the mention
//! seed of a day from the keeper's own newest rekey (8.8), for join packets before the keeper holds a member
//! path. the owner chain's ml-dsa-65 public keys come from S here too (4.2); no ml-dsa signing key leaves
//! the key generation

use ktk::caps;
use ktk::digest::DAY;
use ktk::entry::Entry;
use ktk::epoch::{EpochKeys, tick_n};
use ktk::owner::{self, CommunityType, Genesis, PERIODS};
use ktk::sig::Keypair;
use ktk::tree::History;
use ktk::types::Er;
use ktk::{Error, rekey::KIND_REBUILD};
use zeroize::Zeroizing;

use crate::door::history;
use crate::tree::{Keeper, mode};
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE};

/// an ml-dsa-65 public key (FIPS 204, table 2)
pub(crate) const MLDSA65_PUBLIC: usize = owner::PQ_PUBLIC_LEN;
/// owner keys O_1 to O_64 of one chain (4.2)
const CHAIN: usize = 64;

fn community_type(x: u32) -> Result<CommunityType, Code> {
    Ok(match x {
        1 => CommunityType::PrivateTree,
        2 => CommunityType::Public,
        3 => CommunityType::Official,
        _ => return Err(VALUE),
    })
}

pub(crate) fn genesis(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let o0_seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let s: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let salt: [u8; 16] = r.array()?;
    let ctype = community_type(r.u32()?)?;
    let h = history(r.u32()?)?;
    let period = u16::try_from(r.u32()?).map_err(|_| Code::from(Error::Period))?;
    let pks = r.arrays::<MLDSA65_PUBLIC>(CHAIN)?;
    r.end()?;
    if pks.len() != CHAIN {
        return Err(crate::FRAMING);
    }
    let o0 = Keypair::from_seed(&o0_seed);
    let mut pq = [[0u8; 32]; CHAIN];
    for (r_k, pk) in pq.iter_mut().zip(&pks) {
        *r_k = owner::pq_hash(pk);
    }
    let heads = owner::seed_chain(&s, &salt, &o0.public(), &pq);
    let g = Genesis {
        owner_key: o0.public(),
        chain_head: heads[0],
        salt,
        community_type: ctype,
        history_on: h == History::On,
        period,
    };
    let e = owner::build_genesis(&g, &o0);
    let wire = e.encode();
    // the parser's rules hold for what is handed out: the period against the history mode, the key at issue
    let back = owner::check_genesis(&Entry::parse(&wire)?)?;
    debug_assert!(back == g);
    let mut w = Writer::default();
    w.bytes(&wire).bytes(&g.cid()).bytes(&e.id());
    Ok(w.done())
}

/// pk_1 to pk_64 (KeyGen_internal(q_k)) and r_1 to r_64 from S, the genesis salt and O_0
pub(crate) fn owner_pq_keys(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let s: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let salt: [u8; 16] = r.array()?;
    let o0 = r.array()?;
    r.end()?;
    let pks = owner::pq_publics(&s, &salt, &o0);
    let mut all = Vec::with_capacity(CHAIN * MLDSA65_PUBLIC);
    let mut rs = Vec::with_capacity(CHAIN * 32);
    for pk in &pks {
        all.extend_from_slice(pk);
        rs.extend_from_slice(&owner::pq_hash(pk));
    }
    let mut w = Writer::default();
    w.bytes(&all).bytes(&rs);
    Ok(w.done())
}

pub(crate) fn keeper_mention_seed(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::from_blob(r.bytes()?, &cid, m, h)?;
    let p = r.u32()?;
    let wire = r.bytes()?;
    let day = r.u32()?;
    r.end()?;
    let period_ok = match h {
        History::On => p == 0,
        History::Off => u16::try_from(p).is_ok_and(|x| PERIODS.contains(&x)),
    };
    if !period_ok {
        return Err(Error::Period.into());
    }
    let n = k.newest_rekey()?;
    // the rekey entry proves the time of the keeper's newest rekey: it must be that rekey
    let e = Entry::parse(wire)?;
    if e.id() != n.epoch {
        return Err(Error::NotHeld.into());
    }
    let made = e.header.prefix.time / DAY;
    let d = u64::from(day);
    let period = if d == made && n.kind == KIND_REBUILD {
        // a rebuild (also the first keying) restarts the day's seed at its own ER
        n.period
    } else if d > made {
        // the newest epoch was in force at 00:00:00 UTC of day d
        match h {
            History::On => 0,
            History::Off => u32::try_from(d * DAY / u64::from(p)).map_err(|_| Code::from(Error::Period))?,
        }
    } else {
        // the ER in force at the day's start is older than the keeper's newest rekey
        return Err(Error::NotHeld.into());
    };
    if period < n.period {
        return Err(Error::Period.into());
    }
    let root = tick_n(&cid, &n.root, period - n.period)?;
    let er = Er {
        epoch: n.epoch,
        period,
    };
    let keys = EpochKeys::derive(&root, &cid, &er);
    let mut w = Writer::default();
    w.bytes(&*keys.mention).bytes(&n.epoch).u32(period);
    Ok(w.done())
}

const _: () = assert!(CHAIN * MLDSA65_PUBLIC < caps::STATE_BLOB);
