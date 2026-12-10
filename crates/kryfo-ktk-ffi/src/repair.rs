//! the keeper after a void (8.2, 7.4): its tree is the voided branch's, so it rebuilds from the members the
//! resolved chain holds, resting on the resolved epoch. and the member's check of a continuity entry (10.3)

use std::collections::BTreeSet;

use ktk::bans::Bans;
use ktk::certificate::{self, Certificate};
use ktk::door::{self, ROLLOVER_LEN};
use ktk::entry::{Entry, types};
use ktk::epoch::open_history_link;
use ktk::fork::{self, State, Store};
use ktk::owner::Genesis;
use ktk::rekey::RekeyHeader;
use ktk::sig::{Keypair, check_key};
use ktk::tree::{History, KeeperTree, REPAIR_LIMIT};
use ktk::types::{Id, Pos};
use ktk::{Error, keeper};
use zeroize::Zeroizing;

use crate::door::history;
use crate::tree::{BackKeys, EntryFields, Keeper, input, mode, publish};
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE, rand};

/// a line the rebuild keeps: line head, live key, leaf u32
const LINE: usize = 68;

pub(crate) fn held(s: &Store, id: &Id) -> Result<Entry, Code> {
    s.copies(id).first().cloned().ok_or(Error::NotHeld.into())
}

/// a line the resolved chain does not keep: its head banned, frozen or named in the ban record, or its head
/// or live key shut out (removed, left, a voided rollover's old key: Amendments 39, 42, 43). the repair and
/// the certificates it seals with share it
pub(crate) fn line_out(
    bans: &Bans,
    named: &BTreeSet<[u8; 32]>,
    shut_out: &BTreeSet<&[u8]>,
    head: &[u8; 32],
    live: &[u8],
) -> bool {
    bans.is_banned(head) || named.contains(head) || shut_out.contains(&head[..]) || shut_out.contains(live)
}

/// where the rebuild goes: after the resolved head, on the resolved epoch, stamped at or above every
/// voided rekey the keeper's tree went through (Amendment 41)
struct Plan {
    st: State,
    pos: Pos,
    time: u64,
    period: u32,
    back: BackKeys,
    /// the keeper's rekeys after the resolved epoch: none when its tree is still on the resolved chain
    voided: u32,
}

/// the keeper's newest epoch back to the resolved one, through the store: each voided rekey's period
/// counts for the stamp, and with history on its history link gives the keys of the epoch before it, so
/// the rebuild's link goes on from the resolved epoch (8.1). an epoch the walk cannot reach is refused
fn plan(cid: &[u8; 32], h: History, k: &Keeper, s: &Store, now: u64) -> Result<Plan, Code> {
    let st = fork::resolve(s, now).ok_or(Error::NotHeld)?;
    if st.frozen || st.term_start.is_none() {
        return Err(VALUE);
    }
    if st.epoch == [0u8; 32] {
        return Err(Error::NotHeld.into());
    }
    let g = Genesis::parse(&held(s, &st.genesis)?.body)?;
    let last = k.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
    let mut back: BackKeys = match h {
        History::Off => None,
        History::On => Some(last.rekey().back_keys(cid, last.epoch)),
    };
    let mut hs = last.history_secret.clone();
    let mut id = last.epoch;
    let mut branch = Vec::new();
    while id != st.epoch {
        if id == [0u8; 32] || st.path.contains(&id) {
            return Err(Error::Epoch.into());
        }
        if branch.len() >= REPAIR_LIMIT {
            return Err(Error::Cap.into());
        }
        let e = held(s, &id)?;
        if e.etype() != types::REKEY || &e.header.prefix.cid != cid {
            return Err(VALUE);
        }
        let p = &e.header.prefix;
        branch.push((p.time, p.period));
        if h == History::On {
            let link = RekeyHeader::parse(&e.body)?.history_link.ok_or(VALUE)?;
            let (ck, before) = open_history_link(&hs, cid, &p.prev, &link)?;
            hs = before.clone();
            back = Some((ck, before));
        }
        id = p.epoch;
    }
    branch.reverse();
    // every other rekey off the resolved path counts too: members may have applied a voided branch this
    // keeper never went through (another device's keeping); one more than D ahead is cut by repair_stamp
    let mut branches = vec![branch.clone()];
    for x in s.ids() {
        if let Some(e) = s.copies(x).first()
            && e.etype() == types::REKEY
            && !st.path.contains(x)
        {
            branches.push(vec![(e.header.prefix.time, e.header.prefix.period)]);
        }
    }
    let stamp = keeper::repair_stamp(now, g.period, st.period, &branches);
    // never before the head: a start stamped forward (5.6) is in the stamp's period or below it
    let head = held(s, &st.head.id)?;
    let time = stamp.time.max(head.header.prefix.time);
    if g.period_of(time) != stamp.period {
        return Err(Error::Period.into());
    }
    let pos = Pos::new(
        st.head.pos.rotations,
        st.head.pos.term,
        st.head.pos.seq.checked_add(1).ok_or(VALUE)?,
    );
    Ok(Plan {
        st,
        pos,
        time,
        period: stamp.period,
        back,
        voided: branch.len() as u32,
    })
}

fn keeper_in(r: &mut Reader) -> Result<([u8; 32], u32, History, Keeper), Code> {
    let cid = r.array()?;
    let t = r.u32()?;
    let h = history(r.u32()?)?;
    let k = Keeper::from_blob(r.bytes()?, &cid, mode(t)?, h)?;
    Ok((cid, t, h, k))
}

pub(crate) fn keeper_repair_stamp(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, _, h, k) = keeper_in(&mut r)?;
    let store = r.bytes()?;
    let now = r.u64()?;
    r.end()?;
    let s = Store::from_bytes(store, &cid)?;
    let p = plan(&cid, h, &k, &s, now)?;
    let mut w = Writer::default();
    w.u32(p.period)
        .u64(p.time)
        .bytes(&p.pos.bytes())
        .bytes(&p.st.head.id)
        .bytes(&p.st.epoch)
        .u32(p.voided);
    Ok(w.done())
}

pub(crate) fn keeper_repair(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, t, h, k) = keeper_in(&mut r)?;
    let store = r.bytes()?;
    let now = r.u64()?;
    let floor = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let display_epoch = r.u32()?;
    // kept in the framing (ABI 4), ignored: publish derives the read-auth public key (8.5)
    let _: [u8; 32] = r.array()?;
    let record = r.bytes()?;
    let cap = k.tree.capacity() as usize;
    let lines = r.list(cap)?;
    let shut = r.bytes()?;
    r.end()?;
    if !shut.len().is_multiple_of(32) {
        return Err(crate::FRAMING);
    }
    let shut_out: BTreeSet<&[u8]> = shut.chunks_exact(32).collect();
    let bans = if record.is_empty() {
        Bans::default()
    } else {
        Bans::from_bytes(&cid, record)?
    };
    let named: BTreeSet<[u8; 32]> = bans.named().into_iter().collect();
    // every line kept is one the resolved chain still holds: no banned or named line head, no live key the
    // caller shuts out (removed, left, a voided rollover's old key: Amendments 39, 42, 43), one line a leaf
    let mut leaves = Vec::with_capacity(lines.len());
    for it in lines {
        if it.len() != LINE {
            return Err(crate::FRAMING);
        }
        let head: [u8; 32] = it[..32].try_into().expect("32 B");
        let live = &it[32..64];
        let leaf = u32::from_le_bytes(it[64..].try_into().expect("4 B"));
        if line_out(&bans, &named, &shut_out, &head, live) {
            return Err(VALUE);
        }
        leaves.push(leaf);
    }
    leaves.sort_unstable();
    if leaves.windows(2).any(|w| w[0] == w[1]) {
        return Err(VALUE);
    }
    let s = Store::from_bytes(store, &cid)?;
    let p = plan(&cid, h, &k, &s, now)?;
    let term = Keypair::from_seed(&seed);
    if p.st.term_key != Some(term.public()) {
        return Err(Error::Signer.into());
    }
    // the stored floor is the period signed at: at or above the stamp
    let period = p.period.max(floor);
    crate::keeper::at_floor(floor, period)?;
    let g = Genesis::parse(&held(&s, &p.st.genesis)?.body)?;
    let time = if period > p.period {
        p.time.max(u64::from(g.period) * u64::from(period))
    } else {
        p.time
    };
    let f = EntryFields {
        term,
        pos: p.pos,
        prev: p.st.head.id,
        time,
        epoch: p.st.epoch,
        period,
        display_epoch,
        floor,
    };
    let depth = k.tree.depth();
    let fresh = rand::keys(2 * cap - 1)?;
    let salt = rand::bytes::<16>()?;
    let (tree, x) = KeeperTree::rebuild_from(
        cid,
        mode(t)?,
        h,
        depth,
        &leaves,
        &fresh,
        &input(&f, &salt, &p.back),
    )?;
    // the digest window was the voided epoch's: the keeper opens a new one after this rekey
    let out = publish(
        &cid,
        Keeper {
            tree,
            last: None,
            window: None,
        },
        x,
        &f,
        &[],
    )?;
    // handed out only when the store takes it as the new head
    let mut o = Reader::new(&out);
    o.bytes()?;
    let wire = o.bytes()?;
    let mut s = s;
    s.insert_checked(wire, &p.st)?;
    let after = fork::resolve(&s, now).ok_or(Error::NotHeld)?;
    if after.head.id != Entry::parse(wire)?.id() {
        return Err(Error::Epoch.into());
    }
    Ok(out)
}

/// continuity plaintext: version, then the whole rollover
const CONTINUITY_LEN: usize = 1 + ROLLOVER_LEN;

/// 10.3 as a member checks another member's continuity entry: version 1, a rollover for this cid with its
/// three signatures, the old certificate for this cid and old Mc under the term key of its term, RK opening
/// its rollover commitment. any failure is Value
pub(crate) fn continuity_check(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid: [u8; 32] = r.array()?;
    let pt = r.bytes()?;
    let cert = r.bytes()?;
    let term = r.bytes()?;
    r.end()?;
    let q = continuity_of(&cid, pt, cert, term).map_err(|_| VALUE)?;
    let mut w = Writer::default();
    w.bytes(&q.old_mc)
        .bytes(&q.new_mc)
        .bytes(&q.new_rollover_commitment)
        .bytes(&q.new_mention_commitment);
    Ok(w.done())
}

fn continuity_of(cid: &[u8; 32], pt: &[u8], cert: &[u8], term: &[u8]) -> ktk::Result<door::Rollover> {
    if pt.len() != CONTINUITY_LEN || pt[0] != 1 || cert.len() != certificate::LEN {
        return Err(Error::Value);
    }
    let term: [u8; 32] = term.try_into().map_err(|_| Error::Value)?;
    check_key(&term)?;
    let door::Request::Rollover(q) = door::Request::parse(&pt[1..])? else {
        return Err(Error::Value);
    };
    let c = Certificate::parse(cert)?;
    if &q.cid != cid || &c.cid != cid || c.mc != q.old_mc {
        return Err(Error::Value);
    }
    if door::rollover_commitment(&q.rk) != c.rollover_commitment {
        return Err(Error::Value);
    }
    c.verify(&term)?;
    q.verify()?;
    Ok(q)
}
