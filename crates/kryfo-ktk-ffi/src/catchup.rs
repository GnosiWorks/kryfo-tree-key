//! catch-up (spec 9): the keeper's digest window and digest build, a member's catch-up through a digest's
//! wraps and missed-epoch list, the keys of a missed epoch and the checkpoint state

use std::collections::BTreeMap;

use ktk::checkpoint::{self as cp, Checkpoint, State};
use ktk::digest::{DIGEST_DAILY, DIGEST_RUNNING, DigestHeader, HEADER_LEN};
use ktk::entry::{self, Prefix, types};
use ktk::epoch::{self, EpochKeys, tick_n};
use ktk::part::{self, Part, TYPE_COVER, TYPE_DAILY, TYPE_MISSED, TYPE_RUNNING};
use ktk::sets::{SetKind, set_root};
use ktk::sig::Keypair;
use ktk::tree::{History, node_count};
use ktk::types::Er;
use ktk::window::{self, DigestIn, Window};
use ktk::wrap::{WRAP_LEN, Wrap};
use ktk::{Error, caps};
use zeroize::Zeroizing;

use crate::chain::{head_of, pos_of};
use crate::door::history;
use crate::tree::{Keeper, Member, Seeds, Start, mode, rekey_ref};
use crate::wire::{Reader, Writer};
use crate::{Code, FRAMING, Out, VALUE, rand};

/// parts one member call takes: top part 0, its bucket's wrap and cover parts, the list parts
const PARTS: usize = 256;
/// a missed-epoch list entry as 9.4 lays it out: epoch id, period u32 (big endian), root
const MISSED_ITEM: usize = 68;

pub(crate) fn keeper_in(r: &mut Reader) -> Result<([u8; 32], History, Keeper), Code> {
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::from_blob(r.bytes()?, &cid, m, h)?;
    Ok((cid, h, k))
}

pub(crate) fn keeper_window_open(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (_, _, mut k) = keeper_in(&mut r)?;
    let period = r.u32()?;
    r.end()?;
    let (epoch, _) = k.newest()?;
    k.window = Some(Window::open(&k.tree, epoch, period)?);
    Ok(k.encode())
}

pub(crate) fn keeper_digest(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, _, mut k) = keeper_in(&mut r)?;
    let floor = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let dtype = match r.u32()? {
        1 => DIGEST_DAILY,
        2 => DIGEST_RUNNING,
        _ => return Err(VALUE),
    };
    let end_time = r.u64()?;
    let end_head = head_of(&mut r)?;
    let period = r.u32()?;
    let checkpoint = r.array()?;
    r.end()?;
    crate::keeper::at_floor(floor, period)?;
    let (_, read_auth_seed) = k.newest()?;
    let w = k.window.as_ref().ok_or(Code::from(Error::NotHeld))?;
    let list = w.carries_list(dtype, end_time);
    let salt = rand::bytes::<16>()?;
    let x_w = rand::bytes::<32>()?;
    let throwaway = if list {
        rand::keys(w.seats(&k.tree)?)?
    } else {
        Zeroizing::new(Vec::new())
    };
    let term = Keypair::from_seed(&seed);
    let mut fl = floor;
    let b = w.build(
        &k.tree,
        DigestIn {
            dtype,
            end_time,
            end_head,
            build_period: period,
            salt: *salt,
            read_auth_seed: &read_auth_seed,
            checkpoint,
            x_w: list.then_some(&*x_w),
            throwaway,
        },
        |b| DigestHeader::build(b, &term, &mut fl),
    )?;
    if let Some(n) = b.next {
        k.window = Some(n);
    }
    let header = b.header.encode();
    let id = b.header.id();
    let parts = part::build_all(&cid, &id, end_time, &b.bodies, &header, &term)?;
    let mut w = Writer::default();
    w.bytes(&k.encode())
        .bytes(&header)
        .bytes(&id)
        .list(parts.iter().map(|p| p.as_slice()));
    if w.len() > crate::KTK_MAX_OUTPUT {
        return Err(Code(crate::KTK_ERR_OUTPUT_CAP));
    }
    Ok(w.done())
}

/// what the parts of one digest give a member, each part checked
struct Fetched {
    header: DigestHeader,
    wraps: Vec<Wrap>,
    cover: Vec<Wrap>,
    /// list part items by index
    lists: BTreeMap<u8, Vec<u8>>,
}

/// 52 B wrap items sorted by child, every child a node of the tree; a cover node may be the root
fn wrap_items(b: &[u8], depth: u8, low: u32) -> Result<Vec<Wrap>, Code> {
    let nodes = node_count(depth)?;
    let mut out: Vec<Wrap> = Vec::with_capacity(b.len() / WRAP_LEN);
    for c in b.chunks_exact(WRAP_LEN) {
        let child = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        if child < low || child > nodes {
            return Err(VALUE);
        }
        if out.last().is_some_and(|w| w.child >= child) {
            return Err(Error::Order.into());
        }
        out.push(Wrap {
            child,
            ct: c[4..].try_into().expect("48 B"),
        });
    }
    Ok(out)
}

/// spec 8.4 for a member: top part 0 carries the header (checked under the term key) and the leaf list;
/// every part is of this digest (object, window end), signed under the term key, its items as its type
/// fixes them and under the parts root
fn fetch(cid: &[u8; 32], term: &[u8; 32], top: &[u8], others: &[&[u8]]) -> Result<Fetched, Code> {
    let t = Part::parse(top)?;
    if !t.is_top0() || (t.ptype != TYPE_DAILY && t.ptype != TYPE_RUNNING) || t.prefix.len() < HEADER_LEN {
        return Err(VALUE);
    }
    let header = DigestHeader::parse(&t.prefix[..HEADER_LEN])?;
    if header.cid != *cid {
        return Err(Error::Cid.into());
    }
    header.verify(term)?;
    let id = header.id();
    let wrap_type = if header.dtype == DIGEST_DAILY {
        TYPE_DAILY
    } else {
        TYPE_RUNNING
    };
    let leaves = match &t.prefix[HEADER_LEN..] {
        [] => None,
        l => Some(part::parse_leaf_list(l, &header.parts_root, 0)?),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut f = Fetched {
        header,
        wraps: Vec::new(),
        cover: Vec::new(),
        lists: BTreeMap::new(),
    };
    let h = &f.header;
    for raw in std::iter::once(top).chain(others.iter().copied()) {
        let p = Part::parse(raw)?;
        if p.cid != *cid {
            return Err(Error::Cid.into());
        }
        if p.object != id || p.window_end != h.end_time {
            return Err(VALUE);
        }
        p.verify(term)?;
        if !seen.insert((p.ptype, p.bucket, p.index)) {
            return Err(Error::Order.into());
        }
        let items = p.items(p.item_size(0, h.list_len)?)?.concat();
        let leaf = part::leaf_hash(&items);
        let under = match &leaves {
            None => seen.len() == 1 && leaf == h.parts_root,
            Some(l) => l
                .iter()
                .any(|e| (e.ptype, e.bucket, e.index, e.hash) == (p.ptype, p.bucket, p.index, leaf)),
        };
        if !under {
            return Err(VALUE);
        }
        match p.ptype {
            x if x == wrap_type => f.wraps.extend(wrap_items(&items, h.depth, 2)?),
            TYPE_COVER => f.cover.extend(wrap_items(&items, h.depth, 1)?),
            TYPE_MISSED => {
                f.lists.insert(p.index, items);
            }
            _ => return Err(VALUE),
        }
    }
    f.wraps.sort_by_key(|w| w.child);
    f.cover.sort_by_key(|w| w.child);
    Ok(f)
}

pub(crate) fn member_digest(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let m = Member::parse(&cid, h, r.bytes()?)?;
    let term = r.array()?;
    let top = r.bytes()?;
    let others = r.list(PARTS)?;
    let entry = r.bytes()?;
    let entry_term = r.opt_array::<32>()?;
    r.end()?;
    let f = fetch(&cid, &term, top, &others)?;
    let d = &f.header;
    // never an older digest than the entry the member is at: its end head is at or after that position
    if d.end_head.pos < m.at {
        return Err(Error::Epoch.into());
    }
    let path = window::catch_up(&m.path, d, &f.wraps)?;
    // the end epoch's own rekey entry gives the chain position and signer follows() reads later
    let (at, kid, seeds) = if d.end_er.epoch == m.epoch {
        (m.at, m.kid, m.seeds.clone())
    } else {
        let key = entry_term.ok_or(Code::from(Error::NotHeld))?;
        let x = rekey_ref(&cid, &key, entry)?;
        if x.id != d.end_er.epoch || x.pos > d.end_head.pos {
            return Err(Error::Epoch.into());
        }
        // the end epoch's read-auth seed from the extras, sealed under R(end ER); the one before is the held
        // current only when that rekey replaced the member's own epoch
        let extras = d.open_extras(path.root())?;
        let previous = m
            .seeds
            .clone()
            .filter(|_| x.replaces == m.epoch)
            .map(|s| s.current);
        let seeds = Seeds {
            current: extras.read_auth_seed.clone(),
            previous,
        };
        (x.pos, x.kid, Some(seeds))
    };
    // R(start ER): from the start root the blob kept (9.4), else from a path still at the
    // start epoch at or below the start period; none after history on
    let sr = start_root(h, &m, d)?;
    // present throughout (9.4): held R(start ER), a cover node on the path
    let mut status = 0u32;
    let mut entries = Vec::new();
    if d.list {
        status = 2;
        if let Some(sr) = sr.as_ref().filter(|_| !f.cover.is_empty() && !f.lists.is_empty()) {
            match window::present_key(&path, d, &f.cover) {
                Ok(x_w) => {
                    if f.lists.keys().copied().ne(0..f.lists.len() as u8) {
                        return Err(VALUE);
                    }
                    let items: Vec<&[u8]> = f.lists.values().map(|x| x.as_slice()).collect();
                    entries = window::open_missed(d, sr, &x_w, &items)?;
                    status = 1;
                }
                Err(Error::NotHeld) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    // a daily digest closes the window and its end ER starts the next: keep that root; a running one leaves
    // the window open: keep its start root if the member held it, else nothing (an older one is of no use)
    let start = match (h, d.dtype) {
        (History::On, _) => None,
        (_, DIGEST_DAILY) => Some(Start {
            er: d.end_er,
            root: Zeroizing::new(*path.root()),
        }),
        _ => sr.map(|root| Start { er: d.start_er, root }),
    };
    let items: Vec<Zeroizing<Vec<u8>>> = entries
        .iter()
        .map(|e| {
            let mut v = Zeroizing::new(Vec::with_capacity(MISSED_ITEM));
            v.extend_from_slice(&e.epoch);
            v.extend_from_slice(&e.period.to_be_bytes());
            v.extend_from_slice(&*e.root);
            v
        })
        .collect();
    let mut w = Writer::default();
    w.bytes(
        &Member {
            path,
            epoch: d.end_er.epoch,
            at,
            kid,
            start,
            seeds,
        }
        .encode(),
    )
    .u32(status)
    .list(items.iter().map(|x| x.as_slice()));
    Ok(w.done())
}

/// R(start ER) of a digest's window for a member going in: the kept start root ticked forward when it is of
/// the start epoch at or below the start period, else the path's own while it still holds that (9.4)
fn start_root(h: History, m: &Member, d: &DigestHeader) -> Result<Option<Zeroizing<[u8; 32]>>, Code> {
    if h == History::On {
        return Ok(None);
    }
    let p = d.start_er.period;
    // a kept root too far back to tick is of no use: the path's own rule, or none
    if let Some(s) = m
        .start
        .as_ref()
        .filter(|s| s.er.epoch == d.start_er.epoch && s.er.period <= p)
        && let Ok(r) = tick_n(&d.cid, &s.root, p - s.er.period)
    {
        return Ok(Some(r));
    }
    if m.epoch == d.start_er.epoch && m.path.period() <= p {
        return Ok(Some(window::start_root(&m.path, d)?));
    }
    Ok(None)
}

pub(crate) fn missed_keys(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let item: Zeroizing<[u8; MISSED_ITEM]> = Zeroizing::new(r.array()?);
    let period = r.u32()?;
    let rooms = r.arrays::<16>(crate::keys::ROOMS)?;
    r.end()?;
    let epoch: [u8; 32] = item[..32].try_into().expect("32 B");
    let at = u32::from_be_bytes(item[32..36].try_into().expect("4 B"));
    let root: Zeroizing<[u8; 32]> = Zeroizing::new(item[36..].try_into().expect("32 B"));
    if h == History::On && (at != 0 || period != 0) {
        return Err(Error::Period.into());
    }
    if period < at {
        return Err(Error::Period.into());
    }
    let rp = tick_n(&cid, &root, period - at)?;
    let er = Er { epoch, period };
    let k = EpochKeys::derive(&rp, &cid, &er);
    let rk: Vec<Zeroizing<[u8; 32]>> = rooms
        .iter()
        .map(|id| epoch::room_key(&rp, &cid, id, &er))
        .collect();
    let mut w = Writer::default();
    w.bytes(&*k.content)
        .bytes(&*k.log)
        .bytes(&*k.mention)
        .list(rk.iter().map(|x| &x[..]));
    Ok(w.done())
}

/// the four sets as the app keeps them: items as 9.2 lays them out, each set by bytes with no repeats
fn state_in(r: &mut Reader) -> Result<State, Code> {
    let cap = caps::STATE_BLOB / 32;
    let mut s = State::default();
    let ascending = |l: &[&[u8]]| l.windows(2).all(|x| x[0] < x[1]);
    let roles = r.list(cap)?;
    let settings = r.list(cap)?;
    let bans = r.list(cap)?;
    let timeouts = r.list(cap)?;
    if ![&roles, &settings, &bans, &timeouts].iter().all(|l| ascending(l)) {
        return Err(Error::Order.into());
    }
    for x in roles {
        let a: &[u8; 65] = x.try_into().map_err(|_| FRAMING)?;
        let role = a[32];
        if !(2..=5).contains(&role) {
            return Err(VALUE);
        }
        s.roles.insert(
            a[..32].try_into().expect("32 B"),
            (role, a[33..].try_into().expect("32 B")),
        );
    }
    for x in settings {
        if x.len() < 5 {
            return Err(FRAMING);
        }
        let field = u16::from_be_bytes([x[0], x[1]]);
        let n = usize::from(u16::from_be_bytes([x[2], x[3]]));
        if x.len() != 4 + n || n > caps::SETTING_VALUE {
            return Err(FRAMING);
        }
        if s.settings.insert(field, x[4..].to_vec()).is_some() {
            return Err(Error::Order.into());
        }
    }
    for x in bans {
        let a: &[u8; 33] = x.try_into().map_err(|_| FRAMING)?;
        if !(1..=2).contains(&a[32]) {
            return Err(VALUE);
        }
        s.bans.insert((a[..32].try_into().expect("32 B"), a[32]));
    }
    for x in timeouts {
        let a: &[u8; 40] = x.try_into().map_err(|_| FRAMING)?;
        let end = u64::from_be_bytes(a[32..].try_into().expect("8 B"));
        if s.timeouts
            .insert(a[..32].try_into().expect("32 B"), end)
            .is_some()
        {
            return Err(Error::Order.into());
        }
    }
    Ok(s)
}

pub(crate) fn checkpoint_read(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let plain = r.bytes()?;
    let time = r.u64()?;
    let before = state_in(&mut r)?;
    r.end()?;
    let c = Checkpoint::parse(plain)?;
    let s = before.catch_up(&c, time)?;
    let mut w = Writer::default();
    w.bytes(&c.previous).u32(u32::from(c.depth));
    state_out(&mut w, &s);
    Ok(w.done())
}

/// the four lists of a state as checkpoint_read hands them out
fn state_out<'a>(w: &'a mut Writer, s: &State) -> &'a mut Writer {
    let (ro, se, ba, ti) = (
        s.role_items(),
        s.setting_items(),
        s.ban_items(),
        s.timeout_items(),
    );
    w.list(ro.iter().map(|x| x.as_slice()))
        .list(se.iter().map(|x| x.as_slice()))
        .list(ba.iter().map(|x| x.as_slice()))
        .list(ti.iter().map(|x| x.as_slice()))
}

pub(crate) fn keeper_checkpoint(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let (cid, _, k) = keeper_in(&mut r)?;
    let floor = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let pos = pos_of(&r.array()?)?;
    let prev = r.array()?;
    let time = r.u64()?;
    let period = r.u32()?;
    let previous: [u8; 32] = r.array()?;
    let before = state_in(&mut r)?;
    let now = state_in(&mut r)?;
    let removed = r.list(caps::STATE_BLOB / 32)?;
    r.end()?;
    crate::keeper::at_floor(floor, period)?;
    // the term key signs at seq 1 and up; with nothing written since the previous checkpoint there is none
    if pos.seq == 0 || (previous != [0; 32] && prev == previous) {
        return Err(VALUE);
    }
    if removed.iter().any(|x| x.len() != 32) {
        return Err(FRAMING);
    }
    if !removed.windows(2).all(|x| x[0] < x[1]) {
        return Err(Error::Order.into());
    }
    // the epoch in force after prev is the newest rekey's; its root at the period gives the log key
    let (epoch, _) = k.newest()?;
    let (c, state) = cp::write(
        previous,
        &before,
        &now,
        set_root(SetKind::Removed, &removed),
        k.tree.depth(),
        time,
    )?;
    let pt = Zeroizing::new(c.encode()?);
    let er = Er { epoch, period };
    let root = k.tree.key_at(1, period)?;
    let log = EpochKeys::derive(&root, &cid, &er).log;
    let salt = rand::bytes::<16>()?;
    let term = Keypair::from_seed(&seed);
    let prefix = Prefix {
        etype: types::CHECKPOINT,
        flags: 0,
        cid,
        pos,
        prev,
        time,
        epoch,
        period,
        signer: term.kid(),
    };
    let e = entry::build_sealed(prefix, &log, &salt, &pt, &term);
    // it opens under the log key of its (epoch, period), as a member opens it
    if *entry::open_body(&log, &e.header, &e.body)? != *pt {
        return Err(VALUE);
    }
    let mut w = Writer::default();
    w.bytes(&e.encode()).bytes(&e.id()).u32(u32::from(c.complete));
    state_out(&mut w, &state);
    Ok(w.done())
}
