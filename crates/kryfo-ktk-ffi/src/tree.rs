//! the key tree: a member's path and the keeper's tree, each as a blob in and out of every call

use ktk::certificate::{self, Certificate};
use ktk::codec;
use ktk::door::{JoinPacket, PacketInput, PostKey, Request};
use ktk::entry::{self, Entry, Prefix, Trailer, types};
use ktk::rekey::{KIND_GROW, KIND_PATH, KIND_REBUILD, KIND_REPAIR, RekeyHeader};
use ktk::sig::Keypair;
use ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput, RekeyRef, capacity};
use ktk::types::{Er, Pos};
use ktk::window::Window;
use ktk::wrap::{self, REPAIR_WRAP_LEN, RepairWrap, Wrap};
use ktk::xwing::{self, PUBLIC_LEN, RAND_LEN};
use ktk::{Error, caps, label};
use zeroize::Zeroizing;

use crate::chain::{PAGE, head_of, pos_of};
use crate::door::{history, text};
use crate::wire::{Reader, Writer};
use crate::{Code, Out, VALUE, rand};

/// parts one member call takes: the top part and its bucket's parts, with room to spare
const PARTS: usize = 256;

pub(crate) fn mode(x: u32) -> Result<Mode, Code> {
    Ok(Mode::from_community_type(u8::try_from(x).map_err(|_| VALUE)?)?)
}

/// the ffi's member blob version: the core's path blob, the epoch the path is at, that epoch's chain
/// position and the kid of the term key that signed it
const MEMBER_BLOB: u32 = 1;
/// version 1 and the root kept at the open digest window's start (9.4, history off only)
const MEMBER_BLOB_START: u32 = 2;
/// version 1, then the read-auth seeds (8.5): the current one and the one before, or an empty field
const MEMBER_BLOB_RA: u32 = 3;
/// version 2, then the read-auth seeds as version 3
const MEMBER_BLOB_START_RA: u32 = 4;

/// the read-auth seeds a member holds: of the rekey its epoch came from, and of the one before when it saw
/// that one too. the descriptor lists both keys (11.2); a relay takes either. derived once, at the rekey's
/// own period: the root ticks after, so they live in the blob
#[derive(Clone)]
pub(crate) struct Seeds {
    pub(crate) current: Zeroizing<[u8; 32]>,
    pub(crate) previous: Option<Zeroizing<[u8; 32]>>,
}

impl Seeds {
    /// the seed of a rekey just applied: the root at its period, its salt; the held current moves back one
    /// when the rekey replaces the member's own epoch, else nothing is known of the one before
    pub(crate) fn next(
        cid: &[u8; 32],
        root: &[u8; 32],
        salt: &[u8; 16],
        held: Option<Seeds>,
        follows: bool,
    ) -> Self {
        Seeds {
            current: ktk::epoch::read_auth_seed(root, salt, cid),
            previous: held.filter(|_| follows).map(|s| s.current),
        }
    }
}

/// R(start ER) of the open digest window as a member last saw it start: set only from a digest header (a
/// daily digest's end ER starts the next window), kept until the member applies that window's daily digest
/// (9.4). the list key needs it; the cover wrap still decides who is present
pub(crate) struct Start {
    pub(crate) er: Er,
    pub(crate) root: Zeroizing<[u8; 32]>,
}

/// a member's path, the id of the epoch it holds the keys of and the chain position of that epoch's entry
/// (for a joiner, the head its packet names). a path or grow rekey applies only on that epoch (spec 5, header
/// offset 89: a rekey names the epoch it replaces). a repair or a rebuild may also rest on another branch:
/// after a void it replaces the base's epoch while the member holds a voided one (outline FK-6, TK-9), so it
/// is taken in a later (rotations, term) than the member's entry, or in the same one under another term key
/// (6.1). an older genuine rekey stays refused
pub(crate) struct Member {
    pub(crate) path: MemberPath,
    pub(crate) epoch: [u8; 32],
    pub(crate) at: Pos,
    /// kid of the term key that signed that entry (for a joiner, its packet)
    pub(crate) kid: [u8; 8],
    /// the open window's start root (blob version 2); none with history on, for a joiner, or before the
    /// member's first daily digest
    pub(crate) start: Option<Start>,
    /// none in a version 1 or 2 blob, until its next rekey, join or a digest that moves its epoch
    pub(crate) seeds: Option<Seeds>,
}

impl Member {
    pub(crate) fn parse(cid: &[u8; 32], h: History, b: &[u8]) -> Result<Self, Code> {
        let blob = |_| Code::from(Error::Blob);
        let mut r = Reader::new(b);
        let version = r.u32().map_err(blob)?;
        let (has_start, has_seeds) = match version {
            MEMBER_BLOB => (false, false),
            MEMBER_BLOB_START => (true, false),
            MEMBER_BLOB_RA => (false, true),
            MEMBER_BLOB_START_RA => (true, true),
            _ => return Err(Error::Blob.into()),
        };
        if has_start && h != History::Off {
            return Err(Error::Blob.into());
        }
        let path = MemberPath::from_bytes(cid, h, r.bytes().map_err(blob)?)?;
        let epoch = r.array().map_err(blob)?;
        let at = pos_of(&r.array().map_err(blob)?)?;
        let kid = r.array().map_err(blob)?;
        let start = if has_start {
            let epoch = r.array().map_err(blob)?;
            let period = r.u32().map_err(blob)?;
            let root = Zeroizing::new(r.array().map_err(blob)?);
            Some(Start {
                er: Er { epoch, period },
                root,
            })
        } else {
            None
        };
        let seeds = if has_seeds {
            let current = Zeroizing::new(r.array().map_err(blob)?);
            let previous = r.opt_array().map_err(blob)?.map(Zeroizing::new);
            Some(Seeds { current, previous })
        } else {
            None
        };
        r.end().map_err(blob)?;
        Ok(Member {
            path,
            epoch,
            at,
            kid,
            start,
            seeds,
        })
    }

    /// version 1 bytes unless a start root or seeds are kept, so a flow without digests never sees a start
    /// root and an old blob not yet moved on keeps its version
    pub(crate) fn encode(&self) -> Out {
        let mut w = Writer::default();
        let version = match (self.start.is_some(), self.seeds.is_some()) {
            (false, false) => MEMBER_BLOB,
            (true, false) => MEMBER_BLOB_START,
            (false, true) => MEMBER_BLOB_RA,
            (true, true) => MEMBER_BLOB_START_RA,
        };
        w.u32(version)
            .bytes(&self.path.to_bytes())
            .bytes(&self.epoch)
            .bytes(&self.at.bytes())
            .bytes(&self.kid);
        if let Some(s) = &self.start {
            w.bytes(&s.er.epoch).u32(s.er.period).bytes(&*s.root);
        }
        if let Some(s) = &self.seeds {
            w.bytes(&*s.current)
                .opt(s.previous.as_ref().map(|p| p.as_slice()));
        }
        w.done()
    }
}

/// the rekey entry a member applies: its header, the reference the wraps were made under, the epoch it
/// replaces and its own id. the entry is checked under the term key here, before any key work: a member who
/// holds the root cannot forge one
pub(crate) struct Checked {
    hd: RekeyHeader,
    pub(crate) rr: RekeyRef,
    pub(crate) replaces: [u8; 32],
    pub(crate) id: [u8; 32],
    term: u32,
    pub(crate) pos: Pos,
    pub(crate) kid: [u8; 8],
}

impl Checked {
    /// whether this rekey may move the member on: the one that replaces its epoch, or a repair or rebuild at
    /// no lower period that rescues it from a void: in a later (rotations, term) than the member's entry, or
    /// at the same one under another term key (spec 6.1, rank case 1: an owner start outranks a quorum start
    /// of its term, whose entries are repaired like voided ones). two entries of one term under one key are
    /// both void with what follows them (FK-1, FK-4): a sibling under the member's own key never rescues
    fn follows(&self, m: &Member) -> bool {
        if self.replaces == m.epoch {
            return true;
        }
        let (at, here) = ((m.at.rotations, m.at.term), (self.pos.rotations, self.pos.term));
        matches!(self.hd.kind, KIND_REPAIR | KIND_REBUILD)
            && rescues(here, &self.kid, at, &m.kid)
            && self.rr.period >= m.path.period()
    }
}

/// spec 6.1 read as: a start that is not the owner's may also rescue at one (rotations, term), as a quorum
/// start left counting by a rotation that voids the owner start or the other quorum start. false keeps the
/// same-term rescue out entirely; owner-only would need the start kind in the member blob
pub(crate) const SAME_TERM_OTHER_KEY: bool = true;

/// a repair or rebuild at `here` under the key `kid` may move a member whose entry is at `at` under `own`:
/// a later (rotations, term), or the same one under another term key. one term key never rescues from
/// itself: two of its entries at one term are both void (FK-1, FK-4)
pub(crate) fn rescues(here: (u16, u32), kid: &[u8; 8], at: (u16, u32), own: &[u8; 8]) -> bool {
    here > at || (SAME_TERM_OTHER_KEY && here == at && kid != own)
}

pub(crate) fn rekey_ref(cid: &[u8; 32], term: &[u8; 32], wire: &[u8]) -> Result<Checked, Code> {
    let e = Entry::parse(wire)?;
    let p = &e.header.prefix;
    if &p.cid != cid {
        return Err(Error::Cid.into());
    }
    e.verify_sig(term)?;
    if e.etype() != types::REKEY {
        return Err(VALUE);
    }
    let hd = RekeyHeader::parse(&e.body)?;
    let rr = RekeyRef::new(&hd, p.prev, p.period);
    Ok(Checked {
        hd,
        rr,
        replaces: p.epoch,
        id: e.id(),
        term: p.pos.term,
        pos: p.pos,
        kid: p.signer,
    })
}

/// RFC 6962 tree hash over leaf hashes
fn mth_of(l: &[[u8; 32]]) -> [u8; 32] {
    match l.len() {
        0 => label::h(&[]),
        1 => l[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            label::h(&[&[1u8], &mth_of(&l[..k]), &mth_of(&l[k..])])
        }
    }
}

const LEAF_ITEM: usize = 35;
const PART_WRAPS: u8 = 1;

/// spec 8.4: a part counts only with its items under the signed parts root, through the leaf list of top
/// part 0. each part comes as bucket u32, index u32, count u32, items; the items of the parts are returned.
/// with cover, the member's bucket: every wrap part the list names at the top and at that bucket must be
/// given (a repair wraps a fresh node under its children's old versions, so a withheld part would leave a
/// stale node on a path that still opens the root)
fn checked_parts<'a>(
    hd: &RekeyHeader,
    list: &[u8],
    parts: &[&'a [u8]],
    cover: Option<u8>,
) -> Result<Vec<&'a [u8]>, Code> {
    if !list.len().is_multiple_of(LEAF_ITEM) {
        return Err(crate::FRAMING);
    }
    let entries: Vec<&[u8]> = list.chunks_exact(LEAF_ITEM).collect();
    let n = usize::from(hd.part_count);
    let hashes: Vec<[u8; 32]> = entries.iter().map(|e| e[3..].try_into().expect("32 B")).collect();
    match n {
        0 => return Err(VALUE),
        1 if !entries.is_empty() => return Err(VALUE),
        1 => {}
        _ if entries.len() != n => return Err(VALUE),
        _ => {
            if mth_of(&hashes) != hd.parts_root {
                return Err(Error::Value.into());
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        let mut r = Reader::new(p);
        let bucket = r.u8()?;
        let index = r.u8()?;
        let _count = r.u32()?;
        let items = r.bytes()?;
        r.end()?;
        if !seen.insert((bucket, index)) {
            return Err(Error::Order.into());
        }
        let leaf = label::h(&[&[0u8], items]);
        let ok = if n == 1 {
            leaf == hd.parts_root && (cover.is_none() || (bucket, index) == (wrap::TOP, 0))
        } else {
            entries
                .iter()
                .any(|e| e[0] == PART_WRAPS && e[1] == bucket && e[2] == index && e[3..] == leaf)
        };
        if !ok {
            return Err(Error::Value.into());
        }
        out.push(items);
    }
    if let Some(b) = cover {
        let missing = if n == 1 {
            !seen.contains(&(wrap::TOP, 0))
        } else {
            entries.iter().any(|e| {
                e[0] == PART_WRAPS && (e[1] == wrap::TOP || e[1] == b) && !seen.contains(&(e[1], e[2]))
            })
        };
        if missing {
            return Err(Error::NotHeld.into());
        }
    }
    Ok(out)
}

fn wraps(parts: &[&[u8]], depth: u8) -> Result<Vec<Wrap>, Code> {
    let mut out = Vec::new();
    for p in parts {
        out.extend(wrap::parse_items(p, depth)?);
    }
    Ok(out)
}

/// repair wraps from the items of checked parts: 56 B each, in the order of 8.3 whatever order the parts
/// came in (child, hint, then ciphertext: the bytes of the item)
fn repair_wraps(items: &[&[u8]]) -> Result<Vec<RepairWrap>, Code> {
    let mut all: Vec<&[u8]> = Vec::new();
    for p in items {
        if !p.len().is_multiple_of(REPAIR_WRAP_LEN) {
            return Err(Error::Truncated.into());
        }
        all.extend(p.chunks_exact(REPAIR_WRAP_LEN));
    }
    all.sort_unstable();
    Ok(all
        .into_iter()
        .map(|c| RepairWrap {
            child: u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
            hint: c[4..8].try_into().expect("4 B"),
            ct: c[8..].try_into().expect("48 B"),
        })
        .collect())
}

pub(crate) fn member_info(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let m = Member::parse(&cid, h, r.bytes()?)?;
    r.end()?;
    let p = &m.path;
    let mut w = Writer::default();
    w.u32(p.leaf())
        .u32(u32::from(p.depth()))
        .u32(p.period())
        .u32(u32::from(p.bucket()))
        .bytes(&m.epoch)
        .bytes(&m.at.bytes());
    Ok(w.done())
}

pub(crate) fn member_apply(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let m = Member::parse(&cid, h, r.bytes()?)?;
    let term = r.array()?;
    let x = rekey_ref(&cid, &term, r.bytes()?)?;
    let list = r.bytes()?;
    let parts = r.list(PARTS)?;
    r.end()?;
    // only the rekey that replaces the epoch this member is at: never an older one again
    if !x.follows(&m) {
        return Err(Error::Epoch.into());
    }
    let path = match x.hd.kind {
        KIND_PATH | KIND_GROW => {
            let items = checked_parts(&x.hd, list, &parts, None)?;
            m.path.apply(&x.rr, &wraps(&items, x.hd.depth)?)?
        }
        KIND_REPAIR => {
            let items = checked_parts(&x.hd, list, &parts, Some(m.path.bucket()))?;
            m.path.apply_repair(&x.rr, &repair_wraps(&items)?)?
        }
        // a rebuild comes with the member's seal: ktk_member_rebuilt
        _ => return Err(VALUE),
    };
    // the path is at the rekey's period here, before any tick
    let seeds = Seeds::next(&cid, path.root(), &x.rr.salt, m.seeds, x.replaces == m.epoch);
    Ok(Member {
        path,
        epoch: x.id,
        at: x.pos,
        kid: x.kid,
        start: m.start,
        seeds: Some(seeds),
    }
    .encode())
}

pub(crate) fn member_rebuilt(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let first = match r.u32()? {
        0 => false,
        1 => true,
        _ => return Err(VALUE),
    };
    let term = r.array()?;
    let pseudonym: [u8; 32] = r.array()?;
    let held = match r.bytes()? {
        [] => None,
        b => Some(Member::parse(&cid, h, b)?),
    };
    let x = rekey_ref(&cid, &term, r.bytes()?)?;
    let leaf = r.u32()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let item = r.bytes()?;
    let list = r.bytes()?;
    let parts = r.list(PARTS)?;
    r.end()?;
    // the rebuild replaces the epoch the member is at; with no path yet, only the tree's first keying, which
    // replaces no epoch
    match &held {
        Some(m) if !x.follows(m) || x.rr.period < m.path.period() => return Err(Error::Epoch.into()),
        None if x.replaces != [0u8; 32] => return Err(Error::Epoch.into()),
        _ => {}
    }
    let items = checked_parts(&x.hd, list, &parts, None)?;
    let (leaf_key, cert) = xwing::open_rebuild(&seed, &cid, &x.rr.prev, leaf, item)?;
    // the certificate is the term key's, issued in the rebuild's term (10.6), for this community and this
    // member's pseudonym
    let c = Certificate::parse(&cert)?;
    if c.cid != cid {
        return Err(Error::Cid.into());
    }
    c.verify(&term)?;
    if c.mc != pseudonym || c.term != x.term {
        return Err(VALUE);
    }
    let ws = wraps(&items, x.hd.depth)?;
    let path = if first {
        MemberPath::from_first_keying(cid, h, &x.rr, leaf, &leaf_key, &ws)?
    } else {
        MemberPath::from_rebuild(cid, h, &x.rr, leaf, &leaf_key, &ws)?
    };
    let seeds = match held {
        Some(m) => {
            let follows = x.replaces == m.epoch;
            Seeds::next(&cid, path.root(), &x.rr.salt, m.seeds, follows)
        }
        None => Seeds::next(&cid, path.root(), &x.rr.salt, None, false),
    };
    let mut w = Writer::default();
    w.bytes(
        &Member {
            path,
            epoch: x.id,
            at: x.pos,
            kid: x.kid,
            // a rebuild in the window: the digest comes without the list (9.1)
            start: None,
            seeds: Some(seeds),
        }
        .encode(),
    )
    .bytes(&cert);
    Ok(w.done())
}

pub(crate) fn member_advance(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let m = Member::parse(&cid, h, r.bytes()?)?;
    let p = r.u32()?;
    r.end()?;
    Ok(Member {
        path: m.path.advance(p)?,
        epoch: m.epoch,
        at: m.at,
        kid: m.kid,
        start: m.start,
        seeds: m.seeds,
    }
    .encode())
}

/// in: cid, history, member blob. out: the read-auth seed, sk and x-only public key (8.5) of the rekey the
/// member's epoch came from, then of the one before (three empty fields when the member never saw it). a
/// version 1 or 2 blob holds none: NotHeld until its next rekey, join or a digest that moves its epoch
pub(crate) fn member_read_auth(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let h = history(r.u32()?)?;
    let m = Member::parse(&cid, h, r.bytes()?)?;
    r.end()?;
    let s = m.seeds.ok_or(Code::from(Error::NotHeld))?;
    let mut w = Writer::default();
    for seed in [Some(&s.current), s.previous.as_ref()] {
        match seed {
            Some(seed) => {
                let (sk, pk) = ktk::epoch::read_auth_key(seed, &cid);
                w.bytes(&**seed).bytes(&*sk).bytes(&pk);
            }
            None => {
                w.bytes(&[]).bytes(&[]).bytes(&[]);
            }
        }
    }
    Ok(w.done())
}

/// what the keeper keeps of its newest rekey: what a join packet, a rebuild seal and the next history link
/// need. no wraps
pub(crate) struct Last {
    kind: u8,
    depth: u8,
    period: u32,
    prev: [u8; 32],
    root: Zeroizing<[u8; 32]>,
    read_auth_seed: Zeroizing<[u8; 32]>,
    pub(crate) history_secret: Zeroizing<[u8; 32]>,
    pub(crate) epoch: [u8; 32],
    /// the term the rekey entry was signed in: a rebuild's certificates are issued in it (10.6)
    term: u32,
}

const LAST_LEN: usize = 2 + 4 + 5 * 32 + 4;
/// the ffi's keeper blob version: the core's tree blob, then the newest rekey
const KEEPER_BLOB: u32 = 1;
/// the keeper blob with a digest window after the newest rekey (ktk_keeper_window_open): every call that
/// takes a keeper blob reads both and gives back the version it was given, so an ABI 2 flow keeps its bytes
const KEEPER_BLOB_WINDOW: u32 = 2;

impl Last {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(LAST_LEN));
        v.push(self.kind);
        v.push(self.depth);
        v.extend_from_slice(&self.period.to_be_bytes());
        v.extend_from_slice(&self.prev);
        v.extend_from_slice(&*self.root);
        v.extend_from_slice(&*self.read_auth_seed);
        v.extend_from_slice(&*self.history_secret);
        v.extend_from_slice(&self.epoch);
        v.extend_from_slice(&self.term.to_be_bytes());
        v
    }

    fn parse(b: &[u8]) -> Result<Self, Code> {
        if b.len() != LAST_LEN {
            return Err(Error::Blob.into());
        }
        let mut r = codec::Reader::new(b);
        let l = Last {
            kind: r.u8()?,
            depth: r.u8()?,
            period: r.u32()?,
            prev: r.array()?,
            root: Zeroizing::new(r.array()?),
            read_auth_seed: Zeroizing::new(r.array()?),
            history_secret: Zeroizing::new(r.array()?),
            epoch: r.array()?,
            term: r.u32()?,
        };
        r.finish()?;
        Ok(l)
    }

    /// a rekey for JoinPacket::build: the fields it reads, the rest empty
    pub(crate) fn rekey(&self) -> Rekey {
        Rekey {
            kind: self.kind,
            depth: self.depth,
            period: self.period,
            salt: [0; 16],
            prev: self.prev,
            wraps: Vec::new(),
            parts: Vec::new(),
            parts_root: [0; 32],
            root: self.root.clone(),
            kcv: [0; 16],
            read_auth_seed: self.read_auth_seed.clone(),
            history_secret: self.history_secret.clone(),
            history_link: None,
            repair_wraps: Vec::new(),
            voided: Vec::new(),
            fresh: Vec::new(),
            repair_parts: 0,
        }
    }
}

pub(crate) struct Keeper {
    pub(crate) tree: KeeperTree,
    pub(crate) last: Option<Last>,
    /// the digest window since the last daily digest, from ktk_keeper_window_open on (blob version 2)
    pub(crate) window: Option<Window>,
}

impl Keeper {
    fn read(r: &mut Reader, cid: &[u8; 32], mode: Mode, h: History) -> Result<Self, Code> {
        Self::from_blob(r.bytes()?, cid, mode, h)
    }

    pub(crate) fn from_blob(blob: &[u8], cid: &[u8; 32], mode: Mode, h: History) -> Result<Self, Code> {
        let mut b = Reader::new(blob);
        let version = b.u32()?;
        if version != KEEPER_BLOB && version != KEEPER_BLOB_WINDOW {
            return Err(Error::Blob.into());
        }
        let tree = KeeperTree::from_bytes(cid, mode, h, b.bytes()?)?;
        let last = match b.bytes()? {
            [] => None,
            x => Some(Last::parse(x)?),
        };
        let window = match version {
            KEEPER_BLOB_WINDOW => {
                let w = Window::from_bytes(h, b.bytes().map_err(|_| Code::from(Error::Blob))?)?;
                // a window is kept at the tree's depth, after a rekey
                if w.depth() != tree.depth() || last.as_ref().is_none_or(|l| &l.epoch != w.epoch()) {
                    return Err(Error::Blob.into());
                }
                Some(w)
            }
            _ => None,
        };
        b.end().map_err(|_| Code::from(Error::Blob))?;
        Ok(Keeper { tree, last, window })
    }

    pub(crate) fn encode(&self) -> Out {
        let mut w = Writer::default();
        let version = if self.window.is_some() {
            KEEPER_BLOB_WINDOW
        } else {
            KEEPER_BLOB
        };
        w.u32(version).bytes(&self.tree.to_bytes());
        match &self.last {
            Some(l) => w.bytes(&l.encode()),
            None => w.bytes(&[]),
        };
        if let Some(x) = &self.window {
            w.bytes(&x.to_bytes());
        }
        w.done()
    }

    /// the newest rekey's kind, period, epoch id and root at that period (NotHeld before the first keying)
    pub(crate) fn newest_rekey(&self) -> Result<NewestRekey, Code> {
        let l = self.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
        Ok(NewestRekey {
            kind: l.kind,
            period: l.period,
            epoch: l.epoch,
            root: l.root.clone(),
        })
    }

    /// the newest rekey's entry id and read-auth seed (NotHeld before the first keying)
    pub(crate) fn newest(&self) -> Result<([u8; 32], Zeroizing<[u8; 32]>), Code> {
        let l = self.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
        Ok((l.epoch, l.read_auth_seed.clone()))
    }
}

/// what ktk_keeper_mention_seed reads of the keeper's newest rekey
pub(crate) struct NewestRekey {
    pub(crate) kind: u8,
    pub(crate) period: u32,
    pub(crate) epoch: [u8; 32],
    pub(crate) root: Zeroizing<[u8; 32]>,
}

/// the rekey entry's fields besides what the rekey fixes
pub(crate) struct EntryFields {
    pub(crate) term: Keypair,
    pub(crate) pos: Pos,
    pub(crate) prev: [u8; 32],
    pub(crate) time: u64,
    pub(crate) epoch: [u8; 32],
    pub(crate) period: u32,
    pub(crate) display_epoch: u32,
    /// the floor the app stored for the term key: the entry is signed only at it
    pub(crate) floor: u32,
}

impl EntryFields {
    fn read(r: &mut Reader) -> Result<Self, Code> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
        let term = Keypair::from_seed(&seed);
        let pos = pos_of(&r.array()?)?;
        let prev = r.array()?;
        let time = r.u64()?;
        let epoch = r.array()?;
        let period = r.u32()?;
        let display_epoch = r.u32()?;
        // the read-auth public key in: kept in the framing (ABI 4), ignored; publish derives it (8.5)
        let _: [u8; 32] = r.array()?;
        let f = EntryFields {
            term,
            pos,
            prev,
            time,
            epoch,
            period,
            display_epoch,
            floor: r.u32()?,
        };
        crate::keeper::at_floor(f.floor, f.period)?;
        Ok(f)
    }
}

/// the content key and history secret of the epoch a history-on rekey rests on
pub(crate) type BackKeys = Option<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)>;

/// the caller salt and the history link's back keys of the epoch the rekey rests on
pub(crate) fn input<'a>(f: &EntryFields, salt: &Zeroizing<[u8; 16]>, back: &'a BackKeys) -> RekeyInput<'a> {
    RekeyInput {
        salt: **salt,
        prev: f.prev,
        period: f.period,
        back: back.as_ref().map(|(ck, hs)| Back { ck, hs }),
    }
}

/// signs the rekey entry, keeps the newest rekey (and notes it in the window held, with the leaves it
/// joined) and lays out what the keeper publishes
pub(crate) fn publish(
    cid: &[u8; 32],
    mut k: Keeper,
    x: Rekey,
    f: &EntryFields,
    joined: &[u32],
) -> Result<Out, Code> {
    // the read-auth public key from the fresh root's seed: no caller can know it before the draw (8.1, 8.5)
    let (_, read_auth) = ktk::epoch::read_auth_key(&x.read_auth_seed, cid);
    let body = x.header(f.display_epoch, read_auth).encode();
    RekeyHeader::parse(&body)?;
    let prefix = Prefix {
        etype: types::REKEY,
        flags: 0,
        cid: *cid,
        pos: f.pos,
        prev: x.prev,
        time: f.time,
        epoch: f.epoch,
        period: x.period,
        signer: f.term.kid(),
    };
    let e = entry::build(prefix, body, &f.term, Trailer::default());
    let id = e.id();
    if let Some(w) = k.window.as_mut() {
        w.rekeyed(&x, id, joined)?;
    }
    k.last = Some(Last {
        kind: x.kind,
        depth: x.depth,
        period: x.period,
        prev: x.prev,
        root: x.root.clone(),
        read_auth_seed: x.read_auth_seed.clone(),
        history_secret: x.history_secret.clone(),
        epoch: id,
        term: f.pos.term,
    });
    let parts: Vec<Vec<u8>> = x
        .parts
        .iter()
        .map(|p| {
            Writer::default()
                .u32(u32::from(p.bucket))
                .u32(u32::from(p.index))
                .u32(u32::from(p.count))
                .bytes(&p.items)
                .done()
                .to_vec()
        })
        .collect();
    let mut w = Writer::default();
    w.bytes(&k.encode())
        .bytes(&e.encode())
        .bytes(&id)
        .bytes(&x.parts_root)
        .u32((x.wraps.len() + x.repair_wraps.len()) as u32)
        .list(parts.iter().map(|p| p.as_slice()));
    // the leaf list top part 0 carries (8.4) when the root has two or more leaves
    let mut list = Vec::new();
    if x.parts.len() >= 2 {
        for p in &x.parts {
            list.extend_from_slice(&[PART_WRAPS, p.bucket, p.index]);
            list.extend_from_slice(&label::h(&[&[0u8], &p.items]));
        }
    }
    w.bytes(&list);
    if w.len() > crate::KTK_MAX_OUTPUT {
        return Err(Code(crate::KTK_ERR_OUTPUT_CAP));
    }
    Ok(w.done())
}

pub(crate) fn keeper_first_keying(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let depth = u8::try_from(r.u32()?).map_err(|_| VALUE)?;
    let cap = capacity(depth)? as usize;
    let leaves = r.u32s(cap)?;
    let f = EntryFields::read(&mut r)?;
    r.end()?;
    // the first keying replaces no epoch (spec 5): members without a path take only that one
    if f.epoch != [0u8; 32] {
        return Err(Error::Epoch.into());
    }
    let fresh = rand::keys(2 * cap - 1)?;
    let salt = rand::bytes::<16>()?;
    let (tree, x) = KeeperTree::first_keying(cid, m, h, depth, &leaves, &fresh, &input(&f, &salt, &None))?;
    let k = Keeper {
        tree,
        last: None,
        window: None,
    };
    publish(&cid, k, x, &f, &[])
}

pub(crate) fn keeper_rekey(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let mut k = Keeper::read(&mut r, &cid, m, h)?;
    let kind = u8::try_from(r.u32()?).map_err(|_| VALUE)?;
    let cap = k.tree.capacity() as usize;
    let removed = r.u32s(cap)?;
    let joined = r.u32s(cap)?;
    let f = EntryFields::read(&mut r)?;
    r.end()?;
    // the entry rests on the epoch of the keeper's newest rekey, the one its history link carries back
    if k.last.as_ref().is_some_and(|l| l.epoch != f.epoch) {
        return Err(Error::Epoch.into());
    }
    let back = match (h, &k.last) {
        (History::Off, _) => None,
        (History::On, None) => return Err(Error::NotHeld.into()),
        (History::On, Some(l)) => Some(l.rekey().back_keys(&cid, l.epoch)),
    };
    let salt = rand::bytes::<16>()?;
    let ri = input(&f, &salt, &back);
    if kind != KIND_PATH && !(removed.is_empty() && joined.is_empty()) {
        return Err(VALUE);
    }
    let x = match kind {
        // nothing removed or joined: the root-only rekey of a link reset (10.8)
        KIND_PATH if removed.is_empty() && joined.is_empty() => {
            let fresh = rand::keys(1)?;
            k.tree.root_rekey(&fresh, &ri)?
        }
        KIND_PATH => {
            let nodes = k.tree.path_nodes(&removed, &joined)?;
            let fresh = rand::keys(nodes.len())?;
            let draws = rand::keys(joined.len())?;
            let pairs: Zeroizing<Vec<(u32, [u8; 32])>> =
                Zeroizing::new(joined.iter().copied().zip(draws.iter().copied()).collect());
            k.tree.path_rekey(&removed, &pairs, &fresh, &ri)?
        }
        KIND_REBUILD => {
            let fresh = rand::keys(2 * cap - 1)?;
            k.tree.rebuild(&fresh, &ri)?
        }
        KIND_GROW => {
            let fresh = rand::keys(k.tree.grow_fresh_count())?;
            k.tree.grow(&fresh, &ri)?
        }
        // a repair needs the voided states: not in this abi version
        _ => return Err(VALUE),
    };
    publish(&cid, k, x, &f, &joined)
}

pub(crate) fn keeper_info(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::read(&mut r, &cid, m, h)?;
    r.end()?;
    let t = &k.tree;
    let free = t.free_leaf(rand::u64()?).ok().map(u32::to_le_bytes);
    let mut w = Writer::default();
    w.u32(u32::from(t.depth()))
        .u32(t.capacity())
        .u32(t.members())
        .u32(t.period())
        .opt(k.last.as_ref().map(|l| &l.epoch[..]))
        .opt(free.as_ref().map(|x| &x[..]));
    Ok(w.done())
}

pub(crate) fn keeper_rebuild_seals(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::read(&mut r, &cid, m, h)?;
    let page = r.list(PAGE)?;
    r.end()?;
    let last = k.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
    if last.kind != KIND_REBUILD {
        return Err(VALUE);
    }
    let cap = k.tree.capacity();
    let mut items = Vec::with_capacity(page.len());
    for it in page {
        let mut x = Reader::new(it);
        let leaf = x.u32()?;
        let public: [u8; PUBLIC_LEN] = x.array()?;
        let cert: [u8; certificate::LEN] = x.array()?;
        x.end()?;
        // members take only a certificate of this community issued in the rebuild's term (10.6)
        let c = Certificate::parse(&cert)?;
        if c.cid != cid {
            return Err(Error::Cid.into());
        }
        if c.term != last.term {
            return Err(VALUE);
        }
        if !k.tree.is_member(leaf) {
            return Err(Error::NotHeld.into());
        }
        // the leaf key as the rebuild made it, at the rebuild's period
        let key = k.tree.key_at(cap + leaf, last.period)?;
        let rnd = rand::bytes::<RAND_LEN>()?;
        items.push(xwing::seal_rebuild(
            &public, &cid, &last.prev, leaf, &key, &cert, &rnd,
        )?);
    }
    let mut w = Writer::default();
    w.list(items.iter().map(|x| x.as_slice()));
    Ok(w.done())
}

fn certificate_for(q: &Request) -> ([u8; 32], [u8; 32], [u8; 32]) {
    match q {
        Request::Join(j) => (j.mc, j.mention_commitment, j.rollover_commitment),
        Request::Rollover(x) => (x.new_mc, x.new_mention_commitment, x.new_rollover_commitment),
    }
}

pub(crate) fn keeper_join_packet(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let mut k = Keeper::read(&mut r, &cid, m, h)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let term = Keypair::from_seed(&seed);
    let join = r.u32()?;
    let leaf = r.u32()?;
    let req = Request::parse(r.bytes()?)?;
    let period = r.u32()?;
    let display_epoch = r.u32()?;
    let role = r.u8()?;
    let term_n = r.u32()?;
    let issued = r.u64()?;
    let name = text::<64>(r.bytes()?)?;
    let avatar_seed = r.array()?;
    let head = head_of(&mut r)?;
    let mention_seed: Zeroizing<[u8; 32]> = Zeroizing::new(r.array()?);
    let state: Vec<Vec<u8>> = r
        .list(u16::MAX as usize)?
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    let posts = r.list(ktk::door::POST_KEYS_CAP)?;
    r.end()?;
    // a request from anywhere but ktk_door_open is checked here too: its keys must have signed it
    req.verify()?;
    if ktk::types::Role::from_u8(role).is_none() {
        return Err(VALUE);
    }
    let mut post_keys = Vec::with_capacity(posts.len());
    for p in posts {
        let a: Zeroizing<[u8; 49]> = Zeroizing::new(p.try_into().map_err(|_| crate::FRAMING)?);
        post_keys.push(PostKey {
            room: a[0],
            post_id: a[1..17].try_into().expect("16 B"),
            key: Zeroizing::new(a[17..].try_into().expect("32 B")),
        });
    }
    match join {
        0 => {}
        1 => {
            let key = rand::bytes::<32>()?;
            k.tree.join(leaf, &key, period)?;
            if let Some(w) = k.window.as_mut() {
                w.join(leaf)?;
            }
        }
        _ => return Err(VALUE),
    }
    let last = k.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
    let (mc, mention_commitment, rollover_commitment) = certificate_for(&req);
    let cert = Certificate {
        cid,
        mc,
        mention_commitment,
        rollover_commitment,
        role,
        term: term_n,
        issued,
        issuer: term.kid(),
        name,
        avatar_seed,
        sig: [0; 64],
    }
    .sign(&term);
    let x = PacketInput {
        er: Er {
            epoch: last.epoch,
            period,
        },
        display_epoch,
        certificate: cert.clone(),
        head,
        mention_seed: &mention_seed,
        state,
        post_keys,
    };
    let p = JoinPacket::build(&k.tree, &last.rekey(), leaf, &req, x)?.sign(&term)?;
    let rnd = rand::bytes::<RAND_LEN>()?;
    let (enc, ct) = p.seal(&req, &rnd)?;
    let mut w = Writer::default();
    w.bytes(&k.encode()).bytes(&enc).bytes(&ct).bytes(&cert.encode());
    Ok(w.done())
}

const _: () = assert!(caps::STATE_BLOB < u32::MAX as usize);

pub(crate) fn keeper_removal(inp: &[u8]) -> Result<Out, Code> {
    let mut r = Reader::new(inp);
    let cid = r.array()?;
    let m = mode(r.u32()?)?;
    let h = history(r.u32()?)?;
    let k = Keeper::read(&mut r, &cid, m, h)?;
    let record = r.bytes()?;
    let items = r.list(caps::STATE_BLOB / 32)?;
    r.end()?;
    let bans = if record.is_empty() {
        ktk::bans::Bans::default()
    } else {
        ktk::bans::Bans::from_bytes(&cid, record)?
    };
    let mut lines = Vec::with_capacity(items.len());
    for it in items {
        let (head, leaf) = it.split_first_chunk::<32>().ok_or(crate::FRAMING)?;
        let leaf = match leaf {
            [] => None,
            x => Some(u32::from_le_bytes(x.try_into().map_err(|_| crate::FRAMING)?)),
        };
        lines.push((*head, leaf));
    }
    let (leaves, gone) = ktk::keeper::removal(&bans.named(), &k.tree, &lines)?;
    let l: Vec<u8> = leaves.iter().flat_map(|x| x.to_le_bytes()).collect();
    let mut w = Writer::default();
    w.bytes(&l).bytes(&gone.concat());
    Ok(w.done())
}

/// what a reader capsule (10.8) takes from the keeper's newest rekey, at period p: the epoch id, the root
/// ticked to p, the read-auth seed and the history secret of that rekey. 29 before the first keying
pub(crate) fn capsule_keys(
    blob: &[u8],
    cid: &[u8; 32],
    community: u32,
    h: History,
    p: u32,
) -> Result<CapsuleKeys, Code> {
    let m = mode(community)?;
    let k = Keeper::from_blob(blob, cid, m, h)?;
    let last = k.last.as_ref().ok_or(Code::from(Error::NotHeld))?;
    Ok(CapsuleKeys {
        epoch: last.epoch,
        root: k.tree.key_at(1, p)?,
        read_auth_seed: last.read_auth_seed.clone(),
        history_secret: last.history_secret.clone(),
    })
}

pub(crate) struct CapsuleKeys {
    pub(crate) epoch: [u8; 32],
    pub(crate) root: Zeroizing<[u8; 32]>,
    pub(crate) read_auth_seed: Zeroizing<[u8; 32]>,
    pub(crate) history_secret: Zeroizing<[u8; 32]>,
}
