//! the checkpoint plaintext (9.3, entry type 0x05, sealed under the log key): the set roots of the state
//! after prev, the tree depth and the delta since the previous checkpoint.

use crate::caps::{ENTRY_BODY, SETTING_VALUE};
use crate::codec::{Put, Reader};
use crate::entry::{SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::tree::MAX_DEPTH;
use crate::types::Id;
use alloc::vec::Vec;

pub const FIXED_LEN: usize = 197;
/// delta flags bit 0: the delta is complete
pub const COMPLETE: u8 = 1;
/// the delta of a checkpoint whose full delta would not fit: four zero counts, bit 0 clear
pub const EMPTY_DELTA: [u8; 8] = [0; 8];

/// a role item of the delta: role code 0 means the key has no role now
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleItem {
    pub key: [u8; 32],
    pub role: u8,
    pub card: [u8; 32],
}

/// a setting item of the delta: an empty value means the field is unset
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingItem {
    pub field: u16,
    pub value: Vec<u8>,
}

/// a ban item of the delta: kind 0 a lift, 1 a ban, 2 a line frozen by a dispute
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanItem {
    pub line: [u8; 32],
    pub kind: u8,
}

/// a timeout item of the delta: end time 0 means it ended early
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeoutItem {
    pub key: [u8; 32],
    pub end: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delta {
    pub roles: Vec<RoleItem>,
    pub settings: Vec<SettingItem>,
    pub bans: Vec<BanItem>,
    pub timeouts: Vec<TimeoutItem>,
}

impl Delta {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty() && self.settings.is_empty() && self.bans.is_empty() && self.timeouts.is_empty()
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.put_u16(self.roles.len() as u16);
        for x in &self.roles {
            v.put(&x.key);
            v.put_u8(x.role);
            v.put(&x.card);
        }
        v.put_u16(self.settings.len() as u16);
        for x in &self.settings {
            v.put_u16(x.field);
            v.put_u16(x.value.len() as u16);
            v.put(&x.value);
        }
        v.put_u16(self.bans.len() as u16);
        for x in &self.bans {
            v.put(&x.line);
            v.put_u8(x.kind);
        }
        v.put_u16(self.timeouts.len() as u16);
        for x in &self.timeouts {
            v.put(&x.key);
            v.put_u64(x.end);
        }
        v
    }

    /// each list sorted as its set, one item per key or field id (9.2)
    fn check(&self) -> Result<()> {
        fn ascending<K: Ord>(keys: impl Iterator<Item = K>) -> Result<()> {
            let mut last = None;
            for k in keys {
                if last.as_ref().is_some_and(|l| *l >= k) {
                    return Err(Error::Order);
                }
                last = Some(k);
            }
            Ok(())
        }
        // the roles set holds poster and above; 0 in a delta takes a role away. below admin the card is zero
        for x in &self.roles {
            if x.role == 1 || x.role > 5 || (x.role < 4 && x.card != [0; 32]) {
                return Err(Error::Value);
            }
        }
        if self.settings.iter().any(|x| x.value.len() > SETTING_VALUE) {
            return Err(Error::Cap);
        }
        if self.bans.iter().any(|x| x.kind > 2) {
            return Err(Error::Value);
        }
        ascending(self.roles.iter().map(|x| x.key))?;
        ascending(self.settings.iter().map(|x| x.field))?;
        ascending(self.bans.iter().map(|x| x.line))?;
        ascending(self.timeouts.iter().map(|x| x.key))
    }

    fn read(b: &[u8]) -> Result<Delta> {
        let mut r = Reader::new(b);
        let mut d = Delta::default();
        for _ in 0..r.u16()? {
            d.roles.push(RoleItem {
                key: r.array()?,
                role: r.u8()?,
                card: r.array()?,
            });
        }
        for _ in 0..r.u16()? {
            let field = r.u16()?;
            let n = r.len_u16(SETTING_VALUE)?;
            d.settings.push(SettingItem {
                field,
                value: r.bytes(n)?.to_vec(),
            });
        }
        for _ in 0..r.u16()? {
            d.bans.push(BanItem {
                line: r.array()?,
                kind: r.u8()?,
            });
        }
        for _ in 0..r.u16()? {
            d.timeouts.push(TimeoutItem {
                key: r.array()?,
                end: r.u64()?,
            });
        }
        r.finish()?;
        d.check()?;
        Ok(d)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// the newest checkpoint in this one's chain back to the genesis, zero for the first
    pub previous: Id,
    pub roles_root: Id,
    pub settings_hash: Id,
    pub ban_root: Id,
    pub removed_root: Id,
    pub timeout_root: Id,
    pub depth: u8,
    /// false: the delta did not fit and is empty, a member replays the window
    pub complete: bool,
    pub delta: Delta,
}

/// the largest plaintext whose sealed body (salt, ciphertext, tag) stays within the body cap
const PLAIN_CAP: usize = ENTRY_BODY - SALT_LEN - TAG_LEN;

impl Checkpoint {
    /// the plaintext; a delta that would push the sealed body over 32,768 B is left out, bit 0 clear
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut delta = if self.complete {
            self.delta.encode()
        } else {
            EMPTY_DELTA.to_vec()
        };
        let mut complete = self.complete;
        if FIXED_LEN + delta.len() > PLAIN_CAP {
            delta = EMPTY_DELTA.to_vec();
            complete = false;
        }
        let mut v = Vec::with_capacity(FIXED_LEN + delta.len());
        v.put_u8(1);
        v.put(&self.previous);
        v.put(&self.roles_root);
        v.put(&self.settings_hash);
        v.put(&self.ban_root);
        v.put(&self.removed_root);
        v.put(&self.timeout_root);
        v.put_u8(self.depth);
        v.put_u8(if complete { COMPLETE } else { 0 });
        v.put_u16(delta.len() as u16);
        v.put(&delta);
        Ok(v)
    }

    fn check(&self) -> Result<()> {
        if self.depth == 0 || self.depth > MAX_DEPTH {
            return Err(Error::Value);
        }
        if !self.complete && !self.delta.is_empty() {
            return Err(Error::Value);
        }
        self.delta.check()
    }

    pub fn parse(b: &[u8]) -> Result<Checkpoint> {
        if b.len() > PLAIN_CAP {
            return Err(Error::Cap);
        }
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Version);
        }
        let previous = r.array()?;
        let roles_root = r.array()?;
        let settings_hash = r.array()?;
        let ban_root = r.array()?;
        let removed_root = r.array()?;
        let timeout_root = r.array()?;
        let depth = r.u8()?;
        let flags = r.u8()?;
        if flags & !COMPLETE != 0 {
            return Err(Error::Reserved);
        }
        let n = usize::from(r.u16()?);
        let raw = r.bytes(n)?;
        r.finish()?;
        let complete = flags & COMPLETE != 0;
        // an incomplete delta is the four zero counts
        if !complete && raw != EMPTY_DELTA {
            return Err(Error::Value);
        }
        let delta = Delta::read(raw)?;
        let c = Checkpoint {
            previous,
            roles_root,
            settings_hash,
            ban_root,
            removed_root,
            timeout_root,
            depth,
            complete,
            delta,
        };
        c.check()?;
        Ok(c)
    }
}

/// the four state sets a member can recompute (9.2): roles, settings, bans and timeouts, each item as its set
/// holds it, by bytes. the removed set has no delta and is not here
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// key (32), role u8, card (32)
    pub roles: alloc::collections::BTreeMap<[u8; 32], (u8, [u8; 32])>,
    /// field id, value
    pub settings: alloc::collections::BTreeMap<u16, Vec<u8>>,
    /// line head, kind (1 ban, 2 frozen)
    pub bans: alloc::collections::BTreeSet<([u8; 32], u8)>,
    /// target key, end time
    pub timeouts: alloc::collections::BTreeMap<[u8; 32], u64>,
}

impl State {
    /// the state after the previous checkpoint plus this delta (9.3): role 0, an empty value, a lift (kind 0)
    /// and an end time 0 take an item out; timeouts that end at or before the checkpoint's time go
    pub fn apply(&mut self, d: &Delta, time: u64) {
        for x in &d.roles {
            if x.role == 0 {
                self.roles.remove(&x.key);
            } else {
                self.roles.insert(x.key, (x.role, x.card));
            }
        }
        for x in &d.settings {
            if x.value.is_empty() {
                self.settings.remove(&x.field);
            } else {
                self.settings.insert(x.field, x.value.clone());
            }
        }
        for x in &d.bans {
            match x.kind {
                // a lift takes the ban out (Amendment 11); a frozen line stays frozen
                0 => {
                    self.bans.remove(&(x.line, 1));
                }
                // a frozen line stays frozen: a ban of it changes nothing
                1 => {
                    if !self.bans.contains(&(x.line, 2)) {
                        self.bans.insert((x.line, 1));
                    }
                }
                // a freeze replaces a ban of the line: one item per line
                _ => {
                    self.bans.remove(&(x.line, 1));
                    self.bans.insert((x.line, 2));
                }
            }
        }
        for x in &d.timeouts {
            if x.end == 0 {
                self.timeouts.remove(&x.key);
            } else {
                self.timeouts.insert(x.key, x.end);
            }
        }
        self.timeouts.retain(|_, end| *end > time);
    }

    pub fn role_items(&self) -> Vec<Vec<u8>> {
        self.roles
            .iter()
            .map(|(k, (r, c))| [&k[..], &[*r], &c[..]].concat())
            .collect()
    }

    pub fn setting_items(&self) -> Vec<Vec<u8>> {
        self.settings
            .iter()
            .map(|(f, v)| {
                let mut x = Vec::with_capacity(4 + v.len());
                x.put_u16(*f);
                x.put_u16(v.len() as u16);
                x.put(v);
                x
            })
            .collect()
    }

    pub fn ban_items(&self) -> Vec<Vec<u8>> {
        self.bans.iter().map(|(l, k)| [&l[..], &[*k]].concat()).collect()
    }

    pub fn timeout_items(&self) -> Vec<Vec<u8>> {
        self.timeouts
            .iter()
            .map(|(k, e)| [&k[..], &e.to_be_bytes()].concat())
            .collect()
    }

    /// the roots of roles, settings, bans and timeouts (9.2)
    pub fn roots(&self) -> [Id; 4] {
        use crate::sets::{SetKind, set_root};
        let root = |kind, items: Vec<Vec<u8>>| {
            let refs: Vec<&[u8]> = items.iter().map(|x| x.as_slice()).collect();
            set_root(kind, &refs)
        };
        [
            root(SetKind::Roles, self.role_items()),
            root(SetKind::Settings, self.setting_items()),
            root(SetKind::Bans, self.ban_items()),
            root(SetKind::Timeouts, self.timeout_items()),
        ]
    }

    /// whether the four roots this state gives are the checkpoint's
    pub fn matches(&self, c: &Checkpoint) -> bool {
        self.roots() == [c.roles_root, c.settings_hash, c.ban_root, c.timeout_root]
    }

    /// this state as a checkpoint at `time` holds it: timeouts that end at or before it are not in the set
    pub fn at(&self, time: u64) -> State {
        let mut s = self.clone();
        s.timeouts.retain(|_, end| *end > time);
        s
    }

    /// a member that skipped the window's sealed entries (9.3): the previous state plus the delta, checked
    /// against every root it recomputes. an incomplete delta is NotHeld (replay the window), a root that
    /// disagrees is a refusal (Value), and the member replays
    pub fn catch_up(&self, c: &Checkpoint, time: u64) -> Result<State> {
        if !c.complete {
            return Err(Error::NotHeld);
        }
        let mut s = self.clone();
        s.apply(&c.delta, time);
        if !s.matches(c) {
            return Err(Error::Value);
        }
        Ok(s)
    }
}

/// the net change from `before`, the state the previous checkpoint committed to, to `now` (9.3), as the
/// delta's items say it. a banned line frozen since is one kind 2 item, which replaces the ban. None when
/// one has no item for it: a frozen line that is no longer frozen, or a state holding a line as banned and
/// frozen at once
pub fn delta(before: &State, now: &State, time: u64) -> Option<Delta> {
    let (b, n) = (before.at(time), now.at(time));
    let mut d = Delta::default();
    for (k, v) in &n.roles {
        if b.roles.get(k) != Some(v) {
            d.roles.push(RoleItem {
                key: *k,
                role: v.0,
                card: v.1,
            });
        }
    }
    for k in b.roles.keys().filter(|k| !n.roles.contains_key(*k)) {
        d.roles.push(RoleItem {
            key: *k,
            role: 0,
            card: [0; 32],
        });
    }
    d.roles.sort_by_key(|x| x.key);
    for (f, v) in &n.settings {
        if b.settings.get(f) != Some(v) {
            d.settings.push(SettingItem {
                field: *f,
                value: v.clone(),
            });
        }
    }
    for f in b.settings.keys().filter(|f| !n.settings.contains_key(*f)) {
        d.settings.push(SettingItem {
            field: *f,
            value: Vec::new(),
        });
    }
    d.settings.sort_by_key(|x| x.field);
    let lines: alloc::collections::BTreeSet<[u8; 32]> = b.bans.iter().chain(&n.bans).map(|x| x.0).collect();
    for l in lines {
        let has = |s: &State, kind: u8| s.bans.contains(&(l, kind));
        let (b1, b2, n1, n2) = (has(&b, 1), has(&b, 2), has(&n, 1), has(&n, 2));
        if (b2 && !n2) || (n1 && n2) {
            return None;
        }
        let mut items = Vec::new();
        if n2 && !b2 {
            // the freeze takes the ban with it
            items.push(2);
        } else if b1 && !n1 {
            items.push(0);
        }
        if n1 && !b1 {
            items.push(1);
        }
        match items[..] {
            [] => {}
            [kind] => d.bans.push(BanItem { line: l, kind }),
            _ => return None,
        }
    }
    for (k, e) in &n.timeouts {
        if b.timeouts.get(k) != Some(e) {
            d.timeouts.push(TimeoutItem { key: *k, end: *e });
        }
    }
    for k in b.timeouts.keys().filter(|k| !n.timeouts.contains_key(*k)) {
        d.timeouts.push(TimeoutItem { key: *k, end: 0 });
    }
    d.timeouts.sort_by_key(|x| x.key);
    Some(d)
}

/// the checkpoint a keeper writes at `time` (9.3): the roots of the state `now` (after the entry the
/// checkpoint's prev names) and of the removed set, the tree depth, and the delta from `before`, the state of
/// the previous checkpoint (empty for the first). A change the delta cannot say leaves it incomplete, as an
/// oversized one does: members replay that window. Also the state to keep for the next checkpoint: `now`
/// without the timeouts that end by `time`, the state a member reading this one gets
pub fn write(
    previous: Id,
    before: &State,
    now: &State,
    removed_root: Id,
    depth: u8,
    time: u64,
) -> Result<(Checkpoint, State)> {
    let now = now.at(time);
    let [roles_root, settings_hash, ban_root, timeout_root] = now.roots();
    // one the sealed body cannot hold is left out as well (encode)
    let delta = delta(before, &now, time).filter(|d| FIXED_LEN + d.encode().len() <= PLAIN_CAP);
    let c = Checkpoint {
        previous,
        roles_root,
        settings_hash,
        ban_root,
        removed_root,
        timeout_root,
        depth,
        complete: delta.is_some(),
        delta: delta.unwrap_or_default(),
    };
    c.check()?;
    // a member that skipped the window gets the same state from the previous one and the delta
    if c.complete && before.catch_up(&c, time)? != now {
        return Err(Error::Value);
    }
    Ok((c, now))
}
