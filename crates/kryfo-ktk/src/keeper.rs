//! the keeper's own state that must outlive the app (5.6, 7.1): the sign floor of its term key and the ban
//! record, and the loop that says when to heartbeat, digest and rekey. the core holds no storage and no
//! clock, so the app passes a Store and the time, and nothing signed or applied here counts before the
//! store wrote it. a crash then loses at most an unsent signature, never the floor or a named line

use crate::bans::Bans;
use crate::caps::CLOCK_AHEAD;
use crate::digest::{Build, DAY, DigestHeader, list_hour};
use crate::error::{Error, Result};
use crate::heartbeat::Heartbeat;
use crate::request::Action;
use crate::sig::Keypair;
use crate::tree::KeeperTree;
use crate::types::{Cid, Er, Head};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// the app's durable store for one term key. each call returns Ok only once the write is durable (synced);
/// on an error the old value must still be there. a failed write's error comes back to the caller as is
pub trait Store {
    /// the sign floor, kept beside the term key
    fn save_floor(&mut self, floor: u32) -> Result<()>;
    /// the ban record (Bans::to_bytes: the ban set and the named lines together), replaced in one atomic
    /// write
    fn save_bans(&mut self, record: &[u8]) -> Result<()>;
}

/// the keeper's signing and ban calls. the app opens one per term key from what its store last wrote and
/// signs digests and heartbeats and applies bans only through it: a digest or heartbeat comes back only
/// after its raised floor is written, and a ban, lift or rekey counts only after the whole record is
pub struct Keeper<S: Store> {
    cid: Cid,
    floor: u32,
    bans: Bans,
    store: S,
}

impl<S: Store> Keeper<S> {
    /// floor: the stored floor, 0 for a new term key. record: the stored ban record, empty for none
    pub fn open(cid: Cid, floor: u32, record: &[u8], store: S) -> Result<Self> {
        let bans = if record.is_empty() {
            Bans::default()
        } else {
            Bans::from_bytes(&cid, record)?
        };
        Ok(Keeper {
            cid,
            floor,
            bans,
            store,
        })
    }

    pub fn floor(&self) -> u32 {
        self.floor
    }

    pub fn bans(&self) -> &Bans {
        &self.bans
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn into_store(self) -> S {
        self.store
    }

    /// a raised floor is written before anything signed under it leaves; an unchanged one is already stored
    fn raise(&mut self, floor: u32) -> Result<()> {
        if floor > self.floor {
            self.store.save_floor(floor)?;
            self.floor = floor;
        }
        Ok(())
    }

    /// an entry the keeper is about to sign at this period (5.6): refused (Period) below the floor, and a
    /// raised floor is written first. call it before every entry the term key signs, a rekey included; a
    /// crash after the write only leaves the floor at a period nothing was signed at yet
    pub fn reserve(&mut self, period: u32) -> Result<()> {
        if period < self.floor {
            return Err(Error::Period);
        }
        self.raise(period)
    }

    /// signs a digest (DigestHeader::sign); a failed floor write gives its error and no digest
    pub fn sign_digest(&mut self, d: DigestHeader, term_key: &Keypair) -> Result<DigestHeader> {
        if d.cid != self.cid {
            return Err(Error::Cid);
        }
        let mut floor = self.floor;
        let d = d.sign(term_key, &mut floor)?;
        self.raise(floor)?;
        Ok(d)
    }

    /// builds and signs a digest (DigestHeader::build), as sign_digest
    pub fn build_digest(&mut self, b: &Build, term_key: &Keypair) -> Result<DigestHeader> {
        if b.cid != self.cid {
            return Err(Error::Cid);
        }
        let mut floor = self.floor;
        let d = DigestHeader::build(b, term_key, &mut floor)?;
        self.raise(floor)?;
        Ok(d)
    }

    /// signs a heartbeat (Heartbeat::sign), as sign_digest
    pub fn sign_heartbeat(
        &mut self,
        signer: &Keypair,
        head: Head,
        er: Er,
        time: u64,
        kcv: [u8; 16],
    ) -> Result<Heartbeat> {
        let mut floor = self.floor;
        let hb = Heartbeat::sign(signer, self.cid, head, er, time, kcv, &mut floor)?;
        self.raise(floor)?;
        Ok(hb)
    }

    /// a ban or a lift (Bans::apply); other actions change nothing. the new record is written first, and a
    /// refused lift or a failed write leaves the record as it was
    pub fn apply(&mut self, a: &Action) -> Result<()> {
        if !matches!(a, Action::Ban { .. } | Action::LiftBan { .. }) {
            return Ok(());
        }
        let mut next = self.bans.clone();
        next.apply(a)?;
        self.store.save_bans(&next.to_bytes(&self.cid))?;
        self.bans = next;
        Ok(())
    }

    /// a valid dispute (10.7, Dispute::verify) freezes its line: kind 2, a kind 1 ban of it replaced, and
    /// named for the next rekey. the new record is written first; a line already frozen changes nothing
    pub fn freeze(&mut self, line: &[u8; 32]) -> Result<()> {
        let mut next = self.bans.clone();
        next.freeze(line);
        if next == self.bans {
            return Ok(());
        }
        self.store.save_bans(&next.to_bytes(&self.cid))?;
        self.bans = next;
        Ok(())
    }

    /// after the rekey that shut these lines out is stored (AO-4): they leave the named set once the record
    /// without them is written, and the lines still named come back. pass the lines the rekey was built for,
    /// never the named set read again: a ban applied since stays named for the next rekey. a crash before
    /// this write names the lines again; removal() then finds their leaves gone
    pub fn rekeyed(&mut self, lines: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
        let mut next = self.bans.clone();
        next.shut_out(lines);
        self.store.save_bans(&next.to_bytes(&self.cid))?;
        self.bans = next;
        Ok(self.bans.named())
    }

    /// what is due at this tick (plan) for this keeper's floor and named lines
    pub fn due(&self, t: &Tick) -> Due {
        plan(self.floor, !self.bans.named().is_empty(), t)
    }
}

/// the leaves the next rekey removes for the named lines, and the named lines it no longer needs. lines:
/// every named line with the leaf the app's roster gives it, None once a stored rekey removed that leaf.
/// a line without a leaf, or whose leaf the tree no longer holds, was shut out by a rekey whose rekeyed()
/// a crash lost: it goes in the second list, for rekeyed() without a new rekey. a list that is not the
/// named set, or that gives two lines one leaf, is refused (Value)
pub fn removal(
    named: &[[u8; 32]],
    tree: &KeeperTree,
    lines: &[([u8; 32], Option<u32>)],
) -> Result<(Vec<u32>, Vec<[u8; 32]>)> {
    let want: BTreeSet<[u8; 32]> = named.iter().copied().collect();
    let got: BTreeSet<[u8; 32]> = lines.iter().map(|(h, _)| *h).collect();
    if got != want || got.len() != lines.len() {
        return Err(Error::Value);
    }
    let mut leaves = BTreeSet::new();
    let mut gone = Vec::new();
    for (h, leaf) in lines {
        match leaf {
            Some(l) if tree.is_member(*l) => {
                if !leaves.insert(*l) {
                    return Err(Error::Value);
                }
            }
            _ => gone.push(*h),
        }
    }
    gone.sort_unstable();
    Ok((leaves.into_iter().collect(), gone))
}

/// where a repair is signed (8.2, FK-6, Amendment 41) and which voided states it is planned from
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairStamp {
    pub period: u32,
    pub time: u64,
    /// per branch, how many of its voided rekeys, from its first on, go to the repair as states
    pub kept: Vec<usize>,
}

/// the repair's period and time: the clock stamped forward to the start's period (5.6) and to the period of
/// every voided rekey it repairs, `max(clock, P x that period)`. branches: each voided branch's rekeys in
/// chain order as (entry time, period). an entry whose time is more than D after the clock was applied by
/// no member (5.6), nor was anything after it in its branch: it and the rest of its branch are left out of
/// the states, and its period does not count. kept cuts only the states: every newcomer of a dropped branch
/// is still named to the repair as joined (FK-7), which takes a named newcomer without its state. with history
/// on every period is 0 and the time is the clock
pub fn repair_stamp(now: u64, p: u16, start_period: u32, branches: &[Vec<(u64, u32)>]) -> RepairStamp {
    let limit = now.saturating_add(CLOCK_AHEAD);
    let kept: Vec<usize> = branches
        .iter()
        .map(|b| b.iter().take_while(|(t, _)| *t <= limit).count())
        .collect();
    let voided = branches
        .iter()
        .zip(&kept)
        .flat_map(|(b, &n)| b[..n].iter().map(|x| x.1))
        .max()
        .unwrap_or(0);
    let p = u64::from(p);
    let clock = now
        .checked_div(p)
        .map_or(0, |c| u32::try_from(c).unwrap_or(u32::MAX));
    let period = clock.max(start_period).max(voided);
    let time = if p == 0 {
        now
    } else {
        now.max(p.saturating_mul(u64::from(period)))
    };
    RepairStamp { period, time, kept }
}

/// AO-7: the keeper signs a heartbeat every hour
pub const HEARTBEAT_EVERY: u64 = 3_600;
const HOUR: u64 = 3_600;
/// the longest ban window a setting may ask for (7.3, setting 0x0003)
pub const BAN_WINDOW_MAX: u64 = 600;

/// the ban window in seconds (7.3, setting 0x0003): the setting when set, at most 600, else 0 up to 1,000
/// members and 60 above
pub fn ban_window(setting: Option<u16>, members: u32) -> u64 {
    match setting {
        Some(s) => u64::from(s).min(BAN_WINDOW_MAX),
        None if members <= 1_000 => 0,
        None => 60,
    }
}

/// the leave and removal batch interval in seconds (7.3, setting 0x0004): the setting when set, else at once
/// up to 1,000 members, every 15 minutes up to 20,000 and weekly above (outline 7.3)
pub fn batch(setting: Option<u32>, members: u32) -> u64 {
    match setting {
        Some(s) => u64::from(s),
        None if members <= 1_000 => 0,
        None if members <= 20_000 => 900,
        None => 7 * DAY,
    }
}

/// what the app tells the loop at each tick. times are seconds of the corrected clock; the "last" times are
/// those of objects the app stored to publish, so a crash before that store signs the slot again
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tick {
    pub now: u64,
    /// the genesis clock period P, 0 with history on
    pub p: u16,
    /// the term start in force is this keeper's (the state view's term key is its own); nothing is due
    /// otherwise: a keeper outranked or replaced signs nothing more in its term
    pub in_force: bool,
    /// the newest entry held is in this keeper's term: a digest belongs to its end head's term (Amendment 29)
    pub own_head: bool,
    /// when this keeper's term began here: no digest window ending at or before it is built
    pub since: u64,
    /// the period of this term's start: entries, digests and heartbeats are stamped no lower (5.6)
    pub start_period: u32,
    /// the period of the newest repair this keeper signed in its term (repair_stamp), 0 for none: what follows
    /// it is stamped no lower either, so a repair stamped ahead of the clock does not stall the loop (5.6)
    pub repair_period: u32,
    /// the last heartbeat stored, by its time
    pub heartbeat: Option<u64>,
    /// the last daily digest stored, by its window start time
    pub daily: Option<u64>,
    /// the last running digest stored, by its window end time
    pub running: Option<u64>,
    /// when the named set last went from empty to not; None after a restart, which makes the rekey due
    pub ban_since: Option<u64>,
    /// when the oldest leave or removal not yet rekeyed was applied (the app's roster)
    pub removal_since: Option<u64>,
    pub members: u32,
    /// setting 0x0003 when set
    pub ban_window: Option<u16>,
    /// setting 0x0004 when set
    pub batch: Option<u32>,
}

/// what the keeper does now. period and time are what it signs at: the clock, stamped forward to the
/// start's period and to the period of a repair stamped ahead (5.6)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Due {
    /// the stamped period is below the floor (the clock went back): nothing is signed before wake
    pub wait: bool,
    pub period: u32,
    pub time: u64,
    pub heartbeat: bool,
    /// the window start time of the daily digest to build, the day before today
    pub daily: Option<u64>,
    /// the window end time of the running digest to build, the last whole hour
    pub running: Option<u64>,
    /// that running digest carries the missed-epoch list (history off, 9.4)
    pub list: bool,
    /// a rekey for the named lines and pending removals is due
    pub rekey: bool,
    /// the earliest time something more falls due, absent new requests
    pub wake: u64,
}

/// the loop: one hourly heartbeat, a daily digest for each UTC day after it ends, a running digest after
/// each whole UTC hour but midnight (9.1), the ban rekey once the ban window has run and the removal rekey
/// once the batch interval has. only the newest daily digest is built after a gap: an older day's would end
/// at a head the keeper no longer holds as its newest. nothing is due while the stamp is below the floor
pub fn plan(floor: u32, named: bool, t: &Tick) -> Due {
    let p = u64::from(t.p);
    let clock = t
        .now
        .checked_div(p)
        .map_or(0, |c| u32::try_from(c).unwrap_or(u32::MAX));
    let from = t.start_period.max(t.repair_period);
    let period = clock.max(from);
    let time = if p == 0 {
        t.now
    } else {
        t.now.max(p.saturating_mul(u64::from(from)))
    };
    let mut d = Due {
        period,
        time,
        wake: u64::MAX,
        ..Due::default()
    };
    if !t.in_force {
        return d;
    }
    if period < floor {
        d.wait = true;
        // with history on the clock never reaches a stored floor: no wake time
        d.wake = if p == 0 {
            u64::MAX
        } else {
            p.saturating_mul(u64::from(floor))
        };
        return d;
    }
    let mut wake = |x: u64| {
        if x > t.now {
            d.wake = d.wake.min(x);
        }
    };
    let hb = t.heartbeat.map_or(t.now, |x| x.saturating_add(HEARTBEAT_EVERY));
    wake(hb);
    let today = t.now - t.now % DAY;
    wake(today.saturating_add(DAY));
    let hour = t.now - t.now % HOUR;
    wake(hour.saturating_add(HOUR));
    let ban = if named {
        t.ban_since
            .map_or(t.now, |x| x.saturating_add(ban_window(t.ban_window, t.members)))
    } else {
        u64::MAX
    };
    let rm = t
        .removal_since
        .map_or(u64::MAX, |x| x.saturating_add(batch(t.batch, t.members)));
    wake(ban);
    wake(rm);
    d.heartbeat = t.now >= hb;
    if t.own_head && today >= DAY {
        let yesterday = today - DAY;
        if today > t.since && t.daily.is_none_or(|x| x < yesterday) {
            d.daily = Some(yesterday);
        }
    }
    if t.own_head && !hour.is_multiple_of(DAY) && hour > t.since && t.running.is_none_or(|x| x < hour) {
        d.running = Some(hour);
        d.list = p != 0 && list_hour(hour);
    }
    d.rekey = t.now >= ban || t.now >= rm;
    d
}
