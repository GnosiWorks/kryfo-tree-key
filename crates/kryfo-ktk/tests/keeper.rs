//! the keeper loop (keeper::plan) and the store order across crashes: a write that fails releases nothing,
//! a write whose signature is lost signs again at the same period, and a rekey whose rekeyed() a crash lost
//! is found by removal() instead of being built twice.

use kryfo_ktk::bans::Bans;
use kryfo_ktk::digest::DAY;
use kryfo_ktk::error::Error;
use kryfo_ktk::keeper::{self, Due, Keeper, Store, Tick};
use kryfo_ktk::request::Action;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::{History, KeeperTree, Mode, RekeyInput};
use kryfo_ktk::types::{Er, Head, Pos};

const CID: [u8; 32] = [7; 32];
const P: u16 = 900;
/// 2026-12-02 00:00 UTC
const D: u64 = 20_789 * DAY;
const H: u64 = 3_600;

/// the app's store: every durable write, and a switch that makes the next writes fail
#[derive(Default, Clone)]
struct Disk {
    floors: Vec<u32>,
    records: Vec<Vec<u8>>,
    broken: bool,
}

impl Store for Disk {
    fn save_floor(&mut self, floor: u32) -> Result<(), Error> {
        if self.broken {
            return Err(Error::NotHeld);
        }
        self.floors.push(floor);
        Ok(())
    }
    fn save_bans(&mut self, record: &[u8]) -> Result<(), Error> {
        if self.broken {
            return Err(Error::NotHeld);
        }
        self.records.push(record.to_vec());
        Ok(())
    }
}

impl Disk {
    fn floor(&self) -> u32 {
        self.floors.last().copied().unwrap_or(0)
    }
    fn record(&self) -> Vec<u8> {
        self.records.last().cloned().unwrap_or_default()
    }
}

fn tick(now: u64) -> Tick {
    Tick {
        now,
        p: P,
        in_force: true,
        own_head: true,
        since: D - 3 * DAY,
        members: 50,
        ..Tick::default()
    }
}

fn ban(h: [u8; 32]) -> Action {
    Action::Ban {
        delete_all: false,
        heads: vec![h],
    }
}

#[test]
fn heartbeat_every_hour() {
    let mut t = tick(D + 5 * H + 600);
    assert!(keeper::plan(0, false, &t).heartbeat);
    t.heartbeat = Some(t.now - 3_000);
    let d = keeper::plan(0, false, &t);
    assert!(!d.heartbeat);
    assert_eq!(d.wake, t.now - 3_000 + keeper::HEARTBEAT_EVERY);
    t.heartbeat = Some(t.now - keeper::HEARTBEAT_EVERY);
    assert!(keeper::plan(0, false, &t).heartbeat);
}

#[test]
fn digests_by_utc_day_and_hour() {
    let mut t = tick(D + 5 * H + 600);
    let d = keeper::plan(0, false, &t);
    assert_eq!(
        (d.daily, d.running, d.list),
        (Some(D - DAY), Some(D + 5 * H), false)
    );
    assert_eq!(d.wake, D + 6 * H);
    // the list hours, history off only
    t.now = D + 6 * H + 1;
    assert!(keeper::plan(0, false, &t).list);
    t.p = 0;
    assert!(!keeper::plan(0, false, &t).list);
    t.p = P;
    // stored ones are not built again
    t.daily = Some(D - DAY);
    t.running = Some(D + 6 * H);
    let d = keeper::plan(0, false, &t);
    assert_eq!((d.daily, d.running), (None, None));
    // midnight: the daily digest of the day that ended, no running one
    t.now = D + DAY + 30;
    let d = keeper::plan(0, false, &t);
    assert_eq!((d.daily, d.running), (Some(D), None));
    // after days away only the newest day is built
    t.now = D + 4 * DAY + 2 * H + 5;
    assert_eq!(keeper::plan(0, false, &t).daily, Some(D + 3 * DAY));
}

#[test]
fn no_window_ends_before_the_term() {
    let mut t = tick(D + 15 * H + 1_800);
    t.since = D + 12 * H;
    let d = keeper::plan(0, false, &t);
    assert_eq!((d.daily, d.running), (None, Some(D + 15 * H)));
    t.now = D + 12 * H + 1_800;
    assert_eq!(keeper::plan(0, false, &t).running, None);
    t.now = D + DAY + 60;
    assert_eq!(keeper::plan(0, false, &t).daily, Some(D));
}

#[test]
fn nothing_outside_the_term_or_before_the_head() {
    let mut t = tick(D + 5 * H + 600);
    t.in_force = false;
    let d = keeper::plan(0, true, &t);
    assert_eq!(
        d,
        Due {
            period: d.period,
            time: d.time,
            wake: u64::MAX,
            ..Due::default()
        }
    );
    // the newest entry is the old term's: a heartbeat, no digest
    t.in_force = true;
    t.own_head = false;
    let d = keeper::plan(0, false, &t);
    assert!(d.heartbeat);
    assert_eq!((d.daily, d.running), (None, None));
}

#[test]
fn stamped_forward_or_waits_below_the_floor() {
    let mut t = tick(D + 5 * H);
    let clock = u32::try_from(t.now / u64::from(P)).unwrap();
    // a start stamped ahead of the clock: sign at its period at once
    t.start_period = clock + 3;
    let d = keeper::plan(clock + 2, false, &t);
    assert!(!d.wait && d.heartbeat);
    assert_eq!(
        (d.period, d.time),
        (clock + 3, u64::from(clock + 3) * u64::from(P))
    );
    // the clock went back below what was signed: wait for it
    t.start_period = 0;
    let d = keeper::plan(clock + 2, true, &t);
    assert!(d.wait && !d.heartbeat && !d.rekey && d.daily.is_none());
    assert_eq!(d.wake, u64::from(clock + 2) * u64::from(P));
    // history on: period 0, never a wait
    t.p = 0;
    let d = keeper::plan(0, false, &t);
    assert_eq!((d.wait, d.period, d.time), (false, 0, t.now));
    // history on with a floor it can never reach: a wait without a wake time
    let d = keeper::plan(1, false, &t);
    assert!(d.wait);
    assert_eq!(d.wake, u64::MAX);
}

#[test]
fn ban_window_and_batch() {
    let mut t = tick(D + 5 * H);
    // up to 1,000 members no window; a restart that lost the ban time rekeys at once
    assert!(keeper::plan(0, true, &t).rekey);
    t.members = 1_001;
    assert!(keeper::plan(0, true, &t).rekey);
    t.ban_since = Some(t.now - 30);
    let d = keeper::plan(0, true, &t);
    assert!(!d.rekey);
    assert_eq!(d.wake, t.now + 30);
    t.ban_since = Some(t.now - 60);
    assert!(keeper::plan(0, true, &t).rekey);
    // a setting, at most 600 s
    t.ban_window = Some(9_999);
    t.ban_since = Some(t.now - 599);
    assert!(!keeper::plan(0, true, &t).rekey);
    t.ban_since = Some(t.now - 600);
    assert!(keeper::plan(0, true, &t).rekey);
    // nothing named: no ban rekey
    assert!(!keeper::plan(0, false, &t).rekey);
    // removals: at once, every 15 minutes, weekly
    t.removal_since = Some(t.now);
    t.members = 1_000;
    assert!(keeper::plan(0, false, &t).rekey);
    t.members = 20_000;
    let d = keeper::plan(0, false, &t);
    assert!(!d.rekey);
    assert_eq!(d.wake, t.now + 900);
    t.members = 20_001;
    assert_eq!(keeper::batch(None, t.members), 7 * DAY);
    t.batch = Some(5);
    t.removal_since = Some(t.now - 5);
    assert!(keeper::plan(0, false, &t).rekey);
}

fn er(p: u32) -> Er {
    Er {
        epoch: [3; 32],
        period: p,
    }
}

fn head() -> Head {
    Head {
        pos: Pos {
            rotations: 0,
            term: 2,
            seq: 4,
        },
        id: [4; 32],
    }
}

/// the floor write succeeds and the process dies before the heartbeat is stored: the restart signs that
/// period again, and a lower one stays refused
#[test]
fn a_lost_signature_signs_again_at_its_period() {
    let tk = Keypair::from_seed(&[1; 32]);
    let mut k = Keeper::open(CID, 10, &[], Disk::default()).unwrap();
    // signed, then lost with the process
    k.sign_heartbeat(&tk, head(), er(12), 12 * 900, [0; 16]).unwrap();
    let disk = k.into_store();
    assert_eq!(disk.floor(), 12);
    let mut k = Keeper::open(CID, disk.floor(), &disk.record(), disk.clone()).unwrap();
    let hb = k
        .sign_heartbeat(&tk, head(), er(12), 12 * 900 + 5, [0; 16])
        .unwrap();
    hb.verify(&tk.public()).unwrap();
    assert_eq!(k.store().floors, vec![12]);
    let low = k.sign_heartbeat(&tk, head(), er(11), 11 * 900, [0; 16]);
    assert_eq!(low.err(), Some(Error::Period));
}

/// the write fails or the process dies before it: nothing was signed, and the old floor still allows it
#[test]
fn a_failed_write_releases_nothing() {
    let tk = Keypair::from_seed(&[1; 32]);
    let disk = Disk {
        broken: true,
        ..Disk::default()
    };
    let mut k = Keeper::open(CID, 10, &[], disk).unwrap();
    assert_eq!(
        k.sign_heartbeat(&tk, head(), er(12), 12 * 900, [0; 16]).err(),
        Some(Error::NotHeld)
    );
    assert_eq!(k.reserve(13), Err(Error::NotHeld));
    assert_eq!(k.floor(), 10);
    let mut k = Keeper::open(CID, 10, &[], Disk::default()).unwrap();
    k.sign_heartbeat(&tk, head(), er(10), 10 * 900, [0; 16]).unwrap();
    assert!(k.store().floors.is_empty());
}

/// an entry's period goes through the floor before the entry is signed
#[test]
fn reserve_raises_the_floor_first() {
    let tk = Keypair::from_seed(&[1; 32]);
    let mut k = Keeper::open(CID, 0, &[], Disk::default()).unwrap();
    k.reserve(20).unwrap();
    k.reserve(20).unwrap();
    assert_eq!(k.store().floors, vec![20]);
    assert_eq!(k.reserve(19), Err(Error::Period));
    // a heartbeat at a lower period after a rekey at 20 is refused
    let low = k.sign_heartbeat(&tk, head(), er(18), 18 * 900, [0; 16]);
    assert_eq!(low.err(), Some(Error::Period));
    // a restart from the store keeps it
    let disk = k.into_store();
    let mut k = Keeper::open(CID, disk.floor(), &[], disk).unwrap();
    assert_eq!(k.reserve(19), Err(Error::Period));
}

fn tree(leaves: &[u32]) -> KeeperTree {
    let fresh: Vec<[u8; 32]> = (0..15u8).map(|i| [i + 1; 32]).collect();
    KeeperTree::first_keying(CID, Mode::Private, History::Off, 3, leaves, &fresh, &input())
        .unwrap()
        .0
}

fn input() -> RekeyInput<'static> {
    RekeyInput {
        salt: [7; 16],
        prev: [8; 32],
        period: 5,
        back: None,
    }
}

/// the rekey is stored and the process dies before rekeyed(): the restart names the lines again, finds
/// their leaves gone and clears them without a second rekey, which would be refused
#[test]
fn a_crash_between_rekey_and_rekeyed() {
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let mut k = Keeper::open(CID, 0, &[], Disk::default()).unwrap();
    k.apply(&ban(a)).unwrap();
    k.apply(&ban(b)).unwrap();
    let mut t = tick(D + 5 * H);
    t.members = 2_000;
    assert!(k.due(&t).rekey);
    let mut tr = tree(&[1, 2, 5]);
    let roster = [(a, Some(5)), (b, Some(2))];
    let (leaves, gone) = keeper::removal(&k.bans().named(), &tr, &roster).unwrap();
    assert_eq!((leaves.clone(), gone), (vec![2, 5], vec![]));
    let fresh: Vec<[u8; 32]> = (0..tr.path_nodes(&leaves, &[]).unwrap().len())
        .map(|i| [0x40 + i as u8; 32])
        .collect();
    tr.remove(&leaves, &fresh, &input()).unwrap();
    // the crash: the record still names both
    let disk = k.into_store();
    let mut k = Keeper::open(CID, 0, &disk.record(), Disk::default()).unwrap();
    assert_eq!(k.bans().named(), vec![a, b]);
    assert!(keeper::plan(0, true, &t).rekey);
    assert_eq!(tr.path_nodes(&[2, 5], &[]).err(), Some(Error::NotHeld));
    // the roster dropped one leaf with the stored rekey, the tree shows the other gone
    let roster = [(a, Some(5)), (b, None)];
    let (leaves, gone) = keeper::removal(&k.bans().named(), &tr, &roster).unwrap();
    assert_eq!((leaves, gone.clone()), (vec![], vec![a, b]));
    assert!(k.rekeyed(&gone).unwrap().is_empty());
    assert!(!k.due(&t).rekey);
    let back = Bans::from_bytes(&CID, &k.store().record()).unwrap();
    assert!(back.named().is_empty() && back.is_banned(&a) && back.is_banned(&b));
}

/// a ban applied while a rekey is built stays named for the next one
#[test]
fn a_ban_during_the_rekey_stays_named() {
    let (a, c) = ([1u8; 32], [3u8; 32]);
    let mut k = Keeper::open(CID, 0, &[], Disk::default()).unwrap();
    k.apply(&ban(a)).unwrap();
    let lines = k.bans().named();
    k.apply(&ban(c)).unwrap();
    assert_eq!(k.rekeyed(&lines).unwrap(), vec![c]);
    let back = Bans::from_bytes(&CID, &k.store().record()).unwrap();
    assert_eq!(back.named(), vec![c]);
    // a lift inside the window: still named, still shut out
    k.apply(&Action::LiftBan { heads: vec![c] }).unwrap();
    assert_eq!(k.bans().named(), vec![c]);
    assert!(!k.bans().is_banned(&c));
}

#[test]
fn removal_takes_exactly_the_named_lines() {
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let tr = tree(&[1, 2, 5]);
    let named = [a, b];
    let r = |x: &[([u8; 32], Option<u32>)]| keeper::removal(&named, &tr, x).err();
    assert_eq!(r(&[(a, Some(5))]), Some(Error::Value));
    assert_eq!(r(&[(a, Some(5)), (b, Some(5))]), Some(Error::Value));
    assert_eq!(r(&[(a, Some(5)), (a, Some(2)), (b, None)]), Some(Error::Value));
    assert_eq!(
        r(&[(a, Some(5)), (b, Some(2)), ([9; 32], None)]),
        Some(Error::Value)
    );
    // a leaf the tree never held counts as gone
    assert_eq!(
        keeper::removal(&named, &tr, &[(a, Some(5)), (b, Some(6))]).unwrap(),
        (vec![5], vec![b])
    );
}
