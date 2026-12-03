//! the keeper loop calls through the abi in every order an app can make them: a signature needs the floor of
//! its prepare passed back as stored, a crash between the steps signs nothing, and the rekey bookkeeping
//! survives a crash between the stored rekey and ktk_keeper_rekeyed

use ktk::digest::DAY;
use ktk::heartbeat::Heartbeat;
use ktk::keeper::{self, Tick};
use ktk::request::{Action, Request};
use ktk::sig::Keypair;
use ktk::types::{Head, Pos};

use crate::tests::*;
use crate::tree::{SAME_TERM_OTHER_KEY, rescues};
use crate::wire::Writer;
use crate::*;

fn state(w: &mut Writer, floor: u32, record: &[u8]) {
    w.bytes(&CID).u32(floor).bytes(record);
}

fn head() -> Head {
    Head {
        pos: Pos::new(0, 1, 3),
        id: [4; 32],
    }
}

fn heartbeat_in(floor: u32, period: u32) -> Vec<u8> {
    let mut w = Writer::default();
    state(&mut w, floor, &[]);
    w.bytes(&TERM_SEED)
        .bytes(&head().pos.bytes())
        .bytes(&head().id)
        .bytes(&[6; 32])
        .u32(period)
        .u64(u64::from(period) * 900)
        .bytes(&[0; 16]);
    w.done().to_vec()
}

fn prepare(floor: u32, period: u32) -> Result<(u32, u32), i32> {
    let mut w = Writer::default();
    state(&mut w, floor, &[]);
    w.u32(period);
    let f = fields(&ffi(ktk_keeper_prepare, &w.done())?);
    Ok((u32le(&f[0]), u32le(&f[1])))
}

fn heartbeat(floor: u32, period: u32) -> Result<Heartbeat, i32> {
    ffi(ktk_keeper_heartbeat, &heartbeat_in(floor, period)).map(|b| Heartbeat::parse(&b).unwrap())
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn prepare_then_store_then_sign() {
    let mut disk = 10;
    let (prev, floor) = prepare(disk, 12).unwrap();
    assert_eq!((prev, floor), (10, 12));
    // the app's write: only over the floor the prepare was given
    assert_eq!(disk, prev);
    disk = floor;
    let hb = heartbeat(disk, 12).unwrap();
    hb.verify(&Keypair::from_seed(&TERM_SEED).public()).unwrap();
    assert_eq!(hb.er.period, 12);
    // an unchanged floor: nothing new to store, and it signs
    assert_eq!(prepare(12, 12), Ok((12, 12)));
    assert_eq!(prepare(0, 0), Ok((0, 0)));
    assert!(heartbeat(0, 0).is_ok());
}

#[test]
fn a_signature_without_its_stored_prepare_is_refused() {
    // no prepare at all, or a prepare whose floor never reached the disk (a crash before the store): the
    // floor passed is the old one
    assert_eq!(heartbeat(10, 12).err(), Some(KTK_ERR_UNSAVED));
    assert_eq!(heartbeat(0, 1).err(), Some(KTK_ERR_UNSAVED));
    // that crash, then a restart: the same steps again from the old floor
    assert_eq!(prepare(10, 12), Ok((10, 12)));
    assert!(heartbeat(12, 12).is_ok());
}

#[test]
fn a_crash_after_the_store_signs_again() {
    // stored 12, signed, output lost: the same period signs again with no new prepare, the same bytes
    let a = heartbeat(12, 12).unwrap();
    let b = heartbeat(12, 12).unwrap();
    assert_eq!(a.encode(), b.encode());
    // stored 12, nothing signed, the clock moved on: a new prepare from 12
    assert_eq!(prepare(12, 13), Ok((12, 13)));
    assert_eq!(heartbeat(12, 13).err(), Some(KTK_ERR_UNSAVED));
    assert!(heartbeat(13, 13).is_ok());
}

#[test]
fn two_prepares_and_the_floor_below() {
    // two prepares from one stored floor: both answer, the app stores one (the write checks the floor given)
    assert_eq!(prepare(10, 12), Ok((10, 12)));
    assert_eq!(prepare(10, 14), Ok((10, 14)));
    // 14 stored: the lower prepare's period is now below the floor and never signs
    assert_eq!(heartbeat(14, 12).err(), Some(KTK_ERR_PERIOD));
    assert!(heartbeat(14, 14).is_ok());
    // 12 stored: the higher one is not stored
    assert_eq!(heartbeat(12, 14).err(), Some(KTK_ERR_UNSAVED));
    // below the floor: refused by the prepare and the signature alike
    assert_eq!(prepare(12, 11), Err(KTK_ERR_PERIOD));
    assert_eq!(heartbeat(12, 11).err(), Some(KTK_ERR_PERIOD));
    // a cut input
    let mut w = Writer::default();
    state(&mut w, 1, &[]);
    assert_eq!(ffi(ktk_keeper_prepare, &w.done()), Err(KTK_ERR_FRAMING));
}

/// first keying and rekey entries sign at the stored floor too: the floor is the input's last field
#[test]
fn entries_sign_only_at_the_stored_floor() {
    let first = |floor: u32| {
        let mut w = Writer::default();
        CTX(&mut w).u32(3).bytes(&leaves(&[0, 5]));
        entry_fields(&mut w, 1, &[7; 32], &[0; 32], 3);
        let mut v = w.done().to_vec();
        let n = v.len();
        v[n - 4..].copy_from_slice(&floor.to_le_bytes());
        ffi(ktk_keeper_first_keying, &v)
    };
    assert_eq!(first(2).err(), Some(KTK_ERR_UNSAVED));
    assert_eq!(first(4).err(), Some(KTK_ERR_PERIOD));
    assert!(first(3).is_ok());
    let r1 = first_keying(3, &[0, 5]);
    let again = |floor: u32| {
        let mut w = Writer::default();
        CTX(&mut w)
            .bytes(&r1.keeper)
            .u32(1)
            .bytes(&leaves(&[5]))
            .bytes(&leaves(&[]));
        entry_fields(&mut w, 2, &r1.epoch, &r1.epoch, 5);
        let mut v = w.done().to_vec();
        let n = v.len();
        v[n - 4..].copy_from_slice(&floor.to_le_bytes());
        ffi(ktk_keeper_rekey, &v)
    };
    assert_eq!(again(3).err(), Some(KTK_ERR_UNSAVED));
    assert_eq!(again(6).err(), Some(KTK_ERR_PERIOD));
    assert_eq!(prepare(3, 5), Ok((3, 5)));
    assert!(again(5).is_ok());
}

fn admin() -> Keypair {
    Keypair::from_seed(&[0x51; 32])
}

fn request(a: Action) -> Vec<u8> {
    Request::sign(&admin(), CID, head(), 1_790_000_000, [9; 16], a).encode()
}

fn ban(h: [u8; 32]) -> Vec<u8> {
    request(Action::Ban {
        delete_all: false,
        heads: vec![h],
    })
}

/// the record to store and the named lines
fn apply(record: &[u8], req: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let mut w = Writer::default();
    state(&mut w, 0, record);
    w.bytes(req).bytes(key);
    ffi(ktk_keeper_apply, &w.done()).map(two)
}

fn rekeyed(record: &[u8], lines: &[[u8; 32]]) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let mut w = Writer::default();
    state(&mut w, 0, record);
    w.bytes(&lines.concat());
    ffi(ktk_keeper_rekeyed, &w.done()).map(two)
}

fn two(o: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let f = fields(&o);
    assert_eq!(f.len(), 2);
    (f[0].clone(), f[1].clone())
}

fn removal(keeper: &[u8], record: &[u8], lines: &[([u8; 32], Option<u32>)]) -> Result<Vec<Vec<u8>>, i32> {
    let items: Vec<Vec<u8>> = lines
        .iter()
        .map(|(h, l)| {
            let mut v = h.to_vec();
            if let Some(l) = l {
                v.extend(l.to_le_bytes());
            }
            v
        })
        .collect();
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .u32(0)
        .bytes(keeper)
        .bytes(record)
        .list(items.iter().map(|x| x.as_slice()));
    ffi(ktk_keeper_removal, &w.done()).map(|o| fields(&o))
}

#[test]
fn bans_rekey_and_a_crash_between() {
    let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let key = admin().public();
    // a ban: the record comes back to store, with the named lines
    let (rec1, named) = apply(&[], &ban(a), &key).unwrap();
    assert_eq!(named, a.to_vec());
    // the record was not stored (a crash): applied again on the old record, the same record comes back
    assert_eq!(apply(&[], &ban(a), &key).unwrap().0, rec1);
    let (rec2, named) = apply(&rec1, &ban(b), &key).unwrap();
    assert_eq!(named, [a, b].concat());
    // refused, nothing to store: a wrong key, another community, a lift of a line not banned
    assert_eq!(apply(&rec2, &ban(c), &[0x77; 32]), Err(KTK_ERR_SIGNER));
    let other = Request::sign(&admin(), [9; 32], head(), 1, [9; 16], Action::Leave).encode();
    assert_eq!(apply(&rec2, &other, &key), Err(KTK_ERR_CID));
    let lift = request(Action::LiftBan { heads: vec![c] });
    assert_eq!(apply(&rec2, &lift, &key), Err(KTK_ERR_VALUE));
    // another action hands back the record given
    let leave = request(Action::Leave);
    assert_eq!(apply(&rec2, &leave, &key), Ok((rec2.clone(), [a, b].concat())));
    assert_eq!(apply(&[], &leave, &key), Ok((Vec::new(), Vec::new())));
    // the loop: a restart lost the ban time, so the rekey is due at once
    let t = Tick {
        now: 20_789 * DAY + 600,
        p: 900,
        in_force: true,
        members: 5_000,
        ..Tick::default()
    };
    let mut w = Writer::default();
    state(&mut w, 0, &rec2);
    w.u64(t.now)
        .u32(900)
        .u32(1)
        .u32(0)
        .u64(0)
        .u32(0)
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .bytes(&[])
        .u32(t.members)
        .bytes(&[])
        .bytes(&[]);
    let due = fields(&ffi(ktk_keeper_due, &w.done()).unwrap());
    let want = keeper::plan(0, true, &t);
    assert_eq!(due.len(), 10);
    assert_eq!(due[7], 1u32.to_le_bytes(), "rekey");
    assert_eq!(due[8], want.wake.to_le_bytes());
    assert_eq!(due[9], [a, b].concat());
    // leaves for the named lines, a rekey removing them, then the crash before rekeyed
    let r1 = first_keying(4, &[0, 5, 9]);
    let lines = [(a, Some(5)), (b, Some(9))];
    let out = removal(&r1.keeper, &rec2, &lines).unwrap();
    assert_eq!(out, vec![leaves(&[5, 9]), Vec::new()]);
    let r2 = rekey(&r1.keeper, 1, &[5, 9], &[], 2, &r1.epoch, 3).unwrap();
    // a ban applied meanwhile
    let (rec3, named) = apply(&rec2, &ban(c), &key).unwrap();
    assert_eq!(named.len(), 96);
    // restarted from rec3: the leaves are gone, so no second rekey; c stays named
    assert_eq!(removal(&r2.keeper, &rec3, &lines), Err(KTK_ERR_VALUE));
    let out = removal(&r2.keeper, &rec3, &[(a, Some(5)), (b, None), (c, Some(0))]).unwrap();
    assert_eq!(out, vec![leaves(&[0]), [a, b].concat()]);
    let (rec4, named) = rekeyed(&rec3, &[a, b]).unwrap();
    assert_eq!(named, c.to_vec());
    let back = ktk::bans::Bans::from_bytes(&CID, &rec4).unwrap();
    assert_eq!(back.named(), vec![c]);
    assert!(back.is_banned(&a) && back.is_banned(&b) && back.is_banned(&c));
    // rekeyed's record not stored either: the same call on rec3 gives rec4 again
    assert_eq!(rekeyed(&rec3, &[a, b]).unwrap().0, rec4);
}

#[test]
fn due_matches_the_core() {
    let base = 20_789 * DAY + 6 * 3_600 + 10;
    for (floor, start, hb, run) in [
        (0u32, 0u32, None, None),
        (base as u32 / 900 + 2, 0, Some(base - 60), Some(base - 10)),
        (0, base as u32 / 900 + 3, None, Some(base - 4_000)),
    ] {
        let t = Tick {
            now: base,
            p: 900,
            in_force: true,
            own_head: true,
            since: base - 2 * DAY,
            start_period: start,
            heartbeat: hb,
            running: run,
            members: 10,
            ..Tick::default()
        };
        let opt = |x: Option<u64>| x.map(u64::to_le_bytes).map(|b| b.to_vec()).unwrap_or_default();
        let mut w = Writer::default();
        state(&mut w, floor, &[]);
        w.u64(t.now)
            .u32(900)
            .u32(1)
            .u32(1)
            .u64(t.since)
            .u32(start)
            .bytes(&opt(hb))
            .bytes(&[])
            .bytes(&opt(run))
            .bytes(&[])
            .bytes(&[])
            .u32(10)
            .bytes(&[])
            .bytes(&[]);
        let f = fields(&ffi(ktk_keeper_due, &w.done()).unwrap());
        let d = keeper::plan(floor, false, &t);
        let b = |x: bool| u32::from(x).to_le_bytes().to_vec();
        assert_eq!(
            f,
            vec![
                b(d.wait),
                d.period.to_le_bytes().to_vec(),
                d.time.to_le_bytes().to_vec(),
                b(d.heartbeat),
                opt(d.daily),
                opt(d.running),
                b(d.list),
                b(d.rekey),
                d.wake.to_le_bytes().to_vec(),
                Vec::new(),
            ]
        );
    }
    // a flag other than 0 or 1, then a cut input
    let mut w = Writer::default();
    state(&mut w, 0, &[]);
    w.u64(base).u32(900).u32(2);
    assert_eq!(ffi(ktk_keeper_due, &w.done()), Err(KTK_ERR_VALUE));
    let mut w = Writer::default();
    state(&mut w, 0, &[]);
    w.u64(base).u32(900).u32(1);
    assert_eq!(ffi(ktk_keeper_due, &w.done()), Err(KTK_ERR_FRAMING));
}

/// the same-term rescue (spec 6.1) sits in one predicate: a later term always, the same term only under
/// another key and only while the reading stands
#[test]
fn same_term_rescue_is_one_switch() {
    let (k1, k2) = ([1u8; 8], [2u8; 8]);
    assert!(rescues((0, 3), &k1, (0, 2), &k1));
    assert!(rescues((1, 0), &k1, (0, 9), &k1));
    assert!(!rescues((0, 2), &k1, (0, 2), &k1));
    assert!(!rescues((0, 1), &k2, (0, 2), &k1));
    assert_eq!(rescues((0, 2), &k2, (0, 2), &k1), SAME_TERM_OTHER_KEY);
}

/// one valid input of each keeper loop call, for the fuzz
pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let key = admin().public();
    let rec = apply(&[], &ban(a), &key).unwrap().0;
    let rec = apply(&rec, &ban(b), &key).unwrap().0;
    let mut due = Writer::default();
    state(&mut due, 3, &rec);
    due.u64(20_789 * DAY + 7)
        .u32(900)
        .u32(1)
        .u32(1)
        .u64(20_780 * DAY)
        .u32(0)
        .u64(20_789 * DAY - 9)
        .bytes(&[])
        .u64(20_789 * DAY - 3_600)
        .u64(20_789 * DAY - 30)
        .bytes(&[])
        .u32(2_000)
        .u32(60)
        .bytes(&[]);
    let mut res = Writer::default();
    state(&mut res, 3, &rec);
    res.u32(9);
    let mut ap = Writer::default();
    state(&mut ap, 3, &rec);
    ap.bytes(&ban([3; 32])).bytes(&key);
    let mut rk = Writer::default();
    state(&mut rk, 3, &rec);
    rk.bytes(&[a, b].concat());
    let r1 = first_keying(4, &[0, 5, 9]);
    let mut rm = Writer::default();
    let items = [[&a[..], &5u32.to_le_bytes()].concat(), b.to_vec()];
    rm.bytes(&CID)
        .u32(1)
        .u32(0)
        .bytes(&r1.keeper)
        .bytes(&rec)
        .list(items.iter().map(|x| x.as_slice()));
    vec![
        ("keeper_due", ktk_keeper_due as Ext, due.done().to_vec()),
        ("keeper_prepare", ktk_keeper_prepare, res.done().to_vec()),
        ("keeper_heartbeat", ktk_keeper_heartbeat, heartbeat_in(12, 12)),
        ("keeper_apply", ktk_keeper_apply, ap.done().to_vec()),
        ("keeper_rekeyed", ktk_keeper_rekeyed, rk.done().to_vec()),
        ("keeper_removal", ktk_keeper_removal, rm.done().to_vec()),
    ]
}
