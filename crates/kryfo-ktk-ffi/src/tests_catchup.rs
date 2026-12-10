//! catch-up calls: window, digest build, member catch-up, missed keys, checkpoint state

use ktk::checkpoint::{Checkpoint, Delta, RoleItem};
use ktk::digest::DigestHeader;
use ktk::entry::{Entry, types};
use ktk::sets::{SetKind, set_root};
use ktk::types::Pos;

use crate::tests::{
    CID, CTX, Rk, TERM_SEED, apply, entry_fields, ffi, fields, first_keying, keys_of, leaves, list,
    rebuilt_member, rekey, rk, term_pub,
};
use crate::wire::Writer;
use crate::*;

const DAY: u64 = 86_400;

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn window_open(keeper: &[u8], period: u32) -> Result<Vec<u8>, i32> {
    let mut w = Writer::default();
    CTX(&mut w).bytes(keeper).u32(period);
    ffi(ktk_keeper_window_open, &w.done())
}

/// a built digest: keeper blob, header, id, whole parts
struct Dg {
    keeper: Vec<u8>,
    header: Vec<u8>,
    id: Vec<u8>,
    parts: Vec<Vec<u8>>,
}

fn digest_in(keeper: &[u8], dtype: u32, end: u64, head_seq: u64, period: u32) -> Vec<u8> {
    digest_at(keeper, dtype, end, head_seq, period, period)
}

fn digest_at(keeper: &[u8], dtype: u32, end: u64, head_seq: u64, period: u32, floor: u32) -> Vec<u8> {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(keeper)
        .u32(floor)
        .bytes(&TERM_SEED)
        .u32(dtype)
        .u64(end)
        .bytes(&Pos::new(0, 1, head_seq).bytes())
        .bytes(&[0x99; 32])
        .u32(period)
        .bytes(&[0; 32]);
    w.done().to_vec()
}

fn digest(keeper: &[u8], dtype: u32, end: u64, head_seq: u64, period: u32) -> Result<Dg, i32> {
    let f = fields(&ffi(
        ktk_keeper_digest,
        &digest_in(keeper, dtype, end, head_seq, period),
    )?);
    Ok(Dg {
        keeper: f[0].clone(),
        header: f[1].clone(),
        id: f[2].clone(),
        parts: fields(&f[3]),
    })
}

fn catch_up_in(m: &[u8], d: &Dg, others: &[Vec<u8>], entry: Option<&Rk>) -> Vec<u8> {
    let tp = term_pub();
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(m)
        .bytes(&tp)
        .bytes(&d.parts[0])
        .bytes(&list(others))
        .bytes(entry.map_or(&[][..], |r| &r.wire))
        .bytes(if entry.is_some() { &tp[..] } else { &[] });
    w.done().to_vec()
}

/// member blob, list status, missed items
type Caught = (Vec<u8>, u32, Vec<Vec<u8>>);

fn catch_up(m: &[u8], d: &Dg, entry: Option<&Rk>) -> Result<Caught, i32> {
    let f = fields(&ffi(ktk_member_digest, &catch_up_in(m, d, &d.parts[1..], entry))?);
    Ok((f[0].clone(), u32le(&f[1]), fields(&f[2])))
}

fn missed_keys(item: &[u8], period: u32) -> Result<Vec<Vec<u8>>, i32> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(item)
        .u32(period)
        .bytes(&[0xAB; 16])
        .done();
    ffi(ktk_missed_keys, &w).map(|o| fields(&o))
}

fn advance(m: &[u8], p: u32) -> Vec<u8> {
    let w = Writer::default().bytes(&CID).u32(0).bytes(m).u32(p).done();
    ffi(ktk_member_advance, &w).unwrap()
}

/// a history-off private tree of depth 3: the first keying at period 3, the window opened there, leaf 4
/// removed at period 4, leaf 5 joined at period 5
struct World {
    r1: Rk,
    r2: Rk,
    r3: Rk,
    members: Vec<Vec<u8>>,
}

fn world() -> World {
    let r1 = first_keying(3, &[0, 1, 2, 3, 4]);
    let members: Vec<Vec<u8>> = [0, 1, 4]
        .iter()
        .map(|&j| rebuilt_member(&r1, j, true, &[]).unwrap())
        .collect();
    let k = window_open(&r1.keeper, 3).unwrap();
    assert_eq!(u32le(&k[4..8]), 2, "a keeper blob with a window is version 2");
    let r2 = rekey(&k, 1, &[4], &[], 2, &r1.epoch, 4).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[], &[5], 3, &r2.epoch, 5).unwrap();
    assert_eq!(u32le(&r3.keeper[4..8]), 2, "rekeys keep the window");
    World { r1, r2, r3, members }
}

#[test]
fn abi2_blobs_stay_version_1() {
    let r1 = first_keying(3, &[0, 1]);
    assert_eq!(u32le(&r1.keeper[4..8]), 1);
    let r2 = rekey(&r1.keeper, 1, &[1], &[], 2, &r1.epoch, 4).unwrap();
    assert_eq!(u32le(&r2.keeper[4..8]), 1, "no window unless opened");
    // without a window no digest; before the first keying no window
    assert_eq!(digest(&r2.keeper, 1, 2 * DAY, 2, 4).err(), Some(KTK_ERR_NOT_HELD));
    // a window cannot start below the root's period
    assert_eq!(window_open(&r2.keeper, 3), Err(KTK_ERR_PERIOD));
    let k = window_open(&r2.keeper, 4).unwrap();
    // keeper_info reads both versions alike
    let info = |b: &[u8]| {
        let mut w = Writer::default();
        CTX(&mut w).bytes(b);
        fields(&ffi(ktk_keeper_info, &w.done()).unwrap())[..4].to_vec()
    };
    assert_eq!(info(&k), info(&r2.keeper));
    // a version 2 blob whose window is cut or bent is refused
    assert_eq!(window_open(&k[..k.len() - 1], 4), Err(KTK_ERR_BLOB));
    let mut bad = k.clone();
    bad[4..8].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(window_open(&bad, 4), Err(KTK_ERR_BLOB));
}

#[test]
fn a_member_catches_up_through_a_daily_digest() {
    let w = world();
    let d = digest(&w.r3.keeper, 1, 2 * DAY, 4, 6).unwrap();
    let h = DigestHeader::parse(&d.header).unwrap();
    assert!(h.list && h.list_len == 2);
    assert_eq!(h.id().to_vec(), d.id);
    // the window starts again at the digest's end
    assert_eq!(u32le(&d.keeper[4..8]), 2);
    // a member present all day: the end keys and the two missed epochs
    let (a, status, items) = catch_up(&w.members[0], &d, Some(&w.r3)).unwrap();
    assert_eq!(status, 1);
    assert_eq!(items.len(), 2);
    let online = advance(&apply(&apply(&w.members[0], &w.r2).unwrap(), &w.r3).unwrap(), 6);
    assert_eq!(keys_of(&a, &w.r3.epoch), keys_of(&online, &w.r3.epoch));
    let at_r2 = apply(&w.members[0], &w.r2).unwrap();
    assert_eq!(items[0][..32], w.r2.epoch[..]);
    assert_eq!(missed_keys(&items[0], 4).unwrap(), keys_of(&at_r2, &w.r2.epoch));
    assert_eq!(missed_keys(&items[1], 6).unwrap(), keys_of(&online, &w.r3.epoch));
    assert_eq!(missed_keys(&items[0], 3), Err(KTK_ERR_PERIOD));
    // the blob moved on: the next rekey applies, the digest's entry gave its position
    let r4 = rekey(&d.keeper, 1, &[1], &[], 5, &w.r3.epoch, 7).unwrap();
    let a4 = apply(&a, &r4).unwrap();
    assert_eq!(
        keys_of(&a4, &r4.epoch),
        keys_of(&apply(&online, &r4).unwrap(), &r4.epoch)
    );
    // a member removed in the window opens nothing
    assert_eq!(
        catch_up(&w.members[2], &d, Some(&w.r3)).err(),
        Some(KTK_ERR_NOT_HELD)
    );
    // the end epoch's entry is needed, and it must be that epoch's
    assert_eq!(catch_up(&w.members[1], &d, None).err(), Some(KTK_ERR_NOT_HELD));
    assert_eq!(
        catch_up(&w.members[1], &d, Some(&w.r2)).err(),
        Some(KTK_ERR_EPOCH)
    );
    // a member that applied the rekeys itself takes the digest without the list
    let (b, s, items) = catch_up(&online, &d, None).unwrap();
    assert_eq!((s, items.len()), (2, 0));
    assert_eq!(keys_of(&b, &w.r3.epoch), keys_of(&online, &w.r3.epoch));
    // a member ticked past the start period: end keys, no list
    let late = advance(&w.members[1], 4);
    let (_, s, _) = catch_up(&late, &d, Some(&w.r3)).unwrap();
    assert_eq!(s, 2);
    // without the list parts: no list
    let wraps_only: Vec<Vec<u8>> = Vec::new();
    let f = fields(
        &ffi(
            ktk_member_digest,
            &catch_up_in(&w.members[1], &d, &wraps_only, Some(&w.r3)),
        )
        .unwrap(),
    );
    assert_eq!(u32le(&f[1]), 2);
    // a part bent, or of another digest, is refused
    let mut bent = d.parts.clone();
    let n = bent[1].len();
    bent[1][n - 1] ^= 1;
    let f = ffi(
        ktk_member_digest,
        &catch_up_in(&w.members[1], &d, &bent[1..], Some(&w.r3)),
    );
    assert_eq!(f.err(), Some(KTK_ERR_SIGNATURE));
    // a part of another digest of the same keeper
    let other = digest(&w.r3.keeper, 1, 2 * DAY, 4, 6).unwrap();
    let mut mixed = d.parts[1..].to_vec();
    mixed[0] = other.parts[1].clone();
    let f = ffi(
        ktk_member_digest,
        &catch_up_in(&w.members[1], &d, &mixed, Some(&w.r3)),
    );
    assert_eq!(f.err(), Some(KTK_ERR_VALUE));
    // the running digest of the next day starts at this one's end; a member at it opens an empty list
    let r = digest(&d.keeper, 2, 2 * DAY + 3 * 3600, 4, 6).unwrap();
    let rh = DigestHeader::parse(&r.header).unwrap();
    assert_eq!(rh.start_er, h.end_er);
    assert!(rh.list && rh.list_len == 0);
    let (_, s, items) = catch_up(&a, &r, None).unwrap();
    assert_eq!((s, items.len()), (1, 0));
    // a running digest at 04:00 carries no list and leaves the window as it was
    let r5 = digest(&d.keeper, 2, 2 * DAY + 4 * 3600, 4, 6).unwrap();
    assert_eq!(r5.keeper, d.keeper);
    assert!(!DigestHeader::parse(&r5.header).unwrap().list);
    assert_eq!(catch_up(&a, &r5, None).unwrap().1, 0);
    // an older digest than the blob's entry is refused: end head before the entry of r4
    let old = digest(&d.keeper, 2, 2 * DAY + 3 * 3600, 3, 6).unwrap();
    assert_eq!(catch_up(&a4, &old, None).err(), Some(KTK_ERR_EPOCH));
    // the floor: the digest signs at the stored floor only
    let x = digest_at(&w.r3.keeper, 1, 2 * DAY, 4, 6, 5);
    assert_eq!(ffi(ktk_keeper_digest, &x).err(), Some(KTK_ERR_UNSAVED));
    let x = digest_at(&w.r3.keeper, 1, 2 * DAY, 4, 6, 7);
    assert_eq!(ffi(ktk_keeper_digest, &x).err(), Some(KTK_ERR_PERIOD));
}

/// 9.4: a member keeps R(start ER) of the open window from the daily digest that
/// started it, so one online for part of the day (it applied a rekey of the window, or ticked past the start
/// period) still opens the next daily digest's list; the cover wrap still decides who is present
#[test]
fn part_day_members_keep_the_start_root() {
    let w = world();
    let d = digest(&w.r3.keeper, 1, 2 * DAY, 4, 6).unwrap();
    let h = DigestHeader::parse(&d.header).unwrap();
    // members that took day 1's daily digest: away all day (0, 1), or online and already at its end
    let (a, s, _) = catch_up(&w.members[0], &d, Some(&w.r3)).unwrap();
    assert_eq!(s, 1);
    assert_eq!(
        u32le(&a[4..8]),
        4,
        "a daily digest keeps the next window's start root"
    );
    let (gone, _, _) = catch_up(&w.members[1], &d, Some(&w.r3)).unwrap();
    let online = advance(&apply(&apply(&w.members[0], &w.r2).unwrap(), &w.r3).unwrap(), 6);
    assert_eq!(u32le(&online[4..8]), 3, "rekeys alone give no start root");
    let (on, s, _) = catch_up(&online, &d, None).unwrap();
    assert_eq!((s, u32le(&on[4..8])), (2, 4));
    // day 2: leaf 1 removed at period 7, leaf 6 joined at period 8, the daily digest at period 9
    let r4 = rekey(&d.keeper, 1, &[1], &[], 5, &w.r3.epoch, 7).unwrap();
    let r5 = rekey(&r4.keeper, 1, &[], &[6], 6, &r4.epoch, 8).unwrap();
    let d2 = digest(&r5.keeper, 1, 3 * DAY, 7, 9).unwrap();
    let h2 = DigestHeader::parse(&d2.header).unwrap();
    assert_eq!(h2.start_er, h.end_er);
    assert!(h2.list && h2.list_len == 2);
    // online in the morning: applied r4 itself, then away
    let morning = apply(&a, &r4).unwrap();
    assert_eq!(u32le(&morning[4..8]), 4, "a rekey carries the start root");
    let (b, s, items) = catch_up(&morning, &d2, Some(&r5)).unwrap();
    assert_eq!(s, 1);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0][..32], r4.epoch[..]);
    assert_eq!(items[1][..32], r5.epoch[..]);
    let all_day = apply(&morning, &r5).unwrap();
    assert_eq!(missed_keys(&items[0], 7).unwrap(), keys_of(&morning, &r4.epoch));
    assert_eq!(
        missed_keys(&items[1], 9).unwrap(),
        keys_of(&advance(&all_day, 9), &r5.epoch)
    );
    assert_eq!(keys_of(&b, &r5.epoch), keys_of(&advance(&all_day, 9), &r5.epoch));
    // read-auth after a digest: the end epoch's seed from the extras; the one before only when the end rekey
    // replaced the member's own epoch
    let ra = |m: &[u8]| {
        let w = Writer::default().bytes(&CID).u32(0).bytes(m).done();
        fields(&ffi(ktk_member_read_auth, &w).unwrap())
    };
    let off60 = |r: &Rk| {
        ktk::rekey::RekeyHeader::parse(&ktk::entry::Entry::parse(&r.wire).unwrap().body)
            .unwrap()
            .read_auth
            .to_vec()
    };
    assert_eq!((ra(&b)[2].clone(), ra(&b)[5].clone()), (off60(&r5), off60(&r4)));
    let (jumped, s, items) = catch_up(&advance(&a, 7), &d2, Some(&r5)).unwrap();
    assert_eq!((s, items.len()), (1, 2));
    assert_eq!(ra(&jumped)[2], off60(&r5));
    assert!(
        ra(&jumped)[5].is_empty(),
        "two rekeys jumped: the one before is not known"
    );
    // the online member that took day 1's digest at its end opens day 2's list too
    let (_, s, _) = catch_up(&apply(&on, &r4).unwrap(), &d2, Some(&r5)).unwrap();
    assert_eq!(s, 1);
    // never took a digest: no start root, so a rekey of the window means replay
    let (_, s, items) = catch_up(&apply(&online, &r4).unwrap(), &d2, Some(&r5)).unwrap();
    assert_eq!((s, items.len()), (2, 0));
    // removed in the window: its start root opens nothing
    assert_eq!(catch_up(&gone, &d2, Some(&r5)).err(), Some(KTK_ERR_NOT_HELD));
    // the next window starts at d2's end: the member keeps that root, not day 1's
    assert_eq!(u32le(&b[4..8]), 4);
    let r6 = rekey(&d2.keeper, 1, &[], &[7], 7, &r5.epoch, 10).unwrap();
    let r = digest(&r6.keeper, 2, 3 * DAY + 3 * 3600, 8, 11).unwrap();
    assert_eq!(DigestHeader::parse(&r.header).unwrap().start_er, h2.end_er);
    let (c, s, items) = catch_up(&apply(&b, &r6).unwrap(), &r, Some(&r6)).unwrap();
    assert_eq!((s, items.len()), (1, 1));
    // a running digest keeps the start root it used, and the seeds of an epoch it did not move
    assert_eq!(u32le(&c[4..8]), 4);
    assert_eq!(ra(&c), ra(&apply(&b, &r6).unwrap()));
    // a rebuild in the window drops it: that digest comes without the list (9.1)
    let rb = rekey(&d2.keeper, 3, &[], &[], 7, &r5.epoch, 10).unwrap();
    assert_eq!(u32le(&rebuilt_member(&rb, 0, false, &b).unwrap()[4..8]), 3);
    // a bent or cut version 2 blob is refused, and so is one with history on
    assert_eq!(catch_up(&b[..b.len() - 1], &d2, None).err(), Some(KTK_ERR_BLOB));
    let info = |h: u32| {
        let w = Writer::default().bytes(&CID).u32(h).bytes(&b).done();
        ffi(ktk_member_info, &w).map(|_| ())
    };
    assert_eq!(info(0), Ok(()));
    assert_eq!(info(1), Err(KTK_ERR_BLOB));
}

/// a root-only rekey (a link reset) puts node 1 in the window; a public join is a joined leaf, so the joiner
/// gets no list while the members present all day do
#[test]
fn root_only_rekeys_and_public_joins_are_in_the_window() {
    let pub_ctx = |w: &mut Writer| {
        w.bytes(&CID).u32(2).u32(0);
    };
    let mut w = Writer::default();
    pub_ctx(&mut w);
    w.u32(3).bytes(&crate::tests::leaves(&[0, 1]));
    crate::tests::entry_fields(&mut w, 1, &[7; 32], &[0; 32], 3);
    let r1 = crate::tests::rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let mut w = Writer::default();
    pub_ctx(&mut w);
    w.bytes(&r1.keeper).u32(4);
    let k = ffi(ktk_keeper_window_open, &w.done()).unwrap();
    // the root-only rekey
    let mut w = Writer::default();
    pub_ctx(&mut w);
    w.bytes(&k)
        .u32(1)
        .bytes(&crate::tests::leaves(&[]))
        .bytes(&crate::tests::leaves(&[]));
    crate::tests::entry_fields(&mut w, 2, &r1.epoch, &r1.epoch, 4);
    let r2 = crate::tests::rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap());
    let keeper_digest = |keeper: &[u8], dtype: u32, end: u64, period: u32| {
        let mut w = Writer::default();
        pub_ctx(&mut w);
        w.bytes(keeper)
            .u32(period)
            .bytes(&TERM_SEED)
            .u32(dtype)
            .u64(end)
            .bytes(&Pos::new(0, 1, 2).bytes())
            .bytes(&[0x98; 32])
            .u32(period)
            .bytes(&[0; 32]);
        let f = fields(&ffi(ktk_keeper_digest, &w.done()).unwrap());
        Dg {
            keeper: f[0].clone(),
            header: f[1].clone(),
            id: f[2].clone(),
            parts: fields(&f[3]),
        }
    };
    let d = keeper_digest(&r2.keeper, 1, 2 * DAY, 6);
    let h = DigestHeader::parse(&d.header).unwrap();
    assert_eq!(h.list_len, 1);
    assert_eq!(d.id, h.id().to_vec());
    // the member climbs through the node 1 wrap; it was present all day
    let (m, s, items) = catch_up(&a, &d, Some(&r2)).unwrap();
    assert_eq!((s, items.len()), (1, 1));
    let online = advance(&apply(&a, &r2).unwrap(), 6);
    assert_eq!(keys_of(&m, &r2.epoch), keys_of(&online, &r2.epoch));
    // a public join at leaf 5 in the next window
    let j = crate::tests::join_request(&CID);
    let mut w = Writer::default();
    pub_ctx(&mut w);
    w.bytes(&d.keeper)
        .bytes(&TERM_SEED)
        .u32(1)
        .u32(5)
        .bytes(&j.request)
        .u32(6)
        .u32(1)
        .u32(1)
        .u32(1)
        .u64(1)
        .bytes(b"")
        .bytes(&[0; 16])
        .bytes(&Pos::new(0, 1, 2).bytes())
        .bytes(&r2.epoch)
        .bytes(&[0; 32])
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    let p = fields(&ffi(ktk_keeper_join_packet, &w.done()).unwrap());
    assert_eq!(u32le(&p[0][4..8]), 2);
    let r = keeper_digest(&p[0], 2, 2 * DAY + 3 * 3600, 6);
    // the member present since the window start opens the (empty) list
    let (_, s, items) = catch_up(&m, &r, None).unwrap();
    assert_eq!((s, items.len()), (1, 0));
    // the joiner holds the start epoch at the start period but no cover node is on its path
    let jw = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&j.xw)
        .bytes(&j.request)
        .bytes(&p[1])
        .bytes(&p[2])
        .bytes(&term_pub())
        .done();
    let jm = fields(&ffi(ktk_join_packet_open, &jw).unwrap())[0].clone();
    let (_, s, _) = catch_up(&jm, &r, None).unwrap();
    assert_eq!(s, 2);
}

/// history on: digest wraps only, no list; a grow inside the window renumbers what the member climbs
#[test]
fn history_on_and_a_grow() {
    let on = |w: &mut Writer| {
        w.bytes(&CID).u32(1).u32(1);
    };
    let mut w = Writer::default();
    on(&mut w);
    w.u32(1).bytes(&crate::tests::leaves(&[0, 1]));
    crate::tests::entry_fields(&mut w, 1, &[7; 32], &[0; 32], 0);
    let r1 = crate::tests::rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let mut w = Writer::default();
    on(&mut w);
    w.bytes(&r1.keeper).u32(0);
    let k = ffi(ktk_keeper_window_open, &w.done()).unwrap();
    let rekey_on = |keeper: &[u8], kind: u32, joined: &[u32], at: u64, prev: &[u8]| {
        let mut w = Writer::default();
        on(&mut w);
        w.bytes(keeper)
            .u32(kind)
            .bytes(&crate::tests::leaves(&[]))
            .bytes(&crate::tests::leaves(joined));
        crate::tests::entry_fields(&mut w, at, prev, prev, 0);
        crate::tests::rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap())
    };
    let r2 = rekey_on(&k, 4, &[], 2, &r1.epoch);
    let r3 = rekey_on(&r2.keeper, 1, &[3], 3, &r2.epoch);
    let mut w = Writer::default();
    on(&mut w);
    w.bytes(&r3.keeper)
        .u32(0)
        .bytes(&TERM_SEED)
        .u32(1)
        .u64(2 * DAY)
        .bytes(&Pos::new(0, 1, 3).bytes())
        .bytes(&[0x97; 32])
        .u32(0)
        .bytes(&[0; 32]);
    let f = fields(&ffi(ktk_keeper_digest, &w.done()).unwrap());
    let h = DigestHeader::parse(&f[1]).unwrap();
    assert!(!h.list);
    assert_eq!(h.depth, 2);
    // a member of depth 1 at the first keying (history on: member calls take history 1)
    let (cert, mc) = crate::tests::cert_for(0, &TERM_SEED);
    let seed = [0x60; 32];
    let public = ktk::xwing::public_key(&seed).unwrap();
    let page = Writer::default()
        .u32(0)
        .bytes(&public)
        .bytes(&cert)
        .done()
        .to_vec();
    let mut w = Writer::default();
    on(&mut w);
    w.bytes(&r1.keeper).bytes(&list(&[page]));
    let seals = fields(&ffi(ktk_keeper_rebuild_seals, &w.done()).unwrap());
    let item = fields(&seals[0])[0].clone();
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .u32(1)
        .bytes(&term_pub())
        .bytes(&mc)
        .bytes(&[])
        .bytes(&r1.wire)
        .u32(0)
        .bytes(&seed)
        .bytes(&item)
        .bytes(&r1.list)
        .bytes(&list(&r1.parts));
    let m = fields(&ffi(ktk_member_rebuilt, &w.done()).unwrap())[0].clone();
    let parts = fields(&f[3]);
    let tp = term_pub();
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(1)
        .bytes(&m)
        .bytes(&tp)
        .bytes(&parts[0])
        .bytes(&list(&parts[1..]))
        .bytes(&r3.wire)
        .bytes(&tp);
    let g = fields(&ffi(ktk_member_digest, &w.done()).unwrap());
    assert_eq!(u32le(&g[1]), 0);
    assert_eq!(u32le(&g[0][4..8]), 3, "history on keeps no start root");
    let info = fields(
        &ffi(
            ktk_member_info,
            &Writer::default().bytes(&CID).u32(1).bytes(&g[0]).done(),
        )
        .unwrap(),
    );
    assert_eq!((u32le(&info[0]), u32le(&info[1])), (0, 2), "leaf 0 at depth 2");
    assert_eq!(info[4], r3.epoch);
}

fn role(k: u8, r: u8) -> Vec<u8> {
    let card = if r >= 4 { [k; 32] } else { [0; 32] };
    [&[k; 32][..], &[r], &card[..]].concat()
}

fn state(roles: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(&list(roles))
        .bytes(&list(&[]))
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    w.done().to_vec()
}

fn checkpoint(roles: &[Vec<u8>], delta: Vec<RoleItem>, complete: bool) -> Vec<u8> {
    let refs: Vec<&[u8]> = roles.iter().map(|x| x.as_slice()).collect();
    Checkpoint {
        previous: [3; 32],
        roles_root: set_root(SetKind::Roles, &refs),
        settings_hash: set_root(SetKind::Settings, &[]),
        ban_root: set_root(SetKind::Bans, &[]),
        removed_root: set_root(SetKind::Removed, &[]),
        timeout_root: set_root(SetKind::Timeouts, &[]),
        depth: 4,
        complete,
        delta: if complete {
            Delta {
                roles: delta,
                ..Delta::default()
            }
        } else {
            Delta::default()
        },
    }
    .encode()
    .unwrap()
}

#[test]
fn checkpoint_read_applies_the_delta() {
    let item = |k: u8, r: u8| RoleItem {
        key: [k; 32],
        role: r,
        card: if r >= 4 { [k; 32] } else { [0; 32] },
    };
    let read = |pt: &[u8], before: &[Vec<u8>]| {
        let mut x = Writer::default();
        x.bytes(pt).u64(1_000);
        for l in fields(&state(before)) {
            x.bytes(&l);
        }
        ffi(ktk_checkpoint_read, &x.done())
    };
    let after = vec![role(1, 5), role(2, 2)];
    let pt = checkpoint(&after, vec![item(1, 5), item(2, 2), item(3, 0)], true);
    let out = fields(&read(&pt, &[role(3, 4)]).unwrap());
    assert_eq!(out[0], [3; 32]);
    assert_eq!(u32le(&out[1]), 4);
    assert_eq!(fields(&out[2]), after);
    // another previous state gives other roots: refused, replay
    assert_eq!(read(&pt, &[role(4, 4)]).err(), Some(KTK_ERR_VALUE));
    // an incomplete delta: replay
    let pt = checkpoint(&after, vec![], false);
    assert_eq!(read(&pt, &[]).err(), Some(KTK_ERR_NOT_HELD));
    // items out of order or of the wrong size
    assert_eq!(read(&pt, &[role(2, 2), role(1, 5)]).err(), Some(KTK_ERR_ORDER));
    assert_eq!(read(&pt, &[vec![1; 64]]).err(), Some(KTK_ERR_FRAMING));
}

fn setting(f: u16, v: &[u8]) -> Vec<u8> {
    [&f.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
}

fn ban(k: u8, kind: u8) -> Vec<u8> {
    [&[k; 32][..], &[kind]].concat()
}

fn timeout(k: u8, end: u64) -> Vec<u8> {
    [&[k; 32][..], &end.to_be_bytes()].concat()
}

/// a state as four lists, as checkpoint_read and keeper_checkpoint take it
fn sets(roles: &[Vec<u8>], settings: &[Vec<u8>], bans: &[Vec<u8>], timeouts: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::default();
    for l in [roles, settings, bans, timeouts] {
        w.bytes(&list(l));
    }
    w.done().to_vec()
}

/// a written checkpoint: entry, id, complete, the state to keep (four lists, as given back)
struct Cp {
    wire: Vec<u8>,
    id: Vec<u8>,
    complete: u32,
    kept: Vec<u8>,
}

struct CpIn<'a> {
    keeper: &'a [u8],
    floor: u32,
    seq: u64,
    prev: &'a [u8],
    time: u64,
    period: u32,
    previous: &'a [u8],
    before: &'a [u8],
    now: &'a [u8],
    removed: &'a [Vec<u8>],
}

fn checkpoint_in(c: &CpIn) -> Vec<u8> {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(c.keeper)
        .u32(c.floor)
        .bytes(&TERM_SEED)
        .bytes(&Pos::new(0, 1, c.seq).bytes())
        .bytes(c.prev)
        .u64(c.time)
        .u32(c.period)
        .bytes(c.previous);
    let mut v = w.done().to_vec();
    v.extend_from_slice(c.before);
    v.extend_from_slice(c.now);
    v.extend_from_slice(&Writer::default().bytes(&list(c.removed)).done());
    v
}

fn write_checkpoint(c: &CpIn) -> Result<Cp, i32> {
    let f = fields(&ffi(ktk_keeper_checkpoint, &checkpoint_in(c))?);
    let mut kept = Writer::default();
    for l in &f[3..7] {
        kept.bytes(l);
    }
    Ok(Cp {
        wire: f[0].clone(),
        id: f[1].clone(),
        complete: u32le(&f[2]),
        kept: kept.done().to_vec(),
    })
}

/// a digest whose end head is (seq, id), naming a checkpoint
fn digest_ending(keeper: &[u8], end: u64, seq: u64, head: &[u8], period: u32, cp: &[u8]) -> Dg {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(keeper)
        .u32(period)
        .bytes(&TERM_SEED)
        .u32(1)
        .u64(end)
        .bytes(&Pos::new(0, 1, seq).bytes())
        .bytes(head)
        .u32(period)
        .bytes(cp);
    let f = fields(&ffi(ktk_keeper_digest, &w.done()).unwrap());
    Dg {
        keeper: f[0].clone(),
        header: f[1].clone(),
        id: f[2].clone(),
        parts: fields(&f[3]),
    }
}

/// a member opens a checkpoint entry with its log key and reads it over the state it kept
fn member_reads(m: &[u8], epoch: &[u8], wire: &[u8], time: u64, before: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let log = keys_of(m, epoch)[1].clone();
    let o = fields(&ffi(
        ktk_entry_open,
        &Writer::default()
            .bytes(&log)
            .bytes(&term_pub())
            .bytes(wire)
            .done(),
    )?);
    assert_eq!(u32le(&o[0]), u32::from(types::CHECKPOINT));
    let mut x = Writer::default();
    x.bytes(&o[3]).u64(time);
    let mut v = x.done().to_vec();
    v.extend_from_slice(before);
    ffi(ktk_checkpoint_read, &v).map(|o| fields(&o))
}

/// the keeper writes the checkpoint as the last entry before the daily digest, which ends at it; a member
/// that skipped the day opens it with the end keys and gets the keeper's state; the next day's chains to it
#[test]
fn the_daily_digest_ends_at_the_checkpoint() {
    let w = world();
    let empty = sets(&[], &[], &[], &[]);
    let now = sets(
        &[role(1, 5), role(2, 2)],
        &[setting(1, b"name")],
        &[ban(0x21, 1), ban(0x23, 2)],
        &[timeout(0x31, 2 * DAY + 3600), timeout(0x32, 10)],
    );
    let removed = vec![vec![4; 32]];
    let day1 = CpIn {
        keeper: &w.r3.keeper,
        floor: 6,
        seq: 4,
        prev: &w.r3.epoch,
        time: 2 * DAY,
        period: 6,
        previous: &[0; 32],
        before: &empty,
        now: &now,
        removed: &removed,
    };
    let c1 = write_checkpoint(&day1).unwrap();
    assert_eq!(c1.complete, 1);
    let e = Entry::parse(&c1.wire).unwrap();
    let p = e.header.prefix;
    assert_eq!(e.id().to_vec(), c1.id);
    assert_eq!(p.etype, types::CHECKPOINT);
    assert_eq!((p.pos, p.prev.to_vec()), (Pos::new(0, 1, 4), w.r3.epoch.clone()));
    assert_eq!(
        (p.epoch.to_vec(), p.period, p.time),
        (w.r3.epoch.clone(), 6, 2 * DAY)
    );
    assert!(e.verify_sig(&term_pub()).is_ok());
    // the timeout that ended before the checkpoint is not in the state kept
    assert_eq!(fields(&fields(&c1.kept)[3]), vec![timeout(0x31, 2 * DAY + 3600)]);
    // the daily digest ends at it, at its (epoch, period)
    let d = digest_ending(&w.r3.keeper, 2 * DAY, 4, &c1.id, 6, &c1.id);
    let h = DigestHeader::parse(&d.header).unwrap();
    assert_eq!(h.end_head.id.to_vec(), c1.id);
    assert_eq!(
        (h.end_er.epoch.to_vec(), h.end_er.period),
        (w.r3.epoch.clone(), 6)
    );
    // a member away all day: the digest's end keys open it, the delta gives the keeper's state
    let (a, s, _) = catch_up(&w.members[0], &d, Some(&w.r3)).unwrap();
    assert_eq!(s, 1);
    let got = member_reads(&a, &w.r3.epoch, &c1.wire, 2 * DAY, &empty).unwrap();
    assert_eq!(got[0], [0; 32]);
    assert_eq!(u32le(&got[1]), 3);
    assert_eq!(got[2..], fields(&c1.kept)[..]);

    // day two: a rekey after the checkpoint, then the next checkpoint with what changed
    let mut x = Writer::default();
    CTX(&mut x)
        .bytes(&d.keeper)
        .u32(1)
        .bytes(&leaves(&[1]))
        .bytes(&leaves(&[]));
    entry_fields(&mut x, 5, &c1.id, &w.r3.epoch, 7);
    let r4 = rk(&ffi(crate::ktk_keeper_rekey, &x.done()).unwrap());
    let now2 = sets(&[role(1, 5)], &[setting(1, b"new name")], &[ban(0x23, 2)], &[]);
    let removed2 = vec![vec![4; 32], vec![9; 32]];
    let day2 = CpIn {
        keeper: &r4.keeper,
        floor: 8,
        seq: 6,
        prev: &r4.epoch,
        time: 3 * DAY,
        period: 8,
        previous: &c1.id,
        before: &c1.kept,
        now: &now2,
        removed: &removed2,
    };
    let c2 = write_checkpoint(&day2).unwrap();
    assert_eq!(c2.complete, 1);
    let d2 = digest_ending(&r4.keeper, 3 * DAY, 6, &c2.id, 8, &c2.id);
    let (a2, s, items) = catch_up(&a, &d2, Some(&r4)).unwrap();
    assert_eq!((s, items.len()), (1, 1));
    let got = member_reads(&a2, &r4.epoch, &c2.wire, 3 * DAY, &c1.kept).unwrap();
    assert_eq!(got[0], c1.id);
    assert_eq!(got[2..], fields(&c2.kept)[..]);
    // over another state the roots disagree: the member replays
    assert_eq!(
        member_reads(&a2, &r4.epoch, &c2.wire, 3 * DAY, &empty).err(),
        Some(KTK_ERR_VALUE)
    );

    // nothing written since the previous checkpoint: none is written
    let idle = CpIn {
        prev: &c2.id,
        previous: &c2.id,
        seq: 7,
        before: &c2.kept,
        now: &now2,
        ..day2
    };
    assert_eq!(write_checkpoint(&idle).err(), Some(KTK_ERR_VALUE));
    // a frozen line unfrozen has no delta item: complete 0, and a member replays the window
    let thawed = sets(&[role(1, 5)], &[setting(1, b"new name")], &[], &[]);
    let c = write_checkpoint(&CpIn { now: &thawed, ..day2 }).unwrap();
    assert_eq!(c.complete, 0);
    assert_eq!(
        member_reads(&a2, &r4.epoch, &c.wire, 3 * DAY, &c1.kept).err(),
        Some(KTK_ERR_NOT_HELD)
    );
    // the floor: signed only at the stored floor
    assert_eq!(
        write_checkpoint(&CpIn { floor: 7, ..day2 }).err(),
        Some(KTK_ERR_UNSAVED)
    );
    assert_eq!(
        write_checkpoint(&CpIn { floor: 9, ..day2 }).err(),
        Some(KTK_ERR_PERIOD)
    );
    // seq 0 is a term start's; removed keys in order and 32 B each; items as their sets lay them out
    assert_eq!(
        write_checkpoint(&CpIn { seq: 0, ..day2 }).err(),
        Some(KTK_ERR_VALUE)
    );
    let back = vec![vec![9; 32], vec![4; 32]];
    assert_eq!(
        write_checkpoint(&CpIn {
            removed: &back,
            ..day2
        })
        .err(),
        Some(KTK_ERR_ORDER)
    );
    let short = vec![vec![9; 31]];
    assert_eq!(
        write_checkpoint(&CpIn {
            removed: &short,
            ..day2
        })
        .err(),
        Some(KTK_ERR_FRAMING)
    );
    let odd = sets(&[role(1, 1)], &[], &[], &[]);
    assert_eq!(
        write_checkpoint(&CpIn { now: &odd, ..day2 }).err(),
        Some(KTK_ERR_VALUE)
    );
    // a cut input
    let x = checkpoint_in(&day2);
    assert_eq!(
        ffi(ktk_keeper_checkpoint, &x[..x.len() - 1]).err(),
        Some(KTK_ERR_FRAMING)
    );
}

pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let w = world();
    let d = digest(&w.r3.keeper, 1, 2 * DAY, 4, 6).unwrap();
    let (kept, _, items) = catch_up(&w.members[0], &d, Some(&w.r3)).unwrap();
    let mut wo = Writer::default();
    CTX(&mut wo).bytes(&w.r1.keeper).u32(3);
    let after = vec![role(1, 5)];
    let pt = checkpoint(
        &after,
        vec![RoleItem {
            key: [1; 32],
            role: 5,
            card: [1; 32],
        }],
        true,
    );
    let mut cr = Writer::default();
    cr.bytes(&pt)
        .u64(1)
        .bytes(&list(&[]))
        .bytes(&list(&[]))
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    vec![
        (
            "keeper_window_open",
            ktk_keeper_window_open as crate::tests::Ext,
            wo.done().to_vec(),
        ),
        (
            "keeper_digest",
            ktk_keeper_digest,
            digest_in(&w.r3.keeper, 1, 2 * DAY, 4, 6),
        ),
        (
            "member_digest",
            ktk_member_digest,
            catch_up_in(&w.members[0], &d, &d.parts[1..], Some(&w.r3)),
        ),
        (
            "member_advance with a start root",
            ktk_member_advance,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .bytes(&kept)
                .u32(7)
                .done()
                .to_vec(),
        ),
        (
            "missed_keys",
            ktk_missed_keys,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .bytes(&items[0])
                .u32(4)
                .bytes(&[0xAB; 16])
                .done()
                .to_vec(),
        ),
        ("checkpoint_read", ktk_checkpoint_read, cr.done().to_vec()),
        (
            "keeper_checkpoint",
            ktk_keeper_checkpoint,
            checkpoint_in(&CpIn {
                keeper: &w.r3.keeper,
                floor: 6,
                seq: 4,
                prev: &w.r3.epoch,
                time: 2 * DAY,
                period: 6,
                previous: &[0; 32],
                before: &sets(&[], &[], &[], &[]),
                now: &sets(
                    &[role(1, 5)],
                    &[setting(1, b"x")],
                    &[ban(2, 1)],
                    &[timeout(3, 3 * DAY)],
                ),
                removed: &[vec![4; 32]],
            }),
        ),
    ]
}

/// the path cap at the abi (2.4): a rekey more than MAX_PATH_TICKS periods ahead of the member is 20 before
/// any key work, member_advance too; the member steps with member_advance, then takes it
#[test]
fn a_member_far_behind_steps_its_path() {
    use ktk::epoch::MAX_PATH_TICKS;
    let r1 = first_keying(3, &[0, 1, 2]);
    let m = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let far = 3 + 2 * MAX_PATH_TICKS + 1;
    let r2 = rekey(&r1.keeper, 1, &[2], &[], 2, &r1.epoch, far).unwrap();
    assert_eq!(apply(&m, &r2).err(), Some(KTK_ERR_PERIOD));
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&m)
        .u32(3 + MAX_PATH_TICKS + 1)
        .done();
    assert_eq!(ffi(ktk_member_advance, &w).err(), Some(KTK_ERR_PERIOD));
    let a = advance(&advance(&m, 3 + MAX_PATH_TICKS), 3 + 2 * MAX_PATH_TICKS);
    let b = apply(&a, &r2).unwrap();
    assert_eq!(keys_of(&b, &r2.epoch), keys_of(&advance(&b, far), &r2.epoch));
}
