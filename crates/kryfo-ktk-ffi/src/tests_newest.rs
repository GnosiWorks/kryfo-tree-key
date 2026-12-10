//! the current descriptor, heartbeat and running digest among several served, by the caller's clock (5.6)

use ktk::descriptor::{Descriptor, DoorKey, Profile};
use ktk::digest::DigestHeader;
use ktk::entry::Entry;
use ktk::heartbeat::Heartbeat;
use ktk::owner::{CommunityType, Genesis, build_genesis};
use ktk::sig::Keypair;
use ktk::term::{OwnerFields, Reason, StartHeader, TermStart, build_owner_start};
use ktk::types::{Er, Head, Pos};

use crate::tests::{Ext, ffi, fields, insert_pub};
use crate::wire::Writer;
use crate::*;

const T0: u64 = 1_795_000_000;
const NOW: u64 = T0 + 3_600;
const D: u64 = 3 * 3_600;
const P: u64 = 900;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

/// a public community: genesis and an owner start at term 1 with a keeper admin and two voters
struct Fx {
    cid: [u8; 32],
    history_on: bool,
    o: Keypair,
    tk: Keypair,
    admin: Keypair,
    voters: Vec<Keypair>,
    genesis: Entry,
    start: Entry,
    store: Vec<u8>,
}

fn period(history_on: bool, t: u64) -> u32 {
    if history_on { 0 } else { (t / P) as u32 }
}

fn term_start(f: &Fx, term: u32, base: [u8; 32], time: u64) -> Entry {
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: f.admin.public(),
        term_key: f.tk.public(),
        relay_write_key: [0xE0; 32],
        owner: Some(OwnerFields {
            pinned_rotation: f.genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: f.voters.iter().map(|v| v.public()).collect(),
        }),
    };
    let sh = StartHeader {
        cid: f.cid,
        rotations: 0,
        term,
        base,
        time,
        epoch: [0; 32],
        period: period(f.history_on, time),
    };
    build_owner_start(&sh, &ts, &f.o)
}

fn fx(history_on: bool) -> Fx {
    let o = Keypair::from_seed(&[0x61; 32]);
    let g = Genesis {
        owner_key: o.public(),
        chain_head: [0x62; 32],
        salt: [if history_on { 0x63 } else { 0x64 }; 16],
        community_type: CommunityType::Public,
        history_on,
        period: if history_on { 0 } else { P as u16 },
    };
    let genesis = build_genesis(&g, &o);
    let mut f = Fx {
        cid: g.cid(),
        history_on,
        o,
        tk: Keypair::from_seed(&crate::tests::TERM_SEED),
        admin: Keypair::from_seed(&[0x65; 32]),
        voters: vec![Keypair::from_seed(&[0x66; 32]), Keypair::from_seed(&[0x67; 32])],
        start: genesis.clone(),
        genesis,
        store: Vec::new(),
    };
    f.start = term_start(&f, 1, f.genesis.id(), T0);
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&f.cid).done()).unwrap();
    f.store = insert_pub(&f.cid, &blob, NOW, &[f.genesis.encode(), f.start.encode()]);
    f
}

/// a descriptor carrying one start, at a sequence
fn descriptor(f: &Fx, start: &Entry, seq: u64) -> Vec<u8> {
    let pk = ktk::xwing::public_key(&[0x68; 32]).unwrap().to_vec();
    let dk = |d: u32| DoorKey::sign(&f.tk, &f.cid, d, pk.clone());
    let mut d = Descriptor {
        cid: f.cid,
        seq,
        genesis: f.genesis.clone(),
        rotations: vec![],
        starts: vec![start.clone()],
        door_keys: [dk(20_000), dk(20_001), dk(20_002)],
        profile: Profile {
            read_auth: [0x69; 64],
            member_count: 3,
            pow_alone: 20,
            pow_with_token: 8,
            door_rate: 60,
            min_protocol: 1,
            entitlement: vec![],
        },
        sig: [0; 64],
    };
    d.sign(&f.tk)
}

fn u32le(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn newer_at(f: &Fx, offered: &[u8], held: &[u8], now: u64) -> Vec<Vec<u8>> {
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(offered)
        .bytes(held)
        .u64(now)
        .done();
    fields(&ffi(ktk_descriptor_newer_at, &inp).unwrap())
}

fn current(f: &Fx, kept: &[u8], now: u64, offered: &[&[u8]]) -> Vec<Vec<u8>> {
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(kept)
        .u64(now)
        .list(offered.iter().copied())
        .done();
    fields(&ffi(ktk_descriptor_current, &inp).unwrap())
}

/// d1: term 1 at T0; d2: term 2, 10 h later
fn two_terms(f: &Fx) -> (Vec<u8>, Vec<u8>, u64) {
    let t2 = T0 + 10 * HOUR;
    let s2 = term_start(f, 2, f.start.id(), t2);
    (descriptor(f, &f.start, 1), descriptor(f, &s2, 1), t2)
}

#[test]
fn a_descriptor_far_ahead_is_not_newer_until_the_clock_comes_near() {
    let f = fx(true);
    let (d1, d2, t2) = two_terms(&f);
    assert_eq!(newest_time(&d2), t2);
    // the old call knows no clock: it takes the far one
    let inp = Writer::default().bytes(&f.cid).bytes(&d2).bytes(&d1).done();
    assert_eq!(fields(&ffi(ktk_descriptor_newer, &inp).unwrap())[0], u32le(1));
    // 7 h ahead: held, against the held one and against nothing alike
    assert_eq!(newer_at(&f, &d2, &d1, NOW), vec![u32le(0), vec![], u32le(1)]);
    assert_eq!(newer_at(&f, &d2, &[], NOW), vec![u32le(0), vec![], u32le(1)]);
    // within D of the clock it is judged as ever; D exactly is not past it
    assert_eq!(newer_at(&f, &d2, &d1, t2 - D), vec![u32le(1), vec![], u32le(0)]);
    assert_eq!(newer_at(&f, &d2, &d1, t2 - D - 1)[2], u32le(1));
    assert_eq!(newer_at(&f, &d1, &d2, t2), vec![u32le(0), vec![], u32le(0)]);
    assert_eq!(newer_at(&f, &d1, &[], NOW), vec![u32le(1), vec![], u32le(0)]);
    // another community's
    let other = Writer::default()
        .bytes(&[9; 32])
        .bytes(&d1)
        .bytes(&[])
        .u64(NOW)
        .done();
    assert_eq!(ffi(ktk_descriptor_newer_at, &other), Err(KTK_ERR_CID));
}

fn newest_time(d: &[u8]) -> u64 {
    ktk::newest::descriptor_time(&Descriptor::parse(d).unwrap())
}

/// the pick as the offered bytes, whatever the order they came in
fn picked<'a>(out: &[Vec<u8>], offered: &[&'a [u8]]) -> Option<&'a [u8]> {
    (!out[0].is_empty()).then(|| offered[u32::from_le_bytes(out[0][..].try_into().unwrap()) as usize])
}

fn orders<'a>(xs: &[&'a [u8]]) -> Vec<Vec<&'a [u8]>> {
    let n = xs.len();
    let mut out = Vec::new();
    for r in 0..n {
        let mut v: Vec<&[u8]> = xs[r..].iter().chain(&xs[..r]).copied().collect();
        out.push(v.clone());
        v.reverse();
        out.push(v);
    }
    out
}

#[test]
fn the_current_descriptor_is_the_newest_due_one_in_any_order() {
    let f = fx(true);
    let (d1, d2, t2) = two_terms(&f);
    let d1s2 = descriptor(&f, &f.start, 2);
    let d1s3 = descriptor(&f, &f.start, 3);
    let junk = vec![7u8; 300];
    let g = fx(false);
    let foreign = descriptor(&g, &g.start, 9);
    // held ahead: the newest due one by the spec order, never the held one
    for o in orders(&[&d1, &d2, &d1s2, &junk, &foreign]) {
        let out = current(&f, &[], NOW, &o);
        assert_eq!(picked(&out, &o), Some(&d1s2[..]));
        assert_eq!(out[1..], [vec![], u32le(1), u32le(2)]);
    }
    // one time, three sequences: the highest
    for o in orders(&[&d1s2, &d1, &d1s3]) {
        assert_eq!(picked(&current(&f, &[], NOW, &o), &o), Some(&d1s3[..]));
    }
    // the kept one stays when nothing due is newer
    let out = current(&f, &d1s3, NOW, &[&d1, &d1s2, &d2]);
    assert_eq!(out, vec![vec![], vec![], u32le(1), u32le(0)]);
    // once the clock comes within D, term 2 wins over any sequence of term 1
    for o in orders(&[&d1s3, &d2, &d1s2]) {
        assert_eq!(picked(&current(&f, &d1, t2 - D, &o), &o), Some(&d2[..]));
    }
    // nothing offered
    assert_eq!(
        current(&f, &d1, NOW, &[]),
        vec![vec![], vec![], u32le(0), u32le(0)]
    );
    // a kept one that does not check is refused
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(&junk)
        .u64(NOW)
        .list([d1.as_slice()])
        .done();
    assert!(matches!(ffi(ktk_descriptor_current, &inp), Err(1..=35)));
}

fn head(term: u32) -> Head {
    Head {
        pos: Pos::new(0, term, 3),
        id: [0x22; 32],
    }
}

fn beat_at(f: &Fx, signer: &Keypair, term: u32, time: u64, er_period: u32) -> Vec<u8> {
    let er = Er {
        epoch: [0x23; 32],
        period: er_period,
    };
    Heartbeat::sign(signer, f.cid, head(term), er, time, [0; 16], &mut 0)
        .unwrap()
        .encode()
}

fn beat(f: &Fx, signer: &Keypair, time: u64) -> Vec<u8> {
    beat_at(f, signer, 1, time, period(f.history_on, time))
}

fn newest_beat(f: &Fx, now: u64, kept: &[u8], offered: &[&[u8]]) -> Result<Vec<Vec<u8>>, i32> {
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(&f.store)
        .u64(now)
        .bytes(kept)
        .list(offered.iter().copied())
        .done();
    ffi(ktk_heartbeat_newest, &inp).map(|o| fields(&o))
}

fn u64le(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

#[test]
fn held_heartbeats_never_push_out_the_newest_due_one() {
    let f = fx(true);
    let [v1, v2] = [&f.voters[0], &f.voters[1]];
    let due = beat(&f, v1, NOW - 30);
    let older = beat(&f, &f.tk, NOW - 600);
    // one held per signer, every signer, all far ahead
    let h_tk = beat(&f, &f.tk, NOW + D + 1);
    let h_admin = beat(&f, &f.admin, NOW + 5 * HOUR);
    let h_v2 = beat(&f, v2, NOW + 6 * 24 * HOUR);
    for o in orders(&[&h_tk, &older, &h_admin, &due, &h_v2]) {
        let out = newest_beat(&f, NOW, &[], &o).unwrap();
        assert_eq!(picked(&out, &o), Some(&due[..]));
        assert_eq!(out[1..], [u32le(0), u32le(3), u32le(0), u64le(NOW - 30)]);
    }
    // D exactly is due
    let edge = beat(&f, &f.admin, NOW + D);
    let out = newest_beat(&f, NOW, &[], &[&due, &edge]).unwrap();
    assert_eq!(out[0], u32le(1));
    // the kept one stays against older and held ones
    let out = newest_beat(&f, NOW, &due, &[&older, &h_tk]).unwrap();
    assert_eq!(out, vec![vec![], u32le(1), u32le(1), u32le(0), u64le(NOW - 30)]);
    // the clock moves on: the held one comes due and is the newest
    let out = newest_beat(&f, NOW + 2 * HOUR, &due, &[&h_tk, &h_admin]).unwrap();
    assert_eq!(out[0], u32le(1));
    assert_eq!(out[4], u64le(NOW + 5 * HOUR));
}

#[test]
fn heartbeats_at_one_time_pick_the_same_in_any_order() {
    let f = fx(true);
    let t = NOW - 60;
    let a = beat(&f, &f.tk, t);
    let b = beat(&f, &f.voters[0], t);
    let c = beat(&f, &f.admin, t);
    let want = [&a, &b, &c].into_iter().min().unwrap().clone();
    for o in orders(&[&a, &b, &c]) {
        assert_eq!(
            picked(&newest_beat(&f, NOW, &[], &o).unwrap(), &o),
            Some(&want[..])
        );
    }
    // a kept one at that time stays: an offered one must be later
    let out = newest_beat(&f, NOW, &c, &[&a, &b]).unwrap();
    assert_eq!(out[..2], [vec![], u32le(1)]);
}

#[test]
fn heartbeats_from_strangers_other_starts_or_communities_do_not_count() {
    let f = fx(true);
    let good = beat(&f, &f.voters[1], NOW - 100);
    let stranger = beat(&f, &Keypair::from_seed(&[0x70; 32]), NOW);
    let old_term = beat_at(&f, &f.tk, 2, NOW, 0);
    let g = fx(false);
    let foreign = beat(&g, &g.tk, NOW);
    let mut flipped = beat(&f, &f.tk, NOW);
    flipped[120] ^= 1;
    let offered: [&[u8]; 6] = [&stranger, &old_term, &foreign, &flipped, &[1, 2, 3], &good];
    let out = newest_beat(&f, NOW, &stranger, &offered).unwrap();
    assert_eq!(
        out,
        vec![u32le(5), u32le(0), u32le(0), u32le(5), u64le(NOW - 100)]
    );
    // no start in force: nothing to check against
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&f.cid).done()).unwrap();
    let bare = insert_pub(&f.cid, &blob, NOW, &[f.genesis.encode()]);
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(&bare)
        .u64(NOW)
        .bytes(&[])
        .list([good.as_slice()])
        .done();
    assert_eq!(ffi(ktk_heartbeat_newest, &inp), Err(KTK_ERR_NOT_HELD));
}

#[test]
fn with_history_off_a_heartbeat_dated_forward_by_period_is_held() {
    let off = fx(false);
    let on = fx(true);
    let far = ((NOW + D + HOUR) / P) as u32;
    // the time field is due, the ER's period starts more than D ahead
    let fwd = beat_at(&off, &off.tk, 1, NOW - 10, far);
    let real = beat(&off, &off.tk, NOW - 20);
    let out = newest_beat(&off, NOW, &[], &[&fwd, &real]).unwrap();
    assert_eq!(out, vec![u32le(1), u32le(0), u32le(1), u32le(0), u64le(NOW - 20)]);
    // with history on the period does not count
    let fwd_on = beat_at(&on, &on.tk, 1, NOW - 10, far);
    let real_on = beat(&on, &on.tk, NOW - 20);
    assert_eq!(
        newest_beat(&on, NOW, &[], &[&fwd_on, &real_on]).unwrap()[0],
        u32le(0)
    );
}

/// a running digest of term 1 ending at hour `end` of the day before NOW's day plus one
fn running(f: &Fx, tk: &Keypair, dtype: u8, end: u64, end_period: u32, salt: u8) -> Vec<u8> {
    let day = NOW - NOW % DAY;
    let end_time = if dtype == 1 { day + DAY } else { day + end * HOUR };
    DigestHeader {
        dtype,
        cid: f.cid,
        rotations: 0,
        term: 1,
        start_er: Er {
            epoch: [1; 32],
            period: 0,
        },
        end_er: Er {
            epoch: [2; 32],
            period: end_period,
        },
        start_time: day,
        end_time,
        end_head: Head {
            pos: Pos::new(0, 1, 9),
            id: [3; 32],
        },
        salt: [salt; 16],
        parts_root: [5; 32],
        kcv: [6; 16],
        extras: [7; 112],
        list: false,
        depth: 8,
        list_len: 0,
        signer: [0; 8],
        sig: [0; 64],
    }
    .sign(tk, &mut 0)
    .unwrap()
    .encode()
}

fn dg(f: &Fx, end: u64) -> Vec<u8> {
    let day = NOW - NOW % DAY;
    running(f, &f.tk, 2, end, period(f.history_on, day + end * HOUR), 4)
}

fn newest_dg(f: &Fx, now: u64, kept: &[u8], offered: &[&[u8]]) -> Vec<Vec<u8>> {
    let inp = Writer::default()
        .bytes(&f.cid)
        .bytes(&f.store)
        .u64(now)
        .bytes(kept)
        .list(offered.iter().copied())
        .done();
    fields(&ffi(ktk_digest_newest, &inp).unwrap())
}

#[test]
fn the_running_digest_is_the_latest_window_end_not_held() {
    let f = fx(true);
    let day = NOW - NOW % DAY;
    // NOW is 12:06; 15:00 is within D, 16:00 is past it
    assert!(day + 15 * HOUR <= NOW + D && day + 16 * HOUR > NOW + D);
    let (d10, d12, d15, d16, d23) = (dg(&f, 10), dg(&f, 12), dg(&f, 15), dg(&f, 16), dg(&f, 23));
    let daily = running(&f, &f.tk, 1, 0, 0, 4);
    let forged = running(&f, &Keypair::from_seed(&[0x71; 32]), 2, 14, 0, 4);
    for o in orders(&[&d16, &d10, &d23, &d15, &daily, &d12, &forged]) {
        let out = newest_dg(&f, NOW, &[], &o);
        assert_eq!(picked(&out, &o), Some(&d15[..]));
        assert_eq!(out[1..], [u32le(0), u32le(2), u32le(2), u64le(day + 15 * HOUR)]);
    }
    // the kept one stays against earlier ends; one end alike, the smaller bytes, any order
    assert_eq!(newest_dg(&f, NOW, &d15, &[&d12, &d16])[..2], [vec![], u32le(1)]);
    let twin = running(&f, &f.tk, 2, 15, 0, 9);
    let want = [&d15, &twin].into_iter().min().unwrap().clone();
    for o in orders(&[&d15, &twin]) {
        assert_eq!(picked(&newest_dg(&f, NOW, &[], &o), &o), Some(&want[..]));
    }
    // the clock moves an hour: 16:00 comes due
    let o: [&[u8]; 2] = [&d15, &d16];
    assert_eq!(picked(&newest_dg(&f, NOW + HOUR, &d15, &o), &o), Some(&d16[..]));
}

#[test]
fn with_history_off_a_digest_goes_by_window_end_and_its_end_period() {
    let f = fx(false);
    let day = NOW - NOW % DAY;
    let (d12, d14) = (dg(&f, 12), dg(&f, 14));
    // due by its window end, but its end ER's period starts more than D ahead: held
    let far = ((NOW + D + HOUR) / P) as u32;
    let fwd = running(&f, &f.tk, 2, 15, far, 4);
    for o in orders(&[&d12, &fwd, &d14]) {
        let out = newest_dg(&f, NOW, &[], &o);
        assert_eq!(picked(&out, &o), Some(&d14[..]));
        assert_eq!(out[2], u32le(1));
        assert_eq!(out[4], u64le(day + 14 * HOUR));
    }
    // within D of its period it competes by window end
    let o: [&[u8]; 2] = [&d14, &fwd];
    assert_eq!(
        picked(&newest_dg(&f, NOW + 2 * HOUR, &d12, &o), &o),
        Some(&fwd[..])
    );
}

/// one input per call that succeeds, for the fuzz seeds and mtecheck
pub(crate) fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let f = fx(true);
    let (d1, d2, _) = two_terms(&f);
    let b = beat(&f, &f.voters[0], NOW - 30);
    let h = beat(&f, &f.admin, NOW + 5 * HOUR);
    let x = dg(&f, 12);
    let y = dg(&f, 16);
    vec![
        (
            "descriptor_newer_at",
            ktk_descriptor_newer_at as Ext,
            Writer::default()
                .bytes(&f.cid)
                .bytes(&d2)
                .bytes(&d1)
                .u64(NOW)
                .done()
                .to_vec(),
        ),
        (
            "descriptor_current",
            ktk_descriptor_current,
            Writer::default()
                .bytes(&f.cid)
                .bytes(&d1)
                .u64(NOW)
                .list([d2.as_slice(), d1.as_slice()])
                .done()
                .to_vec(),
        ),
        (
            "heartbeat_newest",
            ktk_heartbeat_newest,
            Writer::default()
                .bytes(&f.cid)
                .bytes(&f.store)
                .u64(NOW)
                .bytes(&[])
                .list([h.as_slice(), b.as_slice()])
                .done()
                .to_vec(),
        ),
        (
            "digest_newest",
            ktk_digest_newest,
            Writer::default()
                .bytes(&f.cid)
                .bytes(&f.store)
                .u64(NOW)
                .bytes(&[])
                .list([y.as_slice(), x.as_slice()])
                .done()
                .to_vec(),
        ),
    ]
}

/// the V2 vector heartbeat (term key 1, head (0, 1, 2)) against the V5/V6 chain counts, as does one the
/// keeper's own call made under that start
#[test]
fn a_real_heartbeat_counts() {
    let c = crate::tests::v2();
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let wires: Vec<Vec<u8>> = [&c.genesis, &c.start, &c.rekey]
        .iter()
        .map(|e| e.encode())
        .collect();
    let store = insert_pub(&c.cid, &blob, NOW, &wires);
    let v = crate::tests::load("vectors-0.2.json");
    let hb = hex::decode(v["heartbeat"]["value"]["bytes"].as_str().unwrap()).unwrap();
    let t = Heartbeat::parse(&hb).unwrap().time;
    let inp = Writer::default()
        .bytes(&c.cid)
        .bytes(&store)
        .u64(t)
        .bytes(&[])
        .list([hb.as_slice()])
        .done();
    let out = fields(&ffi(ktk_heartbeat_newest, &inp).unwrap());
    assert_eq!(out, vec![u32le(0), u32le(0), u32le(0), u32le(0), u64le(t)]);
}
