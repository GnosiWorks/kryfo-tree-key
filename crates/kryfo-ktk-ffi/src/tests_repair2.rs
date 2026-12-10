//! history-off starts take the clock's period, the keeper repair, the member continuity check

use ktk::entry::Entry;
use ktk::owner::{CommunityType, Genesis};
use ktk::sig::Keypair;
use ktk::term::{OwnerFields, Reason, StartHeader, TermStart};
use ktk::tree::{History, Mode};
use ktk::types::Pos;

use crate::tests::{ffi, fields, insert_pub};
use crate::wire::Writer;
use crate::*;

pub(crate) const P: u64 = 900;
pub(crate) const T0: u64 = 1_795_000_000;
const O_SEED: [u8; 32] = [0x71; 32];

fn voter_seeds() -> [[u8; 32]; 3] {
    [[0x72; 32], [0x73; 32], [0x74; 32]]
}

/// history off, P 900: genesis and owner start (0, 1) at T0 with three voters, both in a store
fn history_off() -> ([u8; 32], Vec<u8>, Entry) {
    let o = Keypair::from_seed(&O_SEED);
    let g = Genesis {
        owner_key: o.public(),
        chain_head: [0x75; 32],
        salt: [0x76; 16],
        community_type: CommunityType::PrivateTree,
        history_on: false,
        period: P as u16,
    };
    let genesis = ktk::owner::build_genesis(&g, &o);
    let cid = g.cid();
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: Keypair::from_seed(&[0x77; 32]).public(),
        term_key: Keypair::from_seed(&[0x78; 32]).public(),
        relay_write_key: [0xE0; 32],
        owner: Some(OwnerFields {
            pinned_rotation: genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: voter_seeds()
                .iter()
                .map(|s| Keypair::from_seed(s).public())
                .collect(),
        }),
    };
    let sh = StartHeader {
        cid,
        rotations: 0,
        term: 1,
        base: genesis.id(),
        time: T0,
        epoch: [0; 32],
        period: (T0 / P) as u32,
    };
    let start = ktk::term::build_owner_start(&sh, &ts, &o);
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&cid).done()).unwrap();
    let store = insert_pub(&cid, &blob, T0, &[genesis.encode(), start.encode()]);
    (cid, store, start)
}

fn owner_start(cid: &[u8; 32], blob: &[u8], now: u64) -> Result<Vec<u8>, i32> {
    let inp = Writer::default()
        .bytes(cid)
        .bytes(blob)
        .u64(now)
        .bytes(&O_SEED)
        .bytes(&Keypair::from_seed(&[0x79; 32]).public())
        .bytes(&Keypair::from_seed(&[0x7A; 32]).public())
        .bytes(&[0xE6; 32])
        .bytes(&[])
        .u32(360)
        .u32(20)
        .u32(120)
        .bytes(&[])
        .done();
    ffi(ktk_term_start_owner, &inp)
}

fn quorum_start(cid: &[u8; 32], blob: &[u8], now: u64, base: &[u8; 32]) -> Result<Vec<u8>, i32> {
    let v = voter_seeds();
    let cand = Keypair::from_seed(&v[0]);
    let tk_seed = [0x7B; 32];
    let tk = Keypair::from_seed(&tk_seed).public();
    let votes: Vec<Vec<u8>> = v[1..]
        .iter()
        .map(|s| {
            let inp = Writer::default()
                .bytes(cid)
                .bytes(blob)
                .u64(now)
                .bytes(s)
                .bytes(&cand.public())
                .bytes(&tk)
                .bytes(base)
                .u32(1)
                .done();
            ffi(ktk_vote_sign, &inp).unwrap()
        })
        .collect();
    let inp = Writer::default()
        .bytes(cid)
        .bytes(blob)
        .u64(now)
        .bytes(&v[0])
        .bytes(&tk_seed)
        .bytes(&[0xE5; 32])
        .u32(1)
        .list(votes.iter().map(|x| x.as_slice()))
        .u32(0)
        .bytes(&[])
        .done();
    ffi(ktk_term_start_quorum, &inp)
}

/// a history-off start made periods after its base is stamped with its own time's period (4.1, 5.6), so the
/// store takes it; the base's period is only the floor its time is moved up to
#[test]
fn a_late_history_off_start_takes_its_clocks_period() {
    let (cid, store, start) = history_off();
    let later = T0 + 10 * P + 17;
    for (what, w) in [
        ("owner", owner_start(&cid, &store, later)),
        ("quorum", quorum_start(&cid, &store, later, &start.id())),
    ] {
        let w = w.unwrap_or_else(|c| panic!("{what} start refused {c}"));
        let e = Entry::parse(&w).unwrap();
        assert_eq!(e.header.prefix.time, later, "{what}");
        assert_eq!(e.header.prefix.period, (later / P) as u32, "{what}");
        insert_pub(&cid, &store, later, &[w]);
    }
    // a clock behind the base's period is moved up to its start, the period stays the base's
    let behind = T0 - 5 * P;
    let w = owner_start(&cid, &store, behind).unwrap();
    let e = Entry::parse(&w).unwrap();
    assert_eq!(e.header.prefix.time, (T0 / P) * P);
    assert_eq!(e.header.prefix.period, (T0 / P) as u32);
    let st = fields(
        &ffi(
            ktk_store_state,
            &Writer::default().bytes(&cid).bytes(&store).u64(later).done(),
        )
        .unwrap(),
    );
    assert_eq!(st[3], start.id(), "the base store is untouched");
}

// the keeper after a real void: its blob went through a rekey the owner's later start voided

pub(crate) const TK1: [u8; 32] = [0x81; 32];
pub(crate) const TK2: [u8; 32] = [0x7A; 32];

pub(crate) fn period_of(h: u32, t: u64) -> u32 {
    if h == 1 { 0 } else { (t / P) as u32 }
}

pub(crate) fn mc_seed(leaf: u32) -> [u8; 32] {
    [leaf as u8 + 0x90; 32]
}

pub(crate) fn mc_of(leaf: u32) -> [u8; 32] {
    Keypair::from_seed(&mc_seed(leaf)).public()
}

/// a certificate for the member at a leaf, issued in a term under its key
pub(crate) fn cert(cid: &[u8; 32], leaf: u32, seed: &[u8; 32], term: u32) -> Vec<u8> {
    let tk = Keypair::from_seed(seed);
    ktk::certificate::Certificate {
        cid: *cid,
        mc: mc_of(leaf),
        mention_commitment: [1; 32],
        rollover_commitment: ktk::door::rollover_commitment(
            &Keypair::from_seed(&[leaf as u8 + 0xA0; 32]).public(),
        ),
        role: 1,
        term,
        issued: 1,
        issuer: tk.kid(),
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(&tk)
    .encode()
}

pub(crate) struct Rk {
    pub(crate) keeper: Vec<u8>,
    pub(crate) wire: Vec<u8>,
    pub(crate) id: [u8; 32],
    pub(crate) parts: Vec<Vec<u8>>,
    pub(crate) list: Vec<u8>,
}

pub(crate) fn rk(out: &[u8]) -> Rk {
    let f = fields(out);
    Rk {
        keeper: f[0].clone(),
        wire: f[1].clone(),
        id: f[2].clone().try_into().unwrap(),
        parts: fields(&f[5]),
        list: f[6].clone(),
    }
}

pub(crate) struct W {
    pub(crate) cid: [u8; 32],
    pub(crate) h: u32,
    pub(crate) now: u64,
    pub(crate) r1: Rk,
    pub(crate) r2: Rk,
    pub(crate) start2: [u8; 32],
    /// the keeper's store: the base, the voided rekey and the owner start that voids it
    pub(crate) store: Vec<u8>,
    /// members at leaves 0 and 1 of the first keying; m0 applied the voided rekey, m1 did not
    pub(crate) m0: Vec<u8>,
    pub(crate) m1: Vec<u8>,
    pub(crate) m2: Vec<u8>,
}

/// the seal for a member and its path from it: rebuild seals from the keeper blob, then ktk_member_rebuilt
fn rebuilt(
    w: &W,
    r: &Rk,
    leaf: u32,
    held: &[u8],
    seed: &[u8; 32],
    term: u32,
    xw: u32,
) -> Result<Vec<u8>, i32> {
    rebuilt_cert(w, r, leaf, held, seed, &cert(&w.cid, leaf, seed, term), xw)
}

/// as rebuilt, with the certificate given
pub(crate) fn rebuilt_cert(
    w: &W,
    r: &Rk,
    leaf: u32,
    held: &[u8],
    seed: &[u8; 32],
    c: &[u8],
    xw: u32,
) -> Result<Vec<u8>, i32> {
    let public = ktk::xwing::public_key(&[leaf as u8 + 0x60; 32]).unwrap();
    let page = Writer::default()
        .u32(leaf)
        .bytes(&public)
        .bytes(c)
        .done()
        .to_vec();
    let inp = Writer::default()
        .bytes(&w.cid)
        .u32(1)
        .u32(w.h)
        .bytes(&r.keeper)
        .list([page.as_slice()])
        .done();
    let seals = fields(&ffi(ktk_keeper_rebuild_seals, &inp)?);
    let items = fields(&seals[0]);
    let mut x = Writer::default();
    x.bytes(&w.cid)
        .u32(w.h)
        .u32(u32::from(held.is_empty()))
        .bytes(&Keypair::from_seed(seed).public())
        .bytes(&mc_of(leaf))
        .bytes(held)
        .bytes(&r.wire)
        .u32(leaf)
        .bytes(&[xw as u8 + 0x60; 32])
        .bytes(&items[0])
        .bytes(&r.list)
        .list(r.parts.iter().map(|p| p.as_slice()));
    let f = fields(&ffi(ktk_member_rebuilt, &x.done())?);
    Ok(f[0].clone())
}

pub(crate) fn apply(w: &W, m: &[u8], r: &Rk, seed: &[u8; 32]) -> Result<Vec<u8>, i32> {
    let inp = Writer::default()
        .bytes(&w.cid)
        .u32(w.h)
        .bytes(m)
        .bytes(&Keypair::from_seed(seed).public())
        .bytes(&r.wire)
        .bytes(&r.list)
        .list(r.parts.iter().map(|p| p.as_slice()))
        .done();
    ffi(ktk_member_apply, &inp)
}

pub(crate) fn roots(w: &W, m: &[u8]) -> Vec<Vec<u8>> {
    let f = fields(
        &ffi(
            ktk_member_info,
            &Writer::default().bytes(&w.cid).u32(w.h).bytes(m).done(),
        )
        .unwrap(),
    );
    let inp = Writer::default()
        .bytes(&w.cid)
        .u32(w.h)
        .bytes(m)
        .bytes(&f[4])
        .bytes(&[0xAB; 16])
        .done();
    fields(&ffi(ktk_epoch_keys, &inp).unwrap())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn keeper_rekey(
    w: &W,
    keeper: &[u8],
    removed: &[u32],
    joined: &[u32],
    seed: &[u8; 32],
    pos: Pos,
    prev: &[u8; 32],
    time: u64,
    epoch: &[u8; 32],
) -> Result<Rk, i32> {
    let p = period_of(w.h, time);
    let inp = Writer::default()
        .bytes(&w.cid)
        .u32(1)
        .u32(w.h)
        .bytes(keeper)
        .u32(1)
        .bytes(&crate::tests::leaves(removed))
        .bytes(&crate::tests::leaves(joined))
        .bytes(seed)
        .bytes(&pos.bytes())
        .bytes(prev)
        .u64(time)
        .bytes(epoch)
        .u32(p)
        .u32(pos.seq as u32)
        .bytes(&[5; 32])
        .u32(p)
        .done();
    ffi(ktk_keeper_rekey, &inp).map(|o| rk(&o))
}

pub(crate) fn state(cid: &[u8; 32], store: &[u8], now: u64) -> Vec<Vec<u8>> {
    fields(
        &ffi(
            ktk_store_state,
            &Writer::default().bytes(cid).bytes(store).u64(now).done(),
        )
        .unwrap(),
    )
}

pub(crate) fn world(h: u32, ahead: bool) -> W {
    let o = Keypair::from_seed(&O_SEED);
    let g = Genesis {
        owner_key: o.public(),
        chain_head: [0x75; 32],
        salt: [0x76; 16],
        community_type: CommunityType::PrivateTree,
        history_on: h == 1,
        period: if h == 1 { 0 } else { P as u16 },
    };
    let genesis = ktk::owner::build_genesis(&g, &o);
    let cid = g.cid();
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: Keypair::from_seed(&[0x77; 32]).public(),
        term_key: Keypair::from_seed(&TK1).public(),
        relay_write_key: [0xE0; 32],
        owner: Some(OwnerFields {
            pinned_rotation: genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![],
        }),
    };
    let start = ktk::term::build_owner_start(
        &StartHeader {
            cid,
            rotations: 0,
            term: 1,
            base: genesis.id(),
            time: T0,
            epoch: [0; 32],
            period: period_of(h, T0),
        },
        &ts,
        &o,
    );
    let t1 = T0 + 60;
    let p1 = period_of(h, t1);
    let inp = Writer::default()
        .bytes(&cid)
        .u32(1)
        .u32(h)
        .u32(2)
        .bytes(&crate::tests::leaves(&[0, 1, 2]))
        .bytes(&TK1)
        .bytes(&Pos::new(0, 1, 1).bytes())
        .bytes(&start.id())
        .u64(t1)
        .bytes(&[0; 32])
        .u32(p1)
        .u32(1)
        .bytes(&[5; 32])
        .u32(p1)
        .done();
    let r1 = rk(&ffi(ktk_keeper_first_keying, &inp).unwrap());
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&cid).done()).unwrap();
    let base = insert_pub(
        &cid,
        &blob,
        t1,
        &[genesis.encode(), start.encode(), r1.wire.clone()],
    );
    let mut w = W {
        cid,
        h,
        now: T0 + 5 * P + 10,
        r2: Rk {
            keeper: vec![],
            wire: vec![],
            id: [0; 32],
            parts: vec![],
            list: vec![],
        },
        r1,
        start2: [0; 32],
        store: vec![],
        m0: vec![],
        m1: vec![],
        m2: vec![],
    };
    w.m0 = rebuilt(&w, &w.r1, 0, &[], &TK1, 1, 0).unwrap();
    w.m1 = rebuilt(&w, &w.r1, 1, &[], &TK1, 1, 1).unwrap();
    w.m2 = rebuilt(&w, &w.r1, 2, &[], &TK1, 1, 2).unwrap();
    // the voided rekey: leaf 2 removed, a newcomer at leaf 3; m0 applies it. the keeper had a digest
    // window open
    let r1id = w.r1.id;
    let k1 = window_open(&w, &w.r1.keeper, p1).unwrap();
    // ahead: its keeper's clock was 2 periods ahead of the new one's (within D)
    let t2 = if ahead { w.now + 2 * P } else { T0 + 120 };
    let r2 = keeper_rekey(&w, &k1, &[2], &[3], &TK1, Pos::new(0, 1, 2), &r1id, t2, &r1id).unwrap();
    w.m0 = apply(&w, &w.m0, &r2, &TK1).unwrap();
    // the owner's start for term 2 on the base, a few periods later (history off: item 1 above)
    let s2 = owner_start(&cid, &base, w.now).unwrap();
    w.start2 = Entry::parse(&s2).unwrap().id();
    w.store = insert_pub(&cid, &base, w.now, &[r2.wire.clone(), s2]);
    assert_eq!(
        state(&cid, &w.store, w.now)[3],
        w.start2,
        "the start is the head, the rekey voided"
    );
    w.r2 = r2;
    w
}

fn window_open(w: &W, keeper: &[u8], period: u32) -> Result<Vec<u8>, i32> {
    let inp = Writer::default()
        .bytes(&w.cid)
        .u32(1)
        .u32(w.h)
        .bytes(keeper)
        .u32(period)
        .done();
    ffi(ktk_keeper_window_open, &inp)
}

fn stamp_in(w: &W, keeper: &[u8]) -> Vec<u8> {
    Writer::default()
        .bytes(&w.cid)
        .u32(1)
        .u32(w.h)
        .bytes(keeper)
        .bytes(&w.store)
        .u64(w.now)
        .done()
        .to_vec()
}

pub(crate) fn stamp(w: &W, keeper: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    ffi(ktk_keeper_repair_stamp, &stamp_in(w, keeper)).map(|o| fields(&o))
}

pub(crate) fn line(leaf: u32) -> Vec<u8> {
    let mut v = mc_of(leaf).to_vec();
    v.extend_from_slice(&mc_of(leaf));
    v.extend_from_slice(&leaf.to_le_bytes());
    v
}

pub(crate) fn repair(
    w: &W,
    floor: u32,
    seed: &[u8; 32],
    record: &[u8],
    lines: &[Vec<u8>],
    shut: &[u8],
) -> Result<Rk, i32> {
    ffi(ktk_keeper_repair, &repair_in(w, floor, seed, record, lines, shut)).map(|o| rk(&o))
}

fn repair_in(w: &W, floor: u32, seed: &[u8; 32], record: &[u8], lines: &[Vec<u8>], shut: &[u8]) -> Vec<u8> {
    repair_with(w, &w.r2.keeper, floor, seed, record, lines, shut)
}

#[allow(clippy::too_many_arguments)]
fn repair_with(
    w: &W,
    keeper: &[u8],
    floor: u32,
    seed: &[u8; 32],
    record: &[u8],
    lines: &[Vec<u8>],
    shut: &[u8],
) -> Vec<u8> {
    Writer::default()
        .bytes(&w.cid)
        .u32(1)
        .u32(w.h)
        .bytes(keeper)
        .bytes(&w.store)
        .u64(w.now)
        .u32(floor)
        .bytes(seed)
        .u32(2)
        .bytes(&[5; 32])
        .bytes(record)
        .list(lines.iter().map(|l| l.as_slice()))
        .bytes(shut)
        .done()
        .to_vec()
}

pub(crate) fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

/// a real void leaves the keeper's tree on the voided branch: no rekey chains on the resolved epoch. the
/// repair rebuilds from the lines the resolved chain keeps, after the head, at or above the voided period;
/// both members (on the voided epoch and on the base) take it, the removed leaf, the voided newcomer and a
/// shut out line get nothing, and the chain goes on from it
#[test]
fn after_a_void_the_keeper_rebuilds_on_the_resolved_chain() {
    for (h, ahead) in [(0, false), (1, false), (0, true)] {
        let w = world(h, ahead);
        let base = w.r1.id;
        // the stop point: a rekey on the resolved epoch is refused from the voided blob
        assert_eq!(
            keeper_rekey(
                &w,
                &w.r2.keeper,
                &[],
                &[],
                &TK2,
                Pos::new(0, 2, 1),
                &w.start2,
                w.now,
                &base
            )
            .err(),
            Some(KTK_ERR_EPOCH),
            "h {h}"
        );
        let st = stamp(&w, &w.r2.keeper).unwrap();
        let period = u32le(&st[0]);
        // at or above the voided rekey's period (Amendment 41)
        let want = if ahead {
            period_of(h, w.now + 2 * P)
        } else {
            period_of(h, w.now)
        };
        assert_eq!(period, want, "h {h}");
        assert_eq!(st[2], Pos::new(0, 2, 1).bytes(), "h {h}");
        assert_eq!(st[3], w.start2);
        assert_eq!(st[4], base);
        assert_eq!(u32le(&st[5]), 1, "one voided rekey");
        // the base blob is on the resolved chain: nothing voided of its own, but a voided rekey the store
        // holds still sets the period (members applied it)
        let sb = stamp(&w, &w.r1.keeper).unwrap();
        assert_eq!(u32le(&sb[5]), 0);
        assert_eq!(u32le(&sb[0]), want, "h {h} ahead {ahead}");
        let keep = [line(0), line(1)];
        // refusals: floor below the stamp, the old term key, a shut out key, a banned or named head, a leaf
        // twice, no lines
        if h == 0 {
            assert_eq!(
                repair(&w, period - 1, &TK2, &[], &keep, &[]).err(),
                Some(KTK_ERR_UNSAVED)
            );
        }
        assert_eq!(
            repair(&w, period, &TK1, &[], &keep, &[]).err(),
            Some(KTK_ERR_SIGNER)
        );
        assert_eq!(
            repair(&w, period, &TK2, &[], &keep, &mc_of(1)).err(),
            Some(KTK_ERR_VALUE)
        );
        let banned = ktk::bans::Bans::new(&[(mc_of(0), 1)]).unwrap().to_bytes(&w.cid);
        assert_eq!(
            repair(&w, period, &TK2, &banned, &keep, &[]).err(),
            Some(KTK_ERR_VALUE)
        );
        let named = ktk::bans::Bans::with_named(&[], &[mc_of(1)])
            .unwrap()
            .to_bytes(&w.cid);
        assert_eq!(
            repair(&w, period, &TK2, &named, &keep, &[]).err(),
            Some(KTK_ERR_VALUE)
        );
        let mut twice = line(1);
        twice[..32].copy_from_slice(&[0x55; 32]);
        twice[32..64].copy_from_slice(&[0x56; 32]);
        assert_eq!(
            repair(&w, period, &TK2, &[], &[line(0), line(1), twice], &[]).err(),
            Some(KTK_ERR_VALUE)
        );
        assert_eq!(repair(&w, period, &TK2, &[], &[], &[]).err(), Some(KTK_ERR_VALUE));
        // leaf 2 was removed in the voided branch and is shut out here
        let x = repair(&w, period, &TK2, &[], &keep, &mc_of(2)).unwrap();
        let e = Entry::parse(&x.wire).unwrap();
        // the read-auth key at offset 60 is the one derived from the repair's own seed, not the input's
        let hist = if h == 1 { History::On } else { History::Off };
        let mode = Mode::from_community_type(1).unwrap();
        let kx = crate::tree::Keeper::from_blob(&x.keeper, &w.cid, mode, hist).unwrap();
        let ra = ktk::epoch::read_auth_key(&kx.newest().unwrap().1, &w.cid).1;
        assert_eq!(e.body[60..92], ra);
        assert_ne!(e.body[60..92], [5; 32]);
        assert_eq!(e.header.prefix.pos, Pos::new(0, 2, 1));
        assert_eq!(e.header.prefix.prev, w.start2);
        assert_eq!(e.header.prefix.epoch, base, "rests on the resolved epoch");
        assert_eq!(e.header.prefix.period, period);
        let after = insert_pub(&w.cid, &w.store, w.now, std::slice::from_ref(&x.wire));
        assert_eq!(
            state(&w.cid, &after, w.now)[3],
            x.id,
            "the store takes it as the head"
        );
        // the member on the voided epoch and the one on the base both take it, to one root
        let a = rebuilt(&w, &x, 0, &w.m0, &TK2, 2, 0).unwrap();
        let b = rebuilt(&w, &x, 1, &w.m1, &TK2, 2, 1).unwrap();
        assert_eq!(roots(&w, &a)[0], roots(&w, &b)[0], "h {h}");
        // read-auth: the member rescued from the voided epoch holds no previous; the one on the base moves its
        // seed back
        let ra = |m: &[u8]| {
            let x = Writer::default().bytes(&w.cid).u32(w.h).bytes(m).done();
            fields(&ffi(ktk_member_read_auth, &x).unwrap())
        };
        let off60 = ktk::rekey::RekeyHeader::parse(&e.body)
            .unwrap()
            .read_auth
            .to_vec();
        assert_eq!((ra(&a)[2].clone(), ra(&b)[2].clone()), (off60.clone(), off60));
        assert!(ra(&a)[3].is_empty(), "rescued from the voided epoch");
        assert_eq!(ra(&b)[3], ra(&w.m1)[0]);
        // the removed leaf and the voided newcomer get no seal; leaf 2's key opens no one's seal or wrap
        for leaf in [2, 3] {
            assert_eq!(
                rebuilt(&w, &x, leaf, &[], &TK2, 2, leaf).err(),
                Some(KTK_ERR_NOT_HELD)
            );
        }
        assert!(rebuilt(&w, &x, 0, &w.m2, &TK2, 2, 2).is_err());
        assert!(apply(&w, &w.m2, &x, &TK2).is_err());
        // the digest window was the voided epoch's: dropped, and a new one after the repair gives a digest
        // the rebuilt member takes
        let mode = Mode::from_community_type(1).unwrap();
        let hist = if h == 1 { History::On } else { History::Off };
        let kr = crate::tree::Keeper::from_blob(&w.r2.keeper, &w.cid, mode, hist).unwrap();
        assert!(kr.window.is_some(), "the voided blob had a window");
        let kx = crate::tree::Keeper::from_blob(&x.keeper, &w.cid, mode, hist).unwrap();
        assert!(kx.window.is_none());
        // the base blob repairs too (nothing of its own voided)
        let base_in = repair_with(&w, &w.r1.keeper, period, &TK2, &[], &keep, &mc_of(2));
        ffi(ktk_keeper_repair, &base_in).unwrap();
        // a rolled line's old leaf (shut out here) holds nothing: removing it is refused, and a join at it
        // (the rollover's new leaf) is taken as the head
        let t = e.header.prefix.time + 1;
        assert!(keeper_rekey(&w, &x.keeper, &[2], &[], &TK2, Pos::new(0, 2, 2), &x.id, t, &x.id).is_err());
        let kw = window_open(&w, &x.keeper, period).unwrap();
        let j = keeper_rekey(&w, &kw, &[], &[2], &TK2, Pos::new(0, 2, 2), &x.id, t, &x.id).unwrap();
        // a running digest off the list hours, after the join: the member rebuilt by the repair takes it
        let mut end = (t / 3_600 + 1) * 3_600;
        while (end % 86_400 / 3_600).is_multiple_of(3) {
            end += 3_600;
        }
        let inp = Writer::default()
            .bytes(&w.cid)
            .u32(1)
            .u32(h)
            .bytes(&j.keeper)
            .u32(period)
            .bytes(&TK2)
            .u32(2)
            .u64(end)
            .bytes(&Pos::new(0, 2, 2).bytes())
            .bytes(&j.id)
            .u32(period)
            .bytes(&[0; 32])
            .done();
        let d = fields(&ffi(ktk_keeper_digest, &inp).unwrap());
        let parts = fields(&d[3]);
        let tk2 = Keypair::from_seed(&TK2).public();
        let inp = Writer::default()
            .bytes(&w.cid)
            .u32(h)
            .bytes(&a)
            .bytes(&tk2)
            .bytes(&parts[0])
            .list(parts[1..].iter().map(|p| p.as_slice()))
            .bytes(&j.wire)
            .bytes(&tk2)
            .done();
        ffi(ktk_member_digest, &inp).unwrap();
        let aj = insert_pub(&w.cid, &after, w.now + 1, std::slice::from_ref(&j.wire));
        assert_eq!(state(&w.cid, &aj, w.now + 1)[3], j.id);
        // with history on the rebuild's link carries the resolved epoch's keys
        if h == 1 {
            let k1 = crate::tree::Keeper::from_blob(&w.r1.keeper, &w.cid, mode, hist).unwrap();
            let k3 = &kx;
            let l1 = k1.last.as_ref().unwrap();
            let want = l1.rekey().back_keys(&w.cid, l1.epoch);
            let link = ktk::rekey::RekeyHeader::parse(&e.body)
                .unwrap()
                .history_link
                .unwrap();
            let got = ktk::epoch::open_history_link(
                &k3.last.as_ref().unwrap().history_secret,
                &w.cid,
                &w.start2,
                &link,
            )
            .unwrap();
            assert_eq!((*got.0, *got.1), (*want.0, *want.1));
        }
        // the chain goes on from the repair
        let t = e.header.prefix.time + 1;
        let next = keeper_rekey(&w, &x.keeper, &[1], &[], &TK2, Pos::new(0, 2, 2), &x.id, t, &x.id).unwrap();
        let after = insert_pub(&w.cid, &after, w.now + 1, std::slice::from_ref(&next.wire));
        assert_eq!(state(&w.cid, &after, w.now + 1)[3], next.id);
        apply(&w, &a, &next, &TK2).unwrap();
        assert!(apply(&w, &b, &next, &TK2).is_err(), "leaf 1 removed");
    }
}

/// 10.3 as a member checks it: a continuity plaintext from a real rollover and the line's old certificate
#[test]
fn a_member_checks_a_continuity_entry() {
    let cid = [0x31; 32];
    let tk = Keypair::from_seed(&TK1);
    let leaf = 4;
    let old = mc_seed(leaf);
    let rk_seed = [leaf as u8 + 0xA0; 32];
    let inp = Writer::default()
        .bytes(&cid)
        .bytes(&old)
        .bytes(&rk_seed)
        .bytes(&[0x33; 32])
        .bytes(&Pos::new(0, 1, 7).bytes())
        .bytes(&[0x34; 32])
        .u64(T0)
        .done();
    let q = fields(&ffi(ktk_rollover_request, &inp).unwrap());
    let mut pt = vec![1u8];
    pt.extend_from_slice(&q[0]);
    let c = cert(&cid, leaf, &TK1, 1);
    let check = |cid: &[u8; 32], pt: &[u8], c: &[u8], term: &[u8]| {
        let inp = Writer::default().bytes(cid).bytes(pt).bytes(c).bytes(term).done();
        ffi(ktk_continuity_check, &inp).map(|o| fields(&o))
    };
    let o = check(&cid, &pt, &c, &tk.public()).unwrap();
    let r = match ktk::door::Request::parse(&q[0]).unwrap() {
        ktk::door::Request::Rollover(r) => r,
        _ => unreachable!(),
    };
    assert_eq!(o[0], mc_of(leaf));
    assert_eq!(o[1], r.new_mc);
    assert_eq!(
        o[1],
        Keypair::from_seed(&q[2].clone().try_into().unwrap()).public()
    );
    assert_eq!(o[2], r.new_rollover_commitment);
    assert_eq!(o[3], [0x33; 32]);
    let v = Some(KTK_ERR_VALUE);
    // lengths, version, cid
    assert_eq!(check(&cid, &pt[..1704], &c, &tk.public()).err(), v);
    let mut long = pt.clone();
    long.push(0);
    assert_eq!(check(&cid, &long, &c, &tk.public()).err(), v);
    let mut ver = pt.clone();
    ver[0] = 2;
    assert_eq!(check(&cid, &ver, &c, &tk.public()).err(), v);
    assert_eq!(check(&[0x32; 32], &pt, &c, &tk.public()).err(), v);
    // a broken signature, another term key, a certificate of another line, of another cid, one broken,
    // a commitment RK does not open
    let mut sig = pt.clone();
    let n = sig.len();
    sig[n - 1] ^= 1;
    assert_eq!(check(&cid, &sig, &c, &tk.public()).err(), v);
    assert_eq!(check(&cid, &pt, &c, &Keypair::from_seed(&TK2).public()).err(), v);
    assert_eq!(check(&cid, &pt, &c, &[0; 32]).err(), v);
    assert_eq!(check(&cid, &pt, &cert(&cid, 5, &TK1, 1), &tk.public()).err(), v);
    assert_eq!(
        check(&cid, &pt, &cert(&[0x32; 32], leaf, &TK1, 1), &tk.public()).err(),
        v
    );
    let mut bc = c.clone();
    bc[200] ^= 1;
    assert_eq!(check(&cid, &pt, &bc, &tk.public()).err(), v);
    assert_eq!(check(&cid, &pt, &c[..293], &tk.public()).err(), v);
    let other = ffi(
        ktk_rollover_request,
        &Writer::default()
            .bytes(&cid)
            .bytes(&old)
            .bytes(&[0x01; 32])
            .bytes(&[0x33; 32])
            .bytes(&Pos::new(0, 1, 7).bytes())
            .bytes(&[0x34; 32])
            .u64(T0)
            .done(),
    )
    .unwrap();
    let mut wrong_rk = vec![1u8];
    wrong_rk.extend_from_slice(&fields(&other)[0]);
    assert_eq!(check(&cid, &wrong_rk, &c, &tk.public()).err(), v);
}

fn continuity_in() -> Vec<u8> {
    let cid = [0x31; 32];
    let leaf = 4;
    let inp = Writer::default()
        .bytes(&cid)
        .bytes(&mc_seed(leaf))
        .bytes(&[leaf as u8 + 0xA0; 32])
        .bytes(&[0x33; 32])
        .bytes(&Pos::new(0, 1, 7).bytes())
        .bytes(&[0x34; 32])
        .u64(T0)
        .done();
    let q = fields(&ffi(ktk_rollover_request, &inp).unwrap());
    let mut pt = vec![1u8];
    pt.extend_from_slice(&q[0]);
    Writer::default()
        .bytes(&cid)
        .bytes(&pt)
        .bytes(&cert(&cid, leaf, &TK1, 1))
        .bytes(&Keypair::from_seed(&TK1).public())
        .done()
        .to_vec()
}

pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let w = world(0, false);
    let period = (w.now / P) as u32;
    vec![
        (
            "keeper_repair_stamp",
            ktk_keeper_repair_stamp,
            stamp_in(&w, &w.r2.keeper),
        ),
        (
            "keeper_repair",
            ktk_keeper_repair,
            repair_in(&w, period, &TK2, &[], &[line(0), line(1)], &mc_of(2)),
        ),
        ("continuity_check", ktk_continuity_check, continuity_in()),
    ]
}
