//! dispute entries (10.7) as the library reads them: the claims checked, the line frozen in the keeper's ban
//! record (kind 2, a ban of it replaced), its keys refused as signers, a voided dispute restated, the
//! checkpoint delta of a frozen line, and the loop stamped after a repair signed ahead of the clock (5.6)

use kryfo_ktk::Error;
use kryfo_ktk::bans::{self, Bans, KIND_BAN, KIND_FROZEN};
use kryfo_ktk::certificate::Certificate;
use kryfo_ktk::checkpoint::{self, BanItem, State};
use kryfo_ktk::dispute::{Dispute, KIND_LIVE, KIND_RETIRED};
use kryfo_ktk::door::{self, Rollover};
use kryfo_ktk::keeper::{self, Keeper, Store, Tick};
use kryfo_ktk::label::h;
use kryfo_ktk::request::{Action, Request};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::types::{Head, Pos};
use kryfo_ktk::xwing;
use serde_json::Value;
use zeroize::Zeroizing;

const CID: [u8; 32] = [9u8; 32];

fn kp(name: &str) -> Keypair {
    Keypair::from_seed(&h(&[b"dispute key", name.as_bytes()]))
}

fn certificate(term: &Keypair, mc: &Keypair, rk: &Keypair) -> Certificate {
    Certificate {
        cid: CID,
        mc: mc.public(),
        mention_commitment: [3; 32],
        rollover_commitment: door::rollover_commitment(&rk.public()),
        role: 1,
        term: 1,
        issued: 1_790_000_000,
        issuer: [0; 8],
        name: [0; 64],
        avatar_seed: [4; 16],
        sig: [0; 64],
    }
    .sign(term)
}

fn rollover(old: &Keypair, rk: &Keypair, new: &Keypair, n: u8) -> Vec<u8> {
    Rollover {
        cid: CID,
        old_mc: [0; 32],
        rk: [0; 32],
        new_mc: [0; 32],
        new_rollover_commitment: [7; 32],
        new_mention_commitment: [8; 32],
        xwing_public: xwing::public_key(&[n; 32]).unwrap(),
        reply_secret: Zeroizing::new([10; 32]),
        last_head: Head {
            pos: Pos::new(0, 1, 40),
            id: [11; 32],
        },
        time: 1_790_000_100,
        nonce: [n; 16],
        sigs: [[0; 64]; 3],
    }
    .sign(old, rk, new)
    .encode()
    .to_vec()
}

/// a kind 1 dispute: two rollovers of the line's first key, which is also its line head
fn live_dispute() -> (Dispute, Keypair) {
    let (term, mc, rk) = (kp("term"), kp("mc"), kp("rk"));
    let d = Dispute {
        kind: KIND_LIVE,
        line: mc.public(),
        claimed: mc.public(),
        certificate: certificate(&term, &mc, &rk),
        continuity: [0; 32],
        removed: vec![mc.public()],
        claims: [
            rollover(&mc, &rk, &kp("new a"), 1),
            rollover(&mc, &rk, &kp("new b"), 2),
        ],
    };
    (d, term)
}

fn reparse(d: &Dispute) -> Dispute {
    Dispute::parse(&d.encode()).unwrap()
}

#[test]
fn v27_dispute_reads_and_verifies() {
    let v: Value = serde_json::from_str(include_str!("../../../vectors/vectors-0.3.json")).unwrap();
    let pt = hex::decode(v["V27_dispute"]["value"]["plaintext"].as_str().unwrap()).unwrap();
    let cid: [u8; 32] = hex::decode(v["inputs_from_0.2"]["value"]["cid"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let k: Value = serde_json::from_str(include_str!("../../../vectors/vectors-0.2.json")).unwrap();
    let tk1: PublicKey = hex::decode(k["keys"]["value"]["term key 1"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(pt.len(), 3_837);
    let d = Dispute::parse(&pt).unwrap();
    assert_eq!(d.kind, KIND_LIVE);
    assert_eq!(d.line, d.claimed);
    assert_eq!(d.removed, vec![d.claimed]);
    assert_eq!(d.encode(), pt);
    d.certificate.verify(&tk1).unwrap();
    // V27's claims carry a placeholder X-Wing key (spec 14): the claims are refused as rollovers here, as the
    // door would have refused them (a real claim passed the door with a valid key); V79 is the valid dispute
    assert_eq!(d.verify(&cid, &tk1, None).err(), Some(Error::KeyAtIssue));
    // another term key, another cid
    let tk2: PublicKey = hex::decode(k["keys"]["value"]["term key 2"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(d.verify(&cid, &tk2, None).err(), Some(Error::Signer));
    assert_eq!(d.verify(&[1; 32], &tk1, None).err(), Some(Error::Cid));
}

#[test]
fn a_dispute_is_checked_as_10_7_says() {
    let (d, term) = live_dispute();
    let d = reparse(&d);
    d.verify(&CID, &term.public(), None).unwrap();

    // the two claims the same bytes
    let mut same = d.clone();
    same.claims[1] = same.claims[0].clone();
    assert_eq!(
        reparse(&same).verify(&CID, &term.public(), None).err(),
        Some(Error::Value)
    );
    // a claim of another key's rollover, or under another RK than the certificate's
    let (mc, rk) = (kp("mc"), kp("rk"));
    let mut other = d.clone();
    other.claims[1] = rollover(&kp("someone"), &rk, &kp("new b"), 2);
    assert_eq!(other.verify(&CID, &term.public(), None).err(), Some(Error::Value));
    let mut wrong_rk = d.clone();
    wrong_rk.claims[1] = rollover(&mc, &kp("rk 2"), &kp("new b"), 2);
    assert_eq!(
        wrong_rk.verify(&CID, &term.public(), None).err(),
        Some(Error::Value)
    );
    // a broken signature in a claim
    let mut bad = d.clone();
    let n = bad.claims[1].len();
    bad.claims[1][n - 1] ^= 1;
    assert!(bad.verify(&CID, &term.public(), None).is_err());
    // a certificate for another key
    let mut cert = d.clone();
    cert.certificate = certificate(&term, &kp("someone"), &rk);
    assert_eq!(cert.verify(&CID, &term.public(), None).err(), Some(Error::Value));

    // layout: kind 1 needs continuity zero, kind 2 not; 1 to 4 removed keys, sorted
    let mut k2 = d.clone();
    k2.kind = KIND_RETIRED;
    assert_eq!(Dispute::parse(&k2.encode()).err(), Some(Error::Value));
    let mut none = d.clone();
    none.removed.clear();
    assert_eq!(Dispute::parse(&none.encode()).err(), Some(Error::Value));
    let mut unsorted = d.clone();
    unsorted.removed = vec![[0xee; 32], kp("a").public()];
    unsorted.removed.sort_unstable();
    unsorted.removed.reverse();
    assert_eq!(Dispute::parse(&unsorted.encode()).err(), Some(Error::Order));
    let mut five = d.clone();
    five.removed = (0..5).map(|i| kp(&format!("r{i}")).public()).collect();
    five.removed.sort_unstable();
    assert_eq!(Dispute::parse(&five.encode()).err(), Some(Error::Cap));
    let mut long = d.encode();
    long.push(0);
    assert_eq!(Dispute::parse(&long).err(), Some(Error::Trailing));
}

#[test]
fn a_kind_2_dispute_needs_the_applied_rollover() {
    let (mut d, term) = live_dispute();
    d.kind = KIND_RETIRED;
    d.continuity = [5; 32];
    let d = reparse(&d);
    let applied = d.claims[0].clone();
    d.verify(&CID, &term.public(), Some(&applied)).unwrap();
    assert_eq!(d.verify(&CID, &term.public(), None).err(), Some(Error::NotHeld));
    assert_eq!(
        d.verify(&CID, &term.public(), Some(&d.claims[1])).err(),
        Some(Error::Value)
    );
}

#[derive(Default)]
struct Disk {
    record: Vec<u8>,
    writes: usize,
    fail: bool,
}

impl Store for Disk {
    fn save_floor(&mut self, _: u32) -> kryfo_ktk::Result<()> {
        Ok(())
    }

    fn save_bans(&mut self, record: &[u8]) -> kryfo_ktk::Result<()> {
        if self.fail {
            return Err(Error::NotHeld);
        }
        self.record = record.to_vec();
        self.writes += 1;
        Ok(())
    }
}

fn ban(heads: &[[u8; 32]]) -> Action {
    Action::Ban {
        delete_all: false,
        heads: heads.to_vec(),
    }
}

/// the keeper's record holds kind 2: a dispute over a banned line turns the line kind 2, a lift of it is
/// refused, a later ban keeps it kind 2, and the line is named for the next rekey. the record is written first
#[test]
fn the_keepers_record_holds_a_frozen_line() {
    let (l, m) = ([1u8; 32], [2u8; 32]);
    let mut k = Keeper::open(CID, 0, &[], Disk::default()).unwrap();
    k.apply(&ban(&[l])).unwrap();
    let mut done = k.rekeyed(&[l]).unwrap();
    assert!(done.is_empty());
    k.freeze(&l).unwrap();
    k.freeze(&m).unwrap();
    assert!(k.bans().is_frozen(&l) && k.bans().is_frozen(&m));
    assert_eq!(k.bans().items().len(), 2, "one item per line");
    assert_eq!(k.bans().named(), vec![l, m]);
    let writes = k.store().writes;
    // the same freeze again writes nothing
    k.freeze(&l).unwrap();
    assert_eq!(k.store().writes, writes);
    // a lift of a frozen line is refused, a ban keeps kind 2
    assert_eq!(
        k.apply(&Action::LiftBan { heads: vec![l] }).err(),
        Some(Error::Value)
    );
    k.apply(&ban(&[m])).unwrap();
    assert!(k.bans().is_frozen(&m));
    // the stored record reads back the same
    let back = Bans::from_bytes(&CID, &k.store().record).unwrap();
    assert_eq!(&back, k.bans());
    done = k.rekeyed(&[l, m]).unwrap();
    assert!(done.is_empty());
    assert!(k.bans().is_frozen(&l));

    // a failed write leaves the record as it was
    let mut k = Keeper::open(CID, 0, &[], Disk::default()).unwrap();
    k.apply(&ban(&[l])).unwrap();
    let before = k.bans().clone();
    let mut disk = k.into_store();
    disk.fail = true;
    let mut k = Keeper::open(CID, 0, &disk.record.clone(), disk).unwrap();
    assert_eq!(k.freeze(&l).err(), Some(Error::NotHeld));
    assert_eq!(k.bans(), &before);
    assert_eq!(Bans::new(&[(l, KIND_BAN)]).unwrap().items(), k.bans().items());
}

#[test]
fn a_frozen_line_is_refused_as_a_signer() {
    let (l, m, n) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let b = Bans::new(&[(l, KIND_FROZEN), (m, KIND_BAN)]).unwrap();
    assert_eq!(bans::signer_check(&b, &l).err(), Some(Error::Value));
    assert!(bans::signer_check(&b, &m).is_ok());
    assert!(bans::signer_check(&b, &n).is_ok());
}

fn lift(admin: &Keypair, head: [u8; 32], i: u8) -> Request {
    Request::sign(
        admin,
        CID,
        Head {
            pos: Pos::new(0, 1, 9),
            id: [i; 32],
        },
        1_790_000_000 + u64::from(i),
        [i; 16],
        Action::LiftBan { heads: vec![head] },
    )
}

/// a voided dispute is restated (10.7, FK-5): the void does not unfreeze the line, a lift of it from the
/// voided branch is refused, and its removed keys and the line's live key go to the removed set
#[test]
fn a_voided_dispute_is_restated() {
    let (d, _) = live_dispute();
    let line = d.line;
    let base = Bans::new(&[(line, KIND_BAN)]).unwrap();
    let admin = kp("admin");
    let br = vec![vec![(Pos::new(0, 2, 5), vec![lift(&admin, line, 1)])]];
    let live = |h: &[u8; 32]| (*h == line).then_some([0x55; 32]);
    // without the dispute: the lift goes through and the line is out of the set
    let old = bans::restate_bans(&base, &[], &[], &br, live);
    assert!(!old.bans.is_banned(&line));
    let out = bans::restate_with_disputes(&base, &[], &[], core::slice::from_ref(&d), &br, live);
    assert!(out.bans.is_frozen(&line));
    assert_eq!(out.refused.len(), 1);
    let mut want = vec![[0x55; 32], d.removed[0]];
    want.sort_unstable();
    assert_eq!(out.removed, want);
    assert_eq!(out.shut_out, want);
    assert_eq!(out.bans.named(), vec![line]);
    // a newcomer's join under the frozen head is refused at the door
    let j = door::JoinRequest {
        cid: CID,
        invite_token: [0; 32],
        mc: [0; 32],
        rollover_commitment: [1; 32],
        mention_commitment: [2; 32],
        xwing_public: xwing::public_key(&[3; 32]).unwrap(),
        reply_secret: Zeroizing::new([4; 32]),
        name: [0; 64],
        avatar_seed: [5; 16],
        time: 1_790_000_000,
        nonce: [6; 16],
        note: vec![],
        sig: [0; 64],
    }
    .sign(&kp("mc"))
    .unwrap();
    assert_eq!(
        bans::door_check(&door::Request::Join(j), &out.bans, |_| false).err(),
        Some(Error::Value)
    );
}

/// a line banned at the previous checkpoint and frozen since is one kind 2 item (one item
/// per line); a member applying it holds the line as frozen only, with the keeper's root
#[test]
fn a_frozen_ban_is_one_delta_item() {
    let (l, m) = ([1u8; 32], [2u8; 32]);
    let mut before = State::default();
    before.bans.insert((l, 1));
    let mut now = State::default();
    now.bans.insert((l, 2));
    now.bans.insert((m, 2));
    let d = checkpoint::delta(&before, &now, 0).unwrap();
    assert_eq!(
        d.bans,
        vec![BanItem { line: l, kind: 2 }, BanItem { line: m, kind: 2 }]
    );
    let (c, kept) = checkpoint::write([0; 32], &before, &now, [0; 32], 4, 0).unwrap();
    assert!(c.complete);
    assert_eq!(kept, now);
    assert_eq!(before.catch_up(&c, 0).unwrap(), now);
    // the keeper's record gives the same ban root
    let rec = Bans::new(&[(l, KIND_FROZEN), (m, KIND_FROZEN)]).unwrap();
    assert_eq!(rec.root(), c.ban_root);
    // a ban item for a frozen line changes nothing; a frozen line unfrozen still has no item
    let mut s = now.clone();
    s.apply(
        &checkpoint::Delta {
            bans: vec![BanItem { line: l, kind: 1 }],
            ..Default::default()
        },
        0,
    );
    assert_eq!(s, now);
    assert!(checkpoint::delta(&now, &before, 0).is_none());
}

/// 5.6: after a repair stamped ahead of the clock the floor is the repair's period; the loop stamps what
/// follows at max(clock, P x the repair's period) instead of waiting for the clock
#[test]
fn the_loop_stamps_after_a_repair_signed_ahead() {
    const P: u16 = 300;
    let t = Tick {
        now: 100,
        p: P,
        in_force: true,
        own_head: true,
        ..Tick::default()
    };
    let old = keeper::plan(1, false, &t);
    assert!(old.wait);
    assert_eq!(old.wake, 300);
    let d = keeper::plan(
        1,
        false,
        &Tick {
            repair_period: 1,
            ..t.clone()
        },
    );
    assert!(!d.wait);
    assert_eq!((d.period, d.time), (1, 300));
    assert!(d.heartbeat);
    // a repair at or below the clock changes nothing
    let late = Tick {
        now: 1_000,
        repair_period: 1,
        ..t.clone()
    };
    assert_eq!(keeper::plan(1, false, &late).period, 3);
    assert_eq!(keeper::plan(1, false, &late).time, 1_000);
    // history on: the period is 0 and the time the clock
    let on = Tick {
        p: 0,
        repair_period: 0,
        ..t
    };
    assert_eq!(
        (
            keeper::plan(0, false, &on).period,
            keeper::plan(0, false, &on).time
        ),
        (0, 100)
    );
}
