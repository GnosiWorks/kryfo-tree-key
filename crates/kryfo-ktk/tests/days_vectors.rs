//! vectors/days/days.json, rebuilt by the core on the chain of vectors/parts/parts.json: V22 (a) the daily
//! digest of day 20775 with its kind 2 wraps and the cover's empty seat, V50 the end of a running digest
//! after a day with no entry, V51 a lift inside the ban window, V52 restated bans and lifts.

mod common;
use common::fixture::keys;
use common::parts_world::*;
use common::*;

use kryfo_ktk::bans::{Bans, restate_order};
use kryfo_ktk::checkpoint::{self, Checkpoint};
use kryfo_ktk::digest::{Build, DigestHeader, Extras};
use kryfo_ktk::entry::{self, Entry, Trailer, types};
use kryfo_ktk::epoch::{EpochKeys, tick_n};
use kryfo_ktk::error::Error;
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::heartbeat::Heartbeat;
use kryfo_ktk::keeper::{self, Keeper, Store as KeeperStore, Tick};
use kryfo_ktk::label::h;
use kryfo_ktk::missed::{self, ListEntry, Window};
use kryfo_ktk::part::{self, Body, Part};
use kryfo_ktk::request::{self, Action, Request};
use kryfo_ktk::sets::{SetKind, set_root};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::RekeyInput;
use kryfo_ktk::types::{Er, Head, Id, Pos};
use serde_json::Value;
use zeroize::Zeroizing;

fn dv() -> Value {
    load("days/days.json")
}

fn head_of(e: &Entry) -> Head {
    Head {
        pos: e.header.prefix.pos,
        id: e.id(),
    }
}

/// the log key of epoch `epoch` at period p from its root at p
fn log_key(cid: &[u8; 32], root: &[u8; 32], epoch: Id, p: u32) -> [u8; 32] {
    *EpochKeys::derive(root, cid, &Er { epoch, period: p }).log
}

#[allow(clippy::too_many_arguments)]
fn sealed(
    w: &World,
    etype: u8,
    seq_no: u64,
    prev: Id,
    time: u64,
    epoch: Id,
    root: [u8; 32],
    salt: u8,
    pt: &[u8],
) -> Entry {
    let p = prefix(etype, w.cid, seq_no, prev, time, epoch, w.tk1.kid());
    entry::build_sealed(
        p,
        &log_key(&w.cid, &root, epoch, per(time)),
        &seq(salt),
        pt,
        &w.tk1,
    )
}

fn role_item(w: &World) -> Vec<u8> {
    let r = &Checkpoint::parse(&w.checkpoint).unwrap().delta.roles[0];
    [&r.key[..], &[r.role], &r.card[..]].concat()
}

/// the checkpoint at 00:00 of day 20776 that ends day 20775, at (0, 1, 6)
fn cp2(w: &World) -> (Entry, Vec<u8>) {
    let role = role_item(w);
    let cp = Checkpoint {
        previous: w.e(4).id(),
        roles_root: set_root(SetKind::Roles, &[&role]),
        settings_hash: set_root(SetKind::Settings, &[]),
        ban_root: set_root(SetKind::Bans, &[]),
        removed_root: set_root(SetKind::Removed, &[]),
        timeout_root: set_root(SetKind::Timeouts, &[]),
        depth: 8,
        complete: true,
        delta: Default::default(),
    };
    let pt = cp.encode().unwrap();
    let t = (D + 1) * DAY;
    let e3 = w.e(6).id();
    (
        sealed(w, types::CHECKPOINT, 6, e3, t, e3, w.root_e3(per(t)), 0x37, &pt),
        pt,
    )
}

fn check_entry(e: &Entry, want: &Value, name: &str) {
    assert_eq!(e.encode(), hx(&want["wire"]), "{name}");
    assert_eq!(e.id(), a32(&want["entry id"]), "{name}");
}

fn check_parts(parts: &[Vec<u8>], want: &Value, name: &str) {
    let wp: Vec<Vec<u8>> = want["parts"].as_array().unwrap().iter().map(hx).collect();
    assert_eq!(parts.len(), wp.len(), "{name}");
    for (i, (p, q)) in parts.iter().zip(&wp).enumerate() {
        assert_eq!(p, q, "{name} part {i}");
    }
}

/// V22 (a): the kind 2 wraps under each child with a member at the window end (none under leaves 64, 200
/// and 6 or the emptied node 228), the cover of the join at leaf 7 with leaf 6 under the throwaway key, the
/// list of the two rekeys, the checkpoint as end head
#[test]
fn v22a_daily_digest() {
    let w = world();
    let x = dv();
    let v = &x["V22a_daily_digest"]["value"];
    let (cp, cp_pt) = cp2(&w);
    check_entry(&cp, &v["checkpoint (end head)"], "checkpoint");
    assert_eq!(cp_pt, hx(&v["checkpoint plaintext"]));
    let start_t = D * DAY;
    let end_t = (D + 1) * DAY;
    assert_eq!(v["window start time"].as_u64(), Some(start_t));
    assert_eq!(v["window end time"].as_u64(), Some(end_t));
    let (e1, e2, e3) = (w.e(2).id(), w.e(5).id(), w.e(6).id());
    let start = Er {
        epoch: e1,
        period: per(start_t),
    };
    let pe = per(end_t);
    let end_root = w.root_e3(pe);
    assert_eq!(*w.tree.key_at(1, pe).unwrap(), end_root);
    assert_eq!(end_root.to_vec(), hx(&v["end root"]));
    let s = salt(&v["salt S"]);
    let x_w = a32(&v["X_W"]);

    // amendment 26: the fresh set is what the two rekeys took, numbered as at the window end
    let fresh: Vec<u64> = w.fresh.iter().map(|&n| n as u64).collect();
    let want_fresh: Vec<u64> = v["nodes made fresh in the window (amendment 26)"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect();
    assert_eq!(fresh, want_fresh);
    let mut shuffled = w.fresh.clone();
    shuffled.reverse();
    shuffled.push(w.fresh[3]);
    let dw = missed::digest_wraps(&w.tree, &shuffled, pe, &s, &w.cid, &cp.id()).unwrap();
    let want_dw = v["digest wraps (child, item)"].as_array().unwrap();
    assert_eq!(dw.len(), want_dw.len());
    for (got, want) in dw.iter().zip(want_dw) {
        assert_eq!(u64::from(got.child), want[0].as_u64().unwrap());
        assert_eq!(got.encode().to_vec(), hx(&want[1]), "wrap under {}", got.child);
    }
    for c in v["children with no member at the window end, no wrap"]
        .as_array()
        .unwrap()
    {
        let c = c.as_u64().unwrap() as u32;
        assert_eq!(w.tree.members_under(c), 0);
        assert!(dw.iter().all(|x| x.child != c));
    }
    // only inner nodes are fresh
    assert_eq!(
        missed::digest_wraps(&w.tree, &[256 + 7], pe, &s, &w.cid, &cp.id()).err(),
        Some(Error::Value)
    );
    assert_eq!(
        missed::digest_wraps(&w.tree, &[0], pe, &s, &w.cid, &cp.id()).err(),
        Some(Error::Value)
    );

    // amendment 27: the empty seat at leaf 6 under the fixed throwaway key, the empty inner nodes under
    // their own keys
    let nodes = missed::cover(8, &[7]).unwrap();
    let want_nodes: Vec<u64> = v["cover nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect();
    assert_eq!(nodes.iter().map(|&n| n as u64).collect::<Vec<_>>(), want_nodes);
    assert_eq!(missed::empty_seats(&w.tree, &nodes), vec![256 + 6]);
    for n in v["cover nodes above the leaves with no member (own key)"]
        .as_array()
        .unwrap()
    {
        assert_eq!(w.tree.members_under(n.as_u64().unwrap() as u32), 0);
    }
    let throwaway = a32(&v["throwaway key for leaf 6 (random in use, fixed here, forgotten after the wrap)"]);
    assert_eq!(throwaway, h(&[b"days vectors throwaway key, leaf 6"]));
    let cw = missed::cover_wraps(&w.tree, &nodes, pe, &s, &w.cid, &cp.id(), &x_w, vec![throwaway]).unwrap();
    let want_cw = v["cover wraps (node, item)"].as_array().unwrap();
    assert_eq!(cw.len(), want_cw.len());
    for (got, want) in cw.iter().zip(want_cw) {
        assert_eq!(u64::from(got.child), want[0].as_u64().unwrap());
        assert_eq!(got.encode().to_vec(), hx(&want[1]), "cover wrap {}", got.child);
    }
    // the seat's leftover key, which anyone can compute, does not open its wrap
    let seat = cw.iter().find(|x| x.child == 256 + 6).unwrap();
    let left = w.tree.key_at(256 + 6, pe).unwrap();
    assert!(seat.open(&left, &s, &w.cid, 3, &cp.id()).is_err());
    assert_eq!(*seat.open(&throwaway, &s, &w.cid, 3, &cp.id()).unwrap(), x_w);

    // the list of the two rekeys
    let r2 = &w.rekeys[1].0;
    let r3 = &w.rekeys[2].0;
    let entries = vec![
        ListEntry {
            epoch: e2,
            period: r2.period,
            root: r2.root.clone(),
        },
        ListEntry {
            epoch: e3,
            period: r3.period,
            root: r3.root.clone(),
        },
    ];
    for (got, want) in entries
        .iter()
        .zip(v["list entries (epoch, period, root)"].as_array().unwrap())
    {
        assert_eq!(got.epoch.to_vec(), hx(&want[0]));
        assert_eq!(u64::from(got.period), want[1].as_u64().unwrap());
        assert_eq!(got.root.to_vec(), hx(&want[2]));
    }
    let end = Er {
        epoch: e3,
        period: pe,
    };
    assert_eq!(
        hx(&v["window start ER"]),
        [&start.epoch[..], &start.period.to_be_bytes()].concat()
    );
    assert_eq!(
        hx(&v["window end ER"]),
        [&end.epoch[..], &end.period.to_be_bytes()].concat()
    );
    let win = Window {
        cid: &w.cid,
        start: &start,
        end: &end,
        end_head: &cp.id(),
        salt: &s,
    };

    let mut bodies = missed::digest_bodies(1, &dw).unwrap();
    bodies.extend(missed::cover_bodies(&cw).unwrap());
    bodies.extend(missed::list_bodies(&win, &w.root_e1(start.period), &x_w, &entries).unwrap());
    let shape: Vec<(u8, u8, u8, u8, u16)> = bodies
        .iter()
        .map(|b| (b.ptype, b.bucket, b.index, b.count, b.item_count))
        .collect();
    let want_shape: Vec<(u8, u8, u8, u8, u16)> = v["digest"]["bodies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            let n = |k: &str| b[k].as_u64().unwrap();
            (
                n("type") as u8,
                n("bucket") as u8,
                n("index") as u8,
                n("count") as u8,
                n("item count") as u16,
            )
        })
        .collect();
    assert_eq!(shape, want_shape);

    let mention = EpochKeys::derive(&end_root, &w.cid, &end).mention;
    assert_eq!(mention.to_vec(), hx(&v["next day's mention seed"]));
    let extras = Extras {
        read_auth_seed: r3.read_auth_seed.clone(),
        mention_seed: mention,
        checkpoint: cp.id(),
    };
    let dh = DigestHeader::build(
        &Build {
            dtype: 1,
            cid: w.cid,
            start_time: start_t,
            end_time: end_t,
            start_er: start,
            end_head: head_of(&cp),
            end_epoch: e3,
            build_period: pe,
            end_root: &end_root,
            salt: s,
            parts_root: part::root_of(&bodies),
            depth: 8,
            list: Some(2),
            extras: &extras,
        },
        &w.tk1,
        &mut (pe - 1),
    )
    .unwrap();
    let d = &v["digest"];
    assert_eq!(dh.encode(), hx(&d["header"]));
    assert_eq!(dh.id(), a32(&d["digest id"]));
    assert_eq!(dh.parts_root, a32(&d["parts root"]));
    assert_eq!(dh.kcv.to_vec(), hx(&v["KCV"]));
    assert_eq!(dh.open_extras(&end_root).unwrap(), extras);
    let parts = part::build_all(&w.cid, &dh.id(), end_t, &bodies, &dh.encode(), &w.tk1).unwrap();
    check_parts(&parts, d, "V22a");
    for p in &parts {
        part::check(p, Some(&parts[0]), &w.cid, &w)
            .unwrap()
            .full()
            .unwrap();
    }

    // members present all day reach the end root and X_W from their start keys and these parts alone
    let by_child = |c: u32| dw.iter().find(|x| x.child == c);
    for j in [0u32, 5, 65, 202, 255] {
        let path = kryfo_ktk::tree::path(8, j).unwrap();
        let mut held: Vec<Zeroizing<[u8; 32]>> =
            path.iter().map(|&n| w.tree_cp.key_at(n, pe).unwrap()).collect();
        for i in 0..path.len() - 1 {
            let (c, p) = (path[i], path[i + 1]);
            if w.fresh.contains(&p) {
                held[i + 1] = by_child(c)
                    .unwrap()
                    .open(&held[i], &s, &w.cid, 2, &cp.id())
                    .unwrap();
            }
            assert_eq!(*held[i + 1], *w.tree.key_at(p, pe).unwrap(), "leaf {j} node {p}");
        }
        let at = path.iter().position(|n| nodes.contains(n)).unwrap();
        let c = cw.iter().find(|x| x.child == path[at]).unwrap();
        assert_eq!(*c.open(&held[at], &s, &w.cid, 3, &cp.id()).unwrap(), x_w);
        let item = Part::parse(&parts[6]).unwrap();
        let got = missed::open_list(
            &win,
            &w.root_e1(start.period),
            &x_w,
            0,
            item.items(18 + 2 * 68).unwrap()[0],
        )
        .unwrap();
        assert_eq!(got, entries);
    }
    // the removed members' keys open nothing of it
    for j in [64u32, 200] {
        for p in [per(start_t), pe] {
            for n in kryfo_ktk::tree::path(8, j).unwrap() {
                let k = w.tree_cp.key_at(n, p).unwrap();
                assert!(dw.iter().all(|x| x.open(&k, &s, &w.cid, 2, &cp.id()).is_err()));
                assert!(cw.iter().all(|x| x.open(&k, &s, &w.cid, 3, &cp.id()).is_err()));
            }
        }
    }
}

/// the empty seats take exactly one fresh throwaway key each: a missing, extra, zero or repeated key is
/// refused, so a buffer zeroized by an earlier call cannot seal a seat under a key anyone computes
#[test]
fn cover_wraps_take_one_fresh_throwaway_key_per_empty_seat() {
    let w = world();
    let nodes = missed::cover(8, &[7]).unwrap();
    let (s, head, x_w) = ([1u8; 16], [2u8; 32], [3u8; 32]);
    let p = per((D + 1) * DAY);
    let wraps = |tw: Vec<[u8; 32]>, nodes: &[u32]| {
        missed::cover_wraps(&w.tree, nodes, p, &s, &w.cid, &head, &x_w, tw)
    };
    for tw in [vec![], vec![[9u8; 32]; 2], vec![[0u8; 32]]] {
        assert_eq!(wraps(tw, &nodes).err(), Some(Error::Value));
    }
    wraps(vec![[9u8; 32]], &nodes).unwrap();
    // two empty seats, one key twice
    let mut t = w.tree.clone();
    let n = t.remove_nodes(&[5]).unwrap().len();
    let input = RekeyInput {
        salt: [1; 16],
        prev: [2; 32],
        period: p,
        back: None,
    };
    t.remove(&[5], &draws("days probe", n), &input).unwrap();
    let nodes = missed::cover(8, &[4, 7]).unwrap();
    assert_eq!(missed::empty_seats(&t, &nodes), vec![256 + 5, 256 + 6]);
    let two = |tw: Vec<[u8; 32]>| missed::cover_wraps(&t, &nodes, p, &s, &w.cid, &head, &x_w, tw);
    assert_eq!(two(vec![[9u8; 32]; 2]).err(), Some(Error::Value));
    assert_eq!(two(vec![[9u8; 32], [0u8; 32]]).err(), Some(Error::Value));
    let cw = two(vec![[9u8; 32], [8u8; 32]]).unwrap();
    let seat5 = cw.iter().find(|x| x.child == 256 + 5).unwrap();
    assert_eq!(*seat5.open(&[9u8; 32], &s, &w.cid, 3, &head).unwrap(), x_w);
    // no empty seat: no key
    missed::cover_wraps(
        &w.tree,
        &missed::cover(8, &[]).unwrap(),
        p,
        &s,
        &w.cid,
        &head,
        &x_w,
        Vec::new(),
    )
    .unwrap();
}

fn v50_parts(w: &World, cp: &Entry, v: &Value) -> (DigestHeader, Vec<Vec<u8>>) {
    let start_t = (D + 2) * DAY;
    let end_t = start_t + 3 * 3600;
    let e3 = w.e(6).id();
    let (ps, pe) = (per(start_t), per(end_t));
    let start = Er {
        epoch: e3,
        period: ps,
    };
    let end = Er {
        epoch: e3,
        period: pe,
    };
    let end_root = w.root_e3(pe);
    let s = salt(&v["salt S"]);
    let x_w = a32(&v["X_W"]);
    let cw = missed::cover_wraps(&w.tree, &[1], pe, &s, &w.cid, &cp.id(), &x_w, Vec::new()).unwrap();
    let win = Window {
        cid: &w.cid,
        start: &start,
        end: &end,
        end_head: &cp.id(),
        salt: &s,
    };
    let mut bodies: Vec<Body> = missed::digest_bodies(2, &[]).unwrap();
    bodies.extend(missed::cover_bodies(&cw).unwrap());
    bodies.extend(missed::list_bodies(&win, &w.root_e3(ps), &x_w, &[]).unwrap());
    let extras = Extras {
        read_auth_seed: w.rekeys[2].0.read_auth_seed.clone(),
        mention_seed: Zeroizing::new([0; 32]),
        checkpoint: cp.id(),
    };
    let dh = DigestHeader::build(
        &Build {
            dtype: 2,
            cid: w.cid,
            start_time: start_t,
            end_time: end_t,
            start_er: start,
            end_head: head_of(cp),
            end_epoch: e3,
            build_period: pe,
            end_root: &end_root,
            salt: s,
            parts_root: part::root_of(&bodies),
            depth: 8,
            list: Some(0),
            extras: &extras,
        },
        &w.tk1,
        &mut 0,
    )
    .unwrap();
    let parts = part::build_all(&w.cid, &dh.id(), end_t, &bodies, &dh.encode(), &w.tk1).unwrap();
    (dh, parts)
}

/// V50: the running digest at 03:00 of day 20777 after a day with no entry: the end head is the checkpoint
/// of day 20776, the end ER the period of 03:00, never the end head's own
#[test]
fn v50_running_digest_end() {
    let w = world();
    let x = dv();
    let v = &x["V50_running_digest_end"]["value"];
    let (cp, _) = cp2(&w);
    assert_eq!(hx(&v["end head (the checkpoint of V22a, day 20776)"]), {
        let mut b = Vec::new();
        b.extend(cp.header.prefix.pos.rotations.to_be_bytes());
        b.extend(cp.header.prefix.pos.term.to_be_bytes());
        b.extend(cp.header.prefix.pos.seq.to_be_bytes());
        b.extend(cp.id());
        b
    });
    let (dh, parts) = v50_parts(&w, &cp, v);
    let d = &v["digest"];
    assert_eq!(dh.encode(), hx(&d["header"]));
    assert_eq!(dh.id(), a32(&d["digest id"]));
    assert_eq!(u64::from(dh.end_er.period), v["end period"].as_u64().unwrap());
    assert_eq!(u64::from(dh.start_er.period), v["start period"].as_u64().unwrap());
    assert_eq!(
        u64::from(cp.header.prefix.period),
        v["end head period"].as_u64().unwrap()
    );
    check_parts(&parts, d, "V50");
    for p in &parts {
        part::check(p, Some(&parts[0]), &w.cid, &w)
            .unwrap()
            .full()
            .unwrap();
    }

    // refused: the end head's own period puts the start after the end, and the term of another keeper
    // on this end head. the keeper cannot build either; signed as they are, the bytes are the vector's
    let refused = &v["refused headers"];
    let cases = [
        (
            "end ER at the end head's own period (start ER after end ER)",
            cp.header.prefix.period,
            1u32,
        ),
        ("term 2 on a term 1 end head", dh.end_er.period, 2),
    ];
    for (name, pe, term) in cases {
        let r = &refused[name];
        let x = v50_raw(&w, &cp, v, pe, term);
        assert_eq!(x.clone().sign(&w.tk1, &mut 0).err(), Some(Error::Value), "{name}");
        let mut raw = x.encode();
        let sig = w.tk1.sign("digest", &raw[..364]);
        raw[364..].copy_from_slice(&sig);
        assert_eq!(raw, hx(&r["header"]), "{name}");
        assert_eq!(
            DigestHeader::parse(&raw)
                .err()
                .map(|e| format!("{e:?}"))
                .as_deref(),
            r["code"].as_str(),
            "{name}"
        );
    }
    let at_head = v50_raw(&w, &cp, v, cp.header.prefix.period, 1);
    let b = Build {
        dtype: 2,
        cid: w.cid,
        start_time: dh.start_time,
        end_time: dh.end_time,
        start_er: dh.start_er,
        end_head: head_of(&cp),
        end_epoch: w.e(6).id(),
        build_period: cp.header.prefix.period,
        end_root: &w.root_e3(cp.header.prefix.period),
        salt: dh.salt,
        parts_root: at_head.parts_root,
        depth: 8,
        list: Some(0),
        extras: &dh.open_extras(&w.root_e3(dh.end_er.period)).unwrap(),
    };
    assert_eq!(DigestHeader::build(&b, &w.tk1, &mut 0).err(), Some(Error::Value));
}

/// a V50 header as the model writes it with another end period or term, unsigned
fn v50_raw(w: &World, cp: &Entry, v: &Value, pe: u32, term: u32) -> DigestHeader {
    let start_t = (D + 2) * DAY;
    let end_t = start_t + 3 * 3600;
    let e3 = w.e(6).id();
    let start = Er {
        epoch: e3,
        period: per(start_t),
    };
    let end = Er {
        epoch: e3,
        period: pe,
    };
    let end_root = w.root_e3(pe);
    let s = salt(&v["salt S"]);
    let x_w = a32(&v["X_W"]);
    let cw = missed::cover_wraps(&w.tree, &[1], pe, &s, &w.cid, &cp.id(), &x_w, Vec::new()).unwrap();
    let win = Window {
        cid: &w.cid,
        start: &start,
        end: &end,
        end_head: &cp.id(),
        salt: &s,
    };
    let mut bodies: Vec<Body> = missed::digest_bodies(2, &[]).unwrap();
    bodies.extend(missed::cover_bodies(&cw).unwrap());
    bodies.extend(missed::list_bodies(&win, &w.root_e3(start.period), &x_w, &[]).unwrap());
    let mut d = DigestHeader {
        dtype: 2,
        cid: w.cid,
        rotations: 0,
        term,
        start_er: start,
        end_er: end,
        start_time: start_t,
        end_time: end_t,
        end_head: head_of(cp),
        salt: s,
        parts_root: part::root_of(&bodies),
        kcv: kryfo_ktk::epoch::kcv(&end_root, &w.cid, pe),
        extras: [0; 112],
        list: true,
        depth: 8,
        list_len: 0,
        signer: w.tk1.kid(),
        sig: [0; 64],
    };
    let extras = Extras {
        read_auth_seed: w.rekeys[2].0.read_auth_seed.clone(),
        mention_seed: Zeroizing::new([0; 32]),
        checkpoint: cp.id(),
    };
    d.seal_extras(&end_root, &extras);
    d
}

/// the keeper never signs a lower period than before (5.6): digests and heartbeats take the floor
#[test]
fn sign_floor() {
    let w = world();
    let x = dv();
    let v = &x["V50_running_digest_end"]["value"];
    let (cp, _) = cp2(&w);
    let (dh, _) = v50_parts(&w, &cp, v);
    let pe = dh.end_er.period;
    // refused below the floor, which stays; a signed digest or heartbeat raises it to its period
    let mut floor = pe + 1;
    assert_eq!(dh.clone().sign(&w.tk1, &mut floor).err(), Some(Error::Period));
    assert_eq!(floor, pe + 1);
    let mut floor = pe - 3;
    assert_eq!(dh.clone().sign(&w.tk1, &mut floor).unwrap(), dh);
    assert_eq!(floor, pe);
    assert_eq!(dh.clone().sign(&w.tk1, &mut floor).unwrap(), dh);
    let er = |p| Er {
        epoch: w.e(6).id(),
        period: p,
    };
    let hb = |p, floor: &mut u32| {
        Heartbeat::sign(
            &w.tk1,
            w.cid,
            head_of(&cp),
            er(p),
            u64::from(p) * P,
            [0; 16],
            floor,
        )
    };
    assert_eq!(hb(pe - 1, &mut floor).err(), Some(Error::Period));
    assert_eq!(floor, pe);
    hb(pe + 2, &mut floor).unwrap().verify(&w.tk1.public()).unwrap();
    assert_eq!(floor, pe + 2);
    // one floor across digests and heartbeats: the digest at pe is now below it
    assert_eq!(dh.clone().sign(&w.tk1, &mut floor).err(), Some(Error::Period));
}

/// the clock hold of 5.6 for digests and heartbeats: held while the later of its time and P x its period is
/// more than D = 3 h after the clock; the same rows as the relay checker's TestClockHoldDigestHeartbeat
#[test]
fn clock_hold_digests_and_heartbeats() {
    let w = world();
    let x = dv();
    let v = &x["V50_running_digest_end"]["value"];
    let (cp, _) = cp2(&w);
    let (dh, _) = v50_parts(&w, &cp, v);
    let g = &w.genesis;
    let t = dh.end_time;
    const D3: u64 = 3 * 3600;
    // (time, period shift, now, held)
    let rows: [(u64, u32, u64, bool); 6] = [
        (t, 0, t - D3, false),
        (t, 0, t - D3 - 1, true),
        // a period ahead of the time counts: 4 periods = 1 h
        (t, 4, t - D3, true),
        (t, 4, t + 3600 - D3, false),
        // a time ahead of the period counts as it is
        (t + 600, 0, t + 600 - D3 - 1, true),
        (t + 600, 0, t + 600 - D3, false),
    ];
    let er = |shift: u32| Er {
        epoch: w.e(6).id(),
        period: dh.end_er.period + shift,
    };
    for (i, &(time, shift, now, held)) in rows.iter().enumerate() {
        let mut d = dh.clone();
        d.end_time = time;
        d.end_er = er(shift);
        assert_eq!(d.held(g, now), held, "digest row {i}");
        let hb = Heartbeat::sign(&w.tk1, w.cid, head_of(&cp), er(shift), time, [0; 16], &mut 0).unwrap();
        assert_eq!(hb.held(g, now), held, "heartbeat row {i}");
        assert_eq!(hb.replaces(None, g, now), !held, "heartbeat row {i}");
        assert_eq!(d.replaces(None, g, now), Ok(!held), "digest row {i}");
    }
    // newer only: a later end time replaces, an equal or earlier one does not
    let now = t;
    let mut later = dh.clone();
    later.end_time = t + 3600;
    later.end_er.period += 4;
    assert_eq!(later.replaces(Some(&dh), g, now), Ok(true));
    assert_eq!(dh.replaces(Some(&later), g, now), Ok(false));
    assert_eq!(dh.replaces(Some(&dh), g, now), Ok(false));
    // a daily digest is not judged here
    let mut daily = dh.clone();
    daily.dtype = 1;
    assert_eq!(daily.replaces(None, g, now), Err(Error::Value));
    assert_eq!(dh.replaces(Some(&daily), g, now), Err(Error::Value));
    let hb = |time| Heartbeat::sign(&w.tk1, w.cid, head_of(&cp), er(0), time, [0; 16], &mut 0).unwrap();
    assert!(hb(t).replaces(Some(&hb(t - 60)), g, now));
    assert!(!hb(t - 60).replaces(Some(&hb(t)), g, now));
    assert!(!hb(t).replaces(Some(&hb(t)), g, now));
    // history on: the time alone
    let mut on = *g;
    on.history_on = true;
    on.period = 0;
    let mut d = dh.clone();
    d.end_er.period = u32::MAX;
    assert!(!d.held(&on, t - D3));
}

fn ban(k: &Keypair, cid: [u8; 32], made_at: Head, heads: &[[u8; 32]], id: u8, time: u64) -> Request {
    let mut hs = heads.to_vec();
    hs.sort();
    Request::sign(
        k,
        cid,
        made_at,
        time,
        seq(id),
        Action::Ban {
            delete_all: false,
            heads: hs,
        },
    )
}

fn lift(k: &Keypair, cid: [u8; 32], made_at: Head, heads: &[[u8; 32]], id: u8, time: u64) -> Request {
    let mut hs = heads.to_vec();
    hs.sort();
    Request::sign(k, cid, made_at, time, seq(id), Action::LiftBan { heads: hs })
}

fn line(a: u8) -> [u8; 32] {
    Keypair::from_seed(&seq(a)).public()
}

/// V51: a ban and its lift 30 s later, inside the ban window: the rekey 60 s after the ban still removes leaf
/// 65, and the checkpoint of day 20778 has an empty ban set and the line's key in the removed set
#[test]
fn v51_lift_in_ban_window() {
    let mut w = world();
    let x = dv();
    let v = &x["V51_lift_in_ban_window"]["value"];
    let k = keys(&V::new());
    let adm = &k.adm[0];
    let l65 = line(0x65);
    assert_eq!(
        l65.to_vec(),
        hx(&v["line head and live key of leaf 65 (fixed input, no rollover)"])
    );
    let (cp, _) = cp2(&w);
    let e3 = w.e(6).id();
    let t_ban = (D + 2) * DAY + 4 * 3600;
    let (t_lift, t_rk) = (t_ban + 30, t_ban + 60);
    let r_ban = ban(adm, w.cid, head_of(&cp), &[l65], 0x41, t_ban - 5);
    assert_eq!(r_ban.encode(), hx(&v["ban request"]));
    let pt = request::encode_requests(core::slice::from_ref(&r_ban));
    let rq_ban = sealed(
        &w,
        types::REQUESTS,
        7,
        cp.id(),
        t_ban,
        e3,
        w.root_e3(per(t_ban)),
        0x38,
        &pt,
    );
    let r_lift = lift(adm, w.cid, head_of(&rq_ban), &[l65], 0x42, t_lift - 5);
    assert_eq!(r_lift.encode(), hx(&v["lift request"]));
    let pt = request::encode_requests(core::slice::from_ref(&r_lift));
    let rq_lift = sealed(
        &w,
        types::REQUESTS,
        8,
        rq_ban.id(),
        t_lift,
        e3,
        w.root_e3(per(t_lift)),
        0x39,
        &pt,
    );

    // the ban and the lift, then the rekey takes every line a ban named
    let mut bans = Bans::default();
    bans.apply(&r_ban.action).unwrap();
    bans.apply(&r_lift.action).unwrap();
    assert!(!bans.is_banned(&l65));
    assert_eq!(bans.named(), vec![l65]);
    let leaf_of = |h: &[u8; 32]| (*h == l65).then_some(65u32).unwrap();
    let gone: Vec<u32> = bans.rekeyed().iter().map(leaf_of).collect();
    assert_eq!(
        gone.iter().map(|&j| j as u64).collect::<Vec<_>>(),
        vec![v["rekey removes leaves"][0].as_u64().unwrap()]
    );
    assert!(bans.named().is_empty());
    let nodes = w.tree.remove_nodes(&gone).unwrap();
    let input = RekeyInput {
        salt: salt(&v["rekey salt (caller)"]),
        prev: rq_lift.id(),
        period: per(t_rk),
        back: None,
    };
    let r4 = w
        .tree
        .remove(&gone, &draws("ban 65", nodes.len()), &input)
        .unwrap();
    assert_eq!(r4.root.to_vec(), hx(&v["rekey root"]));
    assert_eq!(r4.parts_root.to_vec(), hx(&v["rekey parts root"]));
    assert!(!w.tree.is_member(65));
    let rk = entry::build(
        prefix(types::REKEY, w.cid, 9, rq_lift.id(), t_rk, e3, w.tk1.kid()),
        r4.header(4, RA_PUB).encode(),
        &w.tk1,
        Trailer::default(),
    );
    let t_cp = (D + 3) * DAY;
    let root_e4 = *tick_n(&w.cid, &r4.root, per(t_cp) - r4.period).unwrap();
    let role = role_item(&w);
    let removed = [l65];
    let ban_items = bans.items();
    let ban_refs: Vec<&[u8]> = ban_items.iter().map(|b| b.as_slice()).collect();
    let cp3 = Checkpoint {
        previous: cp.id(),
        roles_root: set_root(SetKind::Roles, &[&role]),
        settings_hash: set_root(SetKind::Settings, &[]),
        ban_root: set_root(SetKind::Bans, &ban_refs),
        removed_root: set_root(SetKind::Removed, &[&removed[0]]),
        timeout_root: set_root(SetKind::Timeouts, &[]),
        depth: 8,
        complete: true,
        delta: Default::default(),
    };
    assert_eq!(bans.root(), cp3.ban_root);
    assert_eq!(cp3.ban_root.to_vec(), hx(&v["ban set root"]));
    assert_eq!(cp3.removed_root.to_vec(), hx(&v["removed set root"]));
    let cp3_pt = cp3.encode().unwrap();
    assert_eq!(cp3_pt, hx(&v["checkpoint plaintext"]));
    let cpe3 = sealed(
        &w,
        types::CHECKPOINT,
        10,
        rk.id(),
        t_cp,
        rk.id(),
        root_e4,
        0x3B,
        &cp3_pt,
    );
    let es = v["entries (ban, lift, rekey, checkpoint)"].as_array().unwrap();
    for (e, (want, name)) in
        [&rq_ban, &rq_lift, &rk, &cpe3]
            .iter()
            .zip(es.iter().zip(["ban", "lift", "rekey", "checkpoint"]))
    {
        check_entry(e, want, name);
    }
    // the whole chain resolves to the checkpoint
    let mut st = Store::new(w.cid);
    for e in w.entries.iter().chain([&cp, &rq_ban, &rq_lift, &rk, &cpe3]) {
        st.insert(&e.encode()).unwrap();
    }
    let s = resolve(&st, t_cp + 3600).unwrap();
    assert_eq!(s.head.id, cpe3.id());

    // the same state from ban, rekey, lift, and from both restated in one entry
    let mut after = Bans::default();
    after.apply(&r_ban.action).unwrap();
    let named = after.rekeyed();
    after.apply(&r_lift.action).unwrap();
    assert_eq!((after.items(), named), (bans.items(), vec![l65]));
    let order = restate_order(&[vec![(Pos::new(0, 1, 7), vec![r_ban.clone(), r_lift.clone()])]]);
    assert_eq!(order.iter().map(|r| r.index).collect::<Vec<_>>(), vec![0, 1]);
    let mut one = Bans::default();
    one.apply(&r_ban.action).unwrap();
    one.apply(&r_lift.action).unwrap();
    assert_eq!((one.items(), one.named()), (bans.items(), vec![l65]));
}

/// V52: restated bans and lifts checked against the ban set at the base, in the order of FK-5
#[test]
fn v52_restated_bans_and_lifts() {
    let w = world();
    let x = dv();
    let v = &x["V52_restated_bans_and_lifts"]["value"];
    let k = keys(&V::new());
    let adm = &k.adm[0];
    let (cp, _) = cp2(&w);
    let made = head_of(&cp);
    let names = [("L1", 0x71u8), ("L2", 0x72), ("L3", 0x73), ("X", 0x78)];
    for (n, a) in names {
        assert_eq!(line(a).to_vec(), hx(&v["line heads (fixed inputs)"][n]), "{n}");
    }
    let (l1, l2, l3, lx) = (line(0x71), line(0x72), line(0x73), line(0x78));
    let t = (D + 2) * DAY + 5 * 3600;
    let set = Request::sign(
        adm,
        w.cid,
        made,
        t,
        seq(0x50),
        Action::Setting {
            field: 1,
            value: b"name".to_vec(),
        },
    );
    let rm = Request::sign(
        adm,
        w.cid,
        made,
        t + 1,
        seq(0x51),
        Action::Remove { keys: vec![lx] },
    );
    let ban_l1_a = ban(adm, w.cid, made, &[l1], 0x52, t + 2);
    let lift_l1 = lift(adm, w.cid, made, &[l1], 0x53, t + 3);
    let ban_l1_b = ban(adm, w.cid, made, &[l1], 0x54, t + 4);
    let ban_l2 = ban(adm, w.cid, made, &[l2], 0x55, t + 5);
    let lift_l2 = lift(adm, w.cid, made, &[l2], 0x56, t + 6);
    let lift_l3_a = lift(adm, w.cid, made, &[l3], 0x57, t + 7);
    let ban_l3 = ban(adm, w.cid, made, &[l3], 0x58, t + 8);
    let lift_l3_b = lift(adm, w.cid, made, &[l3], 0x59, t + 9);
    let ban_l1_c = ban(adm, w.cid, made, &[l1], 0x5a, t + 10);
    let ban_l2_c = ban(adm, w.cid, made, &[l2], 0x5b, t + 11);
    let lift_l1_c = lift(adm, w.cid, made, &[l1], 0x5c, t + 12);
    let ban_l3_c = ban(adm, w.cid, made, &[l3], 0x5d, t + 13);
    let lift_l2_c = lift(adm, w.cid, made, &[l2], 0x5e, t + 14);
    let p = |s| Pos::new(0, 1, s);
    type Branch = Vec<(Pos, Vec<Request>)>;
    type Case<'a> = (&'a str, Vec<[u8; 32]>, Vec<(&'a str, Branch)>);
    let cases: [Case; 4] = [
        (
            "one branch: setting and ban L1, lift L1, ban L1 and a removal",
            vec![],
            vec![(
                "A",
                vec![
                    (p(7), vec![set.clone(), ban_l1_a.clone()]),
                    (p(8), vec![lift_l1.clone()]),
                    (p(9), vec![ban_l1_b.clone(), rm.clone()]),
                ],
            )],
        ),
        (
            "two branches at (0, 1, 7): A bans L2, B lifts L2, L2 not banned at the base",
            vec![],
            vec![
                ("A", vec![(p(7), vec![ban_l2.clone()])]),
                ("B", vec![(p(7), vec![lift_l2.clone()])]),
            ],
        ),
        (
            "L3 banned at the base: A lifts L3 at (0, 1, 7) and bans it at (0, 1, 8), B lifts L3 at (0, 1, 8)",
            vec![l3],
            vec![
                (
                    "A",
                    vec![(p(7), vec![lift_l3_a.clone()]), (p(8), vec![ban_l3.clone()])],
                ),
                ("B", vec![(p(8), vec![lift_l3_b.clone()])]),
            ],
        ),
        (
            "two branches at (0, 1, 7): A bans L1 and L2 and lifts L1, B bans L3 and lifts L2, nothing banned at the base",
            vec![],
            vec![
                ("A", vec![(p(7), vec![ban_l1_c, ban_l2_c, lift_l1_c])]),
                ("B", vec![(p(7), vec![ban_l3_c, lift_l2_c])]),
            ],
        ),
    ];
    for (name, base, branches) in cases {
        let c = &v["cases"][name];
        // every request byte for byte
        for (b, ents) in &branches {
            let want = c["branches"][*b].as_array().unwrap();
            assert_eq!(ents.len(), want.len(), "{name}");
            for ((pos, reqs), wp) in ents.iter().zip(want) {
                let wpos: Vec<u64> = wp["position"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n.as_u64().unwrap())
                    .collect();
                assert_eq!(
                    wpos,
                    vec![u64::from(pos.rotations), u64::from(pos.term), pos.seq],
                    "{name}"
                );
                let wr: Vec<Vec<u8>> = wp["requests"].as_array().unwrap().iter().map(hx).collect();
                assert_eq!(reqs.iter().map(|r| r.encode()).collect::<Vec<_>>(), wr, "{name}");
                for r in &wr {
                    Request::parse(r).unwrap().verify(&adm.public()).unwrap();
                }
            }
        }
        let br: Vec<Branch> = branches.iter().map(|(_, b)| b.clone()).collect();
        let items: Vec<([u8; 32], u8)> = base.iter().map(|h| (*h, 1)).collect();
        let mut bans = Bans::new(&items).unwrap();
        let at_base: Vec<Vec<u8>> = c["ban set at the base"]
            .as_array()
            .unwrap()
            .iter()
            .map(hx)
            .collect();
        assert_eq!(
            bans.items().iter().map(|i| i.to_vec()).collect::<Vec<_>>(),
            at_base,
            "{name}"
        );
        let order = restate_order(&br);
        let want = c["restated order"].as_array().unwrap();
        assert_eq!(order.len(), want.len(), "{name}");
        for (o, wo) in order.iter().zip(want) {
            let r = &br[o.branch].iter().find(|(pos, _)| *pos == o.pos).unwrap().1[o.index];
            assert_eq!(wo["branch"].as_str(), Some(branches[o.branch].0), "{name}");
            assert_eq!(wo["position"][2].as_u64(), Some(o.pos.seq), "{name}");
            assert_eq!(r.id.to_vec(), hx(&wo["request id"]), "{name}");
            let action = match r.action {
                Action::Ban { .. } => "ban",
                Action::LiftBan { .. } => "lift",
                Action::Remove { .. } => "remove",
                Action::Setting { .. } => "setting",
                _ => "other",
            };
            assert_eq!(wo["action"].as_str(), Some(action), "{name}");
            let verdict = match bans.apply(&r.action) {
                Ok(()) => "applied",
                Err(Error::Value) => "refused, admin told",
                Err(e) => panic!("{name}: {e:?}"),
            };
            assert_eq!(wo["verdict"].as_str(), Some(verdict), "{name}");
        }
        let after: Vec<Vec<u8>> = c["ban set after"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(
            bans.items().iter().map(|i| i.to_vec()).collect::<Vec<_>>(),
            after,
            "{name}"
        );
        assert_eq!(bans.root().to_vec(), hx(&c["ban set root after"]), "{name}");
        let named: Vec<Vec<u8>> = c["lines whose leaves are removed (named by an applied ban)"]
            .as_array()
            .unwrap()
            .iter()
            .map(hx)
            .collect();
        assert_eq!(
            bans.named().iter().map(|h| h.to_vec()).collect::<Vec<_>>(),
            named,
            "{name}"
        );
    }
}

/// a lift of a frozen line is refused as is one of a line not banned; a ban leaves a frozen line frozen
#[test]
fn bans_frozen_and_repeats() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let mut s = Bans::new(&[(a, 2)]).unwrap();
    assert_eq!(s.apply(&Action::LiftBan { heads: vec![a] }), Err(Error::Value));
    s.apply(&Action::Ban {
        delete_all: true,
        heads: vec![a, b],
    })
    .unwrap();
    assert_eq!(s.items().iter().map(|i| i[32]).collect::<Vec<_>>(), vec![2, 1]);
    // one line of a lift not banned refuses the whole lift
    assert_eq!(s.apply(&Action::LiftBan { heads: vec![a, b] }), Err(Error::Value));
    assert!(s.is_banned(&b));
    assert_eq!(Bans::new(&[(a, 1), (a, 1)]).err(), Some(Error::Value));
    assert_eq!(Bans::new(&[(a, 0)]).err(), Some(Error::Value));
}

/// a branch keeps its own entry order at a position another branch also holds; only a lift of a line head
/// that more than one branch names there goes first, and no input is refused (Amendment 35)
#[test]
fn restate_ties_only_between_branches() {
    let k = keys(&V::new());
    let adm = &k.adm[0];
    let (cid, l) = ([7u8; 32], line(0x71));
    let made = Head {
        pos: Pos::new(0, 1, 6),
        id: [6; 32],
    };
    let b = ban(adm, cid, made, &[l], 0x60, 100);
    let f = lift(adm, cid, made, &[l], 0x61, 101);
    let set = Request::sign(
        adm,
        cid,
        made,
        102,
        seq(0x62),
        Action::Setting {
            field: 1,
            value: b"x".to_vec(),
        },
    );
    let p7 = Pos::new(0, 1, 7);
    // A = [ban L, lift L] beside B = [setting]: A's order, L ends unbanned and named
    let br = vec![
        vec![(p7, vec![b.clone(), f.clone()])],
        vec![(p7, vec![set.clone()])],
    ];
    let order = restate_order(&br);
    let at: Vec<(usize, usize)> = order.iter().map(|r| (r.branch, r.index)).collect();
    assert_eq!(at, vec![(0, 0), (0, 1), (1, 0)]);
    let mut bans = Bans::default();
    for r in &order {
        bans.apply(&br[r.branch][0].1[r.index].action).unwrap();
    }
    assert!(!bans.is_banned(&l));
    assert_eq!(bans.named(), vec![l]);
    // A = [ban L] beside B = [lift L]: the lift first, whichever branch comes first
    for br in [
        vec![vec![(p7, vec![b.clone()])], vec![(p7, vec![f.clone()])]],
        vec![vec![(p7, vec![f.clone()])], vec![(p7, vec![b.clone()])]],
    ] {
        let order = restate_order(&br);
        assert!(matches!(
            br[order[0].branch][0].1[order[0].index].action,
            Action::LiftBan { .. }
        ));
    }
    // A = [ban L, lift L] beside B = [lift L]: both lifts first, refused, and L ends banned
    let br = vec![
        vec![(p7, vec![b.clone(), f.clone()])],
        vec![(p7, vec![f.clone()])],
    ];
    let order = restate_order(&br);
    let at: Vec<(usize, usize)> = order.iter().map(|r| (r.branch, r.index)).collect();
    assert_eq!(at, vec![(0, 1), (1, 0), (0, 0)]);
    let mut bans = Bans::default();
    let verdicts: Vec<bool> = order
        .iter()
        .map(|r| bans.apply(&br[r.branch][0].1[r.index].action).is_ok())
        .collect();
    assert_eq!(verdicts, vec![false, false, true]);
    assert!(bans.is_banned(&l));
    // two bans in one entry beside another branch's ban, and one ban listed twice: entry order, no refusal
    let (l2, l3) = (line(0x72), line(0x73));
    let b2 = ban(adm, cid, made, &[l2], 0x63, 103);
    let b3 = ban(adm, cid, made, &[l3], 0x64, 104);
    let br = vec![
        vec![(p7, vec![b.clone(), b2.clone()])],
        vec![(p7, vec![b3.clone(), b3.clone()])],
    ];
    let at: Vec<(usize, usize)> = restate_order(&br).iter().map(|r| (r.branch, r.index)).collect();
    assert_eq!(at, vec![(0, 0), (0, 1), (1, 0), (1, 1)]);
    // a lift naming one shared and one unshared line moves as a whole; the unshared one alone does not
    let f23 = lift(adm, cid, made, &[l2, l3], 0x65, 105);
    let br = vec![
        vec![(p7, vec![b2.clone(), f23.clone()])],
        vec![(p7, vec![b3.clone()])],
    ];
    let at: Vec<(usize, usize)> = restate_order(&br).iter().map(|r| (r.branch, r.index)).collect();
    assert_eq!(at, vec![(0, 1), (0, 0), (1, 0)]);
    let f2 = lift(adm, cid, made, &[l2], 0x66, 106);
    let br = vec![
        vec![(p7, vec![b2.clone(), f2.clone()])],
        vec![(p7, vec![b3.clone()])],
    ];
    let at: Vec<(usize, usize)> = restate_order(&br).iter().map(|r| (r.branch, r.index)).collect();
    assert_eq!(at, vec![(0, 0), (0, 1), (1, 0)]);
}

/// the lines named since the last rekey survive a keeper restart only through with_named
#[test]
fn bans_named_across_a_restart() {
    let l = [3u8; 32];
    let mut s = Bans::default();
    s.apply(&Action::Ban {
        delete_all: false,
        heads: vec![l],
    })
    .unwrap();
    s.apply(&Action::LiftBan { heads: vec![l] }).unwrap();
    let items: Vec<([u8; 32], u8)> = s
        .items()
        .iter()
        .map(|i| (i[..32].try_into().unwrap(), i[32]))
        .collect();
    let back = Bans::with_named(&items, &s.named()).unwrap();
    assert_eq!(back, s);
    assert_eq!(back.clone().rekeyed(), vec![l]);
    // the set alone forgets the line, which the rekey would then keep in
    assert!(Bans::new(&items).unwrap().named().is_empty());
}

/// the app's store as the keeper sees it: every durable write, and a switch that makes the next write fail
#[derive(Default)]
struct Disk {
    floors: Vec<u32>,
    records: Vec<Vec<u8>>,
    broken: bool,
}

impl KeeperStore for Disk {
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

/// a digest or heartbeat comes back only after its raised floor is written; a failed write gives no
/// signature and keeps the old floor, and a restart from the stored floor refuses the lower period
#[test]
fn keeper_writes_the_floor_before_it_signs() {
    let w = world();
    let x = dv();
    let v = &x["V50_running_digest_end"]["value"];
    let (cp, _) = cp2(&w);
    let (dh, _) = v50_parts(&w, &cp, v);
    let pe = dh.end_er.period;
    let er = |p| Er {
        epoch: w.e(6).id(),
        period: p,
    };
    let mut k = Keeper::open(w.cid, pe - 3, &[], Disk::default()).unwrap();
    assert_eq!(k.sign_digest(dh.clone(), &w.tk1).unwrap(), dh);
    assert_eq!((k.floor(), k.store().floors.clone()), (pe, vec![pe]));
    // the same period again: nothing new to write
    k.sign_heartbeat(&w.tk1, head_of(&cp), er(pe), u64::from(pe) * P, [0; 16])
        .unwrap();
    assert_eq!(k.store().floors, vec![pe]);
    // the write fails: no heartbeat, the floor stays
    let mut disk = k.into_store();
    disk.broken = true;
    let mut k = Keeper::open(w.cid, pe, &[], disk).unwrap();
    let hb = k.sign_heartbeat(&w.tk1, head_of(&cp), er(pe + 2), u64::from(pe + 2) * P, [0; 16]);
    assert_eq!(hb.err(), Some(Error::NotHeld));
    assert_eq!(k.floor(), pe);
    let mut disk = k.into_store();
    disk.broken = false;
    let mut k = Keeper::open(w.cid, pe, &[], disk).unwrap();
    let hb = k.sign_heartbeat(&w.tk1, head_of(&cp), er(pe + 2), u64::from(pe + 2) * P, [0; 16]);
    hb.unwrap().verify(&w.tk1.public()).unwrap();
    let stored = *k.store().floors.last().unwrap();
    assert_eq!(stored, pe + 2);
    // a restart from what the store holds: the digest at pe is below it
    let mut k = Keeper::open(w.cid, stored, &[], Disk::default()).unwrap();
    assert_eq!(k.sign_digest(dh.clone(), &w.tk1).err(), Some(Error::Period));
    assert!(k.store().floors.is_empty());
    // another community's digest is refused before anything is signed
    let mut k = Keeper::open([9; 32], 0, &[], Disk::default()).unwrap();
    assert_eq!(k.sign_digest(dh, &w.tk1).err(), Some(Error::Cid));
}

/// the ban set and the named lines go to the store in one record before a ban, lift or rekey counts, and
/// a restart from the last record keeps a lifted line named
#[test]
fn keeper_writes_bans_and_named_in_one_record() {
    let cid = [7u8; 32];
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let ban = |h| Action::Ban {
        delete_all: false,
        heads: vec![h],
    };
    let mut k = Keeper::open(cid, 0, &[], Disk::default()).unwrap();
    k.apply(&ban(a)).unwrap();
    k.apply(&Action::LiftBan { heads: vec![a] }).unwrap();
    // a refused lift and a setting write nothing
    assert_eq!(k.apply(&Action::LiftBan { heads: vec![b] }), Err(Error::Value));
    k.apply(&Action::Setting {
        field: 1,
        value: b"x".to_vec(),
    })
    .unwrap();
    assert_eq!(k.store().records.len(), 2);
    let rec = k.store().records[1].clone();
    assert_eq!(rec, k.bans().to_bytes(&cid));
    let back = Bans::from_bytes(&cid, &rec).unwrap();
    assert!(!back.is_banned(&a));
    assert_eq!(back.named(), vec![a]);
    // a failed write: the ban does not count
    let mut disk = k.into_store();
    disk.broken = true;
    let mut k = Keeper::open(cid, 0, &rec, disk).unwrap();
    assert_eq!(k.apply(&ban(b)), Err(Error::NotHeld));
    assert!(!k.bans().is_banned(&b));
    assert_eq!(k.rekeyed(&[a]).err(), Some(Error::NotHeld));
    assert_eq!(k.bans().named(), vec![a]);
    // the rekey: the record without the line is written before the lines still named come back
    let mut k = Keeper::open(cid, 0, &rec, Disk::default()).unwrap();
    assert_eq!(k.rekeyed(&[a]).unwrap(), Vec::<[u8; 32]>::new());
    assert!(
        Bans::from_bytes(&cid, &k.store().records[0])
            .unwrap()
            .named()
            .is_empty()
    );
    // a record of another community, type or version, out of order or cut short is refused
    let mut x = rec.clone();
    x[0] = 2;
    assert_eq!(Bans::from_bytes(&cid, &x).err(), Some(Error::Blob));
    assert_eq!(Bans::from_bytes(&[8; 32], &rec).err(), Some(Error::Blob));
    let mut x = rec.clone();
    x[33] = 3;
    assert_eq!(Bans::from_bytes(&cid, &x).err(), Some(Error::Blob));
    assert!(Bans::from_bytes(&cid, &rec[..rec.len() - 1]).is_err());
    let mut s = Bans::default();
    s.apply(&ban(a)).unwrap();
    s.apply(&ban(b)).unwrap();
    let mut x = s.to_bytes(&cid);
    let (i, j) = (38, 38 + 33);
    let first: Vec<u8> = x[i..j].to_vec();
    x.copy_within(j..j + 33, i);
    x[j..j + 33].copy_from_slice(&first);
    assert_eq!(Bans::from_bytes(&cid, &x).err(), Some(Error::Order));
    // an empty record and a huge count
    let empty = Bans::default().to_bytes(&cid);
    assert_eq!(Bans::from_bytes(&cid, &empty).unwrap(), Bans::default());
    let mut x = empty.clone();
    x[34..38].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(Bans::from_bytes(&cid, &x).err(), Some(Error::Cap));
}

/// X_W seals the cover and the missed list; a zero one is refused like a zero throwaway key
#[test]
fn zero_x_w_is_refused() {
    let w = world();
    let nodes = missed::cover(8, &[7]).unwrap();
    let (s, head) = ([1u8; 16], [2u8; 32]);
    let p = per((D + 1) * DAY);
    let cw = missed::cover_wraps(&w.tree, &nodes, p, &s, &w.cid, &head, &[0; 32], vec![[9; 32]]);
    assert_eq!(cw.err(), Some(Error::Value));
    let er = Er {
        epoch: [4; 32],
        period: p,
    };
    let win = Window {
        cid: &w.cid,
        start: &er,
        end: &er,
        end_head: &head,
        salt: &s,
    };
    assert_eq!(
        missed::list_bodies(&win, &[5; 32], &[0; 32], &[]).err(),
        Some(Error::Value)
    );
    missed::list_bodies(&win, &[5; 32], &[3; 32], &[]).unwrap();
}

/// the loop picks the slots the V22 (a) and V50 digests were built for, at the period they were signed at,
/// and that period passes the keeper's floor
#[test]
fn the_loop_picks_the_vector_slots() {
    let x = dv();
    let hdr = |n: &str| DigestHeader::parse(&hx(&x[n]["value"]["digest"]["header"])).unwrap();
    for d in [hdr("V22a_daily_digest"), hdr("V50_running_digest_end")] {
        let now = d.end_time.max(P * u64::from(d.end_er.period));
        let t = Tick {
            now,
            p: P as u16,
            in_force: true,
            own_head: true,
            since: d.start_time - DAY,
            members: 9,
            ..Tick::default()
        };
        let due = keeper::plan(d.end_er.period, false, &t);
        assert!(!due.wait);
        assert_eq!(due.period, d.end_er.period);
        if d.dtype == 1 {
            assert_eq!(due.daily, Some(d.start_time));
            assert_eq!(d.end_time, d.start_time + DAY);
        } else {
            assert_eq!(due.running, Some(d.end_time));
            assert_eq!(due.list, d.list);
        }
        let mut k = Keeper::open(d.cid, d.end_er.period, &[], Disk::default()).unwrap();
        k.reserve(due.period).unwrap();
        assert!(k.store().floors.is_empty());
    }
}

// ---- catch-up: the keeper's window builds V22a and V50 byte for byte; members catch up through it

use kryfo_ktk::checkpoint::State;
use kryfo_ktk::tree::{History, KeeperTree, MemberPath, Mode};
use kryfo_ktk::window::{self, DigestIn, Window as DayWindow};
use kryfo_ktk::wrap::{self, Wrap};

fn wraps_of(bodies: &[Body], ptype: u8) -> Vec<Wrap> {
    bodies
        .iter()
        .filter(|b| b.ptype == ptype)
        .flat_map(|b| wrap::parse_items(&b.items, 18).unwrap())
        .collect()
}

fn list_items(bodies: &[Body]) -> Vec<&[u8]> {
    bodies
        .iter()
        .filter(|b| b.ptype == part::TYPE_MISSED)
        .map(|b| b.items.as_slice())
        .collect()
}

/// the window of day 20775 as the keeper keeps it: opened at E1 at 00:00, then the removal and the join
fn day_window(w: &World) -> DayWindow {
    let mut win = DayWindow::open(&w.tree_cp, w.e(2).id(), per(D * DAY)).unwrap();
    win.rekeyed(&w.rekeys[1].0, w.e(5).id(), &[]).unwrap();
    win.rekeyed(&w.rekeys[2].0, w.e(6).id(), &[7]).unwrap();
    win
}

#[test]
fn v22a_and_v50_from_the_window() {
    let w = world();
    let x = dv();
    let v = &x["V22a_daily_digest"]["value"];
    let (cp, _) = cp2(&w);
    let win = day_window(&w);
    assert_eq!(
        win.fresh(),
        w.fresh,
        "the rekeys record what they made fresh (amendment 26)"
    );
    assert_eq!(win.joined(), vec![7]);
    assert_eq!(win.seats(&w.tree).unwrap(), 1);
    let end_t = (D + 1) * DAY;
    let pe = per(end_t);
    let x_w = a32(&v["X_W"]);
    let r3 = &w.rekeys[2].0;
    let input = |with: bool, tw: Vec<[u8; 32]>| DigestIn {
        dtype: 1,
        end_time: end_t,
        end_head: head_of(&cp),
        build_period: pe,
        salt: salt(&v["salt S"]),
        read_auth_seed: &r3.read_auth_seed,
        checkpoint: cp.id(),
        x_w: with.then_some(&x_w),
        throwaway: Zeroizing::new(tw),
    };
    let throwaway = h(&[b"days vectors throwaway key, leaf 6"]);
    let b = win
        .build(&w.tree, input(true, vec![throwaway]), |b| {
            DigestHeader::build(b, &w.tk1, &mut (pe - 1))
        })
        .unwrap();
    let d = &v["digest"];
    assert_eq!(b.header.encode(), hx(&d["header"]));
    assert_eq!(b.header.id(), a32(&d["digest id"]));
    let parts = part::build_all(
        &w.cid,
        &b.header.id(),
        end_t,
        &b.bodies,
        &b.header.encode(),
        &w.tk1,
    )
    .unwrap();
    check_parts(&parts, d, "V22a from the window");
    // a daily digest carries the list: no X_W, a missing or extra throwaway key is refused
    let sign = |b: &Build| DigestHeader::build(b, &w.tk1, &mut 0);
    assert_eq!(
        win.build(&w.tree, input(false, vec![]), sign).err(),
        Some(Error::Value)
    );
    assert_eq!(
        win.build(&w.tree, input(true, vec![]), sign).err(),
        Some(Error::Value)
    );

    // members present all day: catch up, X_W from the cover, the list with R(start ER)
    let h0 = &b.header;
    let (dw, cw) = (
        wraps_of(&b.bodies, part::TYPE_DAILY),
        wraps_of(&b.bodies, part::TYPE_COVER),
    );
    let ps = per(D * DAY);
    let entries: Vec<ListEntry> = [1usize, 2]
        .iter()
        .map(|&i| ListEntry {
            epoch: w.rekeys[i].1.id(),
            period: w.rekeys[i].0.period,
            root: w.rekeys[i].0.root.clone(),
        })
        .collect();
    for j in [0u32, 5, 65, 202, 255] {
        let m = MemberPath::from_join(
            w.cid,
            History::Off,
            8,
            j,
            ps,
            &w.tree_cp.path_keys(j, ps).unwrap(),
        )
        .unwrap();
        let after = window::catch_up(&m, h0, &dw).unwrap();
        assert_eq!(*after.root(), *w.tree.key_at(1, pe).unwrap(), "leaf {j}");
        assert_eq!(after.period(), pe);
        let xw = window::present_key(&after, h0, &cw).unwrap();
        assert_eq!(*xw, x_w);
        let sr = window::start_root(&m, h0).unwrap();
        assert_eq!(*sr, w.root_e1(ps));
        assert_eq!(
            window::open_missed(h0, &sr, &xw, &list_items(&b.bodies)).unwrap(),
            entries
        );
        // a path ticked past the start period cannot give R(start ER)
        assert_eq!(
            window::start_root(&m.advance(ps + 1).unwrap(), h0).err(),
            Some(Error::Period)
        );
    }
    // removed in the window: nothing to open
    for j in [64u32, 200] {
        let m = MemberPath::from_join(
            w.cid,
            History::Off,
            8,
            j,
            ps,
            &w.tree_cp.path_keys(j, ps).unwrap(),
        )
        .unwrap();
        assert_eq!(
            window::catch_up(&m, h0, &dw).err(),
            Some(Error::NotHeld),
            "leaf {j}"
        );
    }
    // the joiner reaches the end keys from its own path but has no cover node: it replays
    let j7 = MemberPath::from_join(
        w.cid,
        History::Off,
        8,
        7,
        r3.period,
        &w.tree.path_keys(7, r3.period).unwrap(),
    )
    .unwrap();
    let after7 = window::catch_up(&j7, h0, &dw).unwrap();
    assert_eq!(window::present_key(&after7, h0, &cw).err(), Some(Error::NotHeld));

    // V50: the next window starts at V22a's end; the daily of day 20776 (no entry, no new checkpoint) and the
    // running digest at 03:00 of day 20777
    let next = b.next.unwrap();
    assert_eq!(*next.start(), h0.end_er);
    assert!(next.fresh().is_empty() && next.joined().is_empty() && next.list_len() == 0);
    let t2 = (D + 2) * DAY;
    let xw2 = [0x55; 32];
    let b2 = next
        .build(
            &w.tree,
            DigestIn {
                dtype: 1,
                end_time: t2,
                end_head: head_of(&cp),
                build_period: per(t2),
                salt: [0x66; 16],
                read_auth_seed: &r3.read_auth_seed,
                checkpoint: cp.id(),
                x_w: Some(&xw2),
                throwaway: Zeroizing::new(vec![]),
            },
            sign,
        )
        .unwrap();
    assert_eq!(b2.header.list_len, 0);
    let v50 = &x["V50_running_digest_end"]["value"];
    let third = b2.next.unwrap();
    let end3 = t2 + 3 * 3600;
    assert!(third.carries_list(2, end3) && !third.carries_list(2, end3 + 3600));
    let b3 = third
        .build(
            &w.tree,
            DigestIn {
                dtype: 2,
                end_time: end3,
                end_head: head_of(&cp),
                build_period: per(end3),
                salt: salt(&v50["salt S"]),
                read_auth_seed: &r3.read_auth_seed,
                checkpoint: cp.id(),
                x_w: Some(&a32(&v50["X_W"])),
                throwaway: Zeroizing::new(vec![]),
            },
            sign,
        )
        .unwrap();
    assert!(b3.next.is_none(), "a running digest leaves the window open");
    let d50 = &v50["digest"];
    assert_eq!(b3.header.encode(), hx(&d50["header"]));
    let parts = part::build_all(
        &w.cid,
        &b3.header.id(),
        end3,
        &b3.bodies,
        &b3.header.encode(),
        &w.tk1,
    )
    .unwrap();
    check_parts(&parts, d50, "V50 from the window");
    // at 04:00 no list, no cover, no X_W
    let b4 = third
        .build(
            &w.tree,
            DigestIn {
                dtype: 2,
                end_time: end3 + 3600,
                end_head: head_of(&cp),
                build_period: per(end3 + 3600),
                salt: [0x67; 16],
                read_auth_seed: &r3.read_auth_seed,
                checkpoint: cp.id(),
                x_w: None,
                throwaway: Zeroizing::new(vec![]),
            },
            sign,
        )
        .unwrap();
    assert!(!b4.header.list && b4.bodies.len() == 1);
}

/// the window kept as bytes reads back the same, and a bent one is refused
#[test]
fn window_bytes_round_trip() {
    let w = world();
    let win = day_window(&w);
    let b = win.to_bytes();
    let back = DayWindow::from_bytes(History::Off, &b).unwrap();
    assert_eq!(back.to_bytes(), b);
    assert_eq!(back.fresh(), win.fresh());
    assert!(
        DayWindow::from_bytes(History::On, &b).is_err(),
        "history on has period 0 only"
    );
    let mut bad = b.to_vec();
    bad.push(0);
    assert!(DayWindow::from_bytes(History::Off, &bad).is_err());
    let mut bad = b.to_vec();
    bad[0] = 2;
    assert_eq!(DayWindow::from_bytes(History::Off, &bad).err(), Some(Error::Blob));
    // the fresh nodes out of order
    let at = 1 + 36 + 32 + 32 + 2 + 4;
    let mut bad = b.to_vec();
    bad[at..at + 8].copy_from_slice(&[0, 0, 0, 9, 0, 0, 0, 2]);
    assert_eq!(
        DayWindow::from_bytes(History::Off, &bad).err(),
        Some(Error::Value)
    );
}

/// a window across a removal, a grow and a join into the new half: the fresh nodes follow the renumbering,
/// a member of the old depth climbs to the new root through the digest, the joiner gets no list
#[test]
fn a_window_across_a_grow() {
    let cid = [0x42; 32];
    let p = 100u32;
    let inp = |salt: u8, prev: u8, period: u32| RekeyInput {
        salt: [salt; 16],
        prev: [prev; 32],
        period,
        back: None,
    };
    let (mut t, _) = KeeperTree::first_keying(
        cid,
        Mode::Private,
        History::Off,
        2,
        &[0, 1, 2],
        &draws("grow window first", 7),
        &inp(1, 1, p),
    )
    .unwrap();
    let paths: Vec<MemberPath> = [0u32, 1, 2]
        .iter()
        .map(|&j| MemberPath::from_join(cid, History::Off, 2, j, p, &t.path_keys(j, p).unwrap()).unwrap())
        .collect();
    let mut win = DayWindow::open(&t, [0xE0; 32], p).unwrap();
    let n = t.remove_nodes(&[2]).unwrap().len();
    let r1 = t
        .remove(&[2], &draws("grow window rm", n), &inp(2, 2, p + 1))
        .unwrap();
    assert_eq!(r1.fresh, vec![1, 3]);
    win.rekeyed(&r1, [0xE1; 32], &[]).unwrap();
    let r2 = t
        .grow(
            &draws("grow window grow", t.grow_fresh_count()),
            &inp(3, 3, p + 2),
        )
        .unwrap();
    assert_eq!(r2.fresh, vec![1, 3, 6, 7]);
    win.rekeyed(&r2, [0xE2; 32], &[]).unwrap();
    // 1 -> 2 and 3 -> 5 by the grow, then the grow's own
    assert_eq!(win.fresh(), vec![1, 2, 3, 5, 6, 7]);
    let n = t.path_nodes(&[], &[4]).unwrap().len();
    let r3 = t
        .path_rekey(
            &[],
            &[(4, [0x44; 32])],
            &draws("grow window join", n),
            &inp(4, 4, p + 3),
        )
        .unwrap();
    win.rekeyed(&r3, [0xE3; 32], &[4]).unwrap();
    assert_eq!(win.depth(), 3);
    assert_eq!(win.seats(&t).unwrap(), 1, "leaf 5 beside the joiner");
    let x_w = [0x77; 32];
    let pe = p + 4;
    let head = Head {
        pos: Pos::new(0, 1, 9),
        id: [0x99; 32],
    };
    let tk = Keypair::from_seed(&[0x31; 32]);
    let ra = [0x12; 32];
    let b = win
        .build(
            &t,
            DigestIn {
                dtype: 1,
                end_time: 2 * DAY,
                end_head: head,
                build_period: pe,
                salt: [0x21; 16],
                read_auth_seed: &ra,
                checkpoint: [0; 32],
                x_w: Some(&x_w),
                throwaway: Zeroizing::new(vec![[0x13; 32]]),
            },
            |b| DigestHeader::build(b, &tk, &mut 0),
        )
        .unwrap();
    let h0 = &b.header;
    assert_eq!((h0.depth, h0.list_len), (3, 3));
    let (dw, cw) = (
        wraps_of(&b.bodies, part::TYPE_DAILY),
        wraps_of(&b.bodies, part::TYPE_COVER),
    );
    for m in &paths[..2] {
        let after = window::catch_up(m, h0, &dw).unwrap();
        assert_eq!((after.depth(), after.leaf()), (3, m.leaf()));
        assert_eq!(*after.root(), *t.key_at(1, pe).unwrap());
        let xw = window::present_key(&after, h0, &cw).unwrap();
        let sr = window::start_root(m, h0).unwrap();
        let got = window::open_missed(h0, &sr, &xw, &list_items(&b.bodies)).unwrap();
        let epochs: Vec<Id> = got.iter().map(|e| e.epoch).collect();
        assert_eq!(epochs, vec![[0xE1; 32], [0xE2; 32], [0xE3; 32]]);
        assert_eq!(*got[2].root, *r3.root);
    }
    assert_eq!(window::catch_up(&paths[2], h0, &dw).err(), Some(Error::NotHeld));
    // a digest is never taken at a lower depth than the path's
    let deep = window::catch_up(&paths[0], h0, &dw).unwrap();
    let mut low = h0.clone();
    low.depth = 2;
    assert_eq!(window::catch_up(&deep, &low, &dw).err(), Some(Error::Value));
    // the join: end keys from its own leaf, no cover node on its path
    let j4 = MemberPath::from_join(cid, History::Off, 3, 4, p + 3, &t.path_keys(4, p + 3).unwrap()).unwrap();
    let after = window::catch_up(&j4, h0, &dw).unwrap();
    assert_eq!(window::present_key(&after, h0, &cw).err(), Some(Error::NotHeld));
    // a grow that is not one level up, or a rekey at another depth, is refused
    let mut w2 = DayWindow::open(&t, [0xE4; 32], pe).unwrap();
    assert_eq!(w2.rekeyed(&r1, [0xE5; 32], &[]).err(), Some(Error::Value));
}

/// a member that skipped the window's sealed entries takes the state from the checkpoints (9.3)
#[test]
fn checkpoint_state_catch_up() {
    let w = world();
    let c1 = Checkpoint::parse(&w.checkpoint).unwrap();
    let s1 = State::default().catch_up(&c1, D * DAY).unwrap();
    assert_eq!(s1.roles.len(), 1);
    let (_, pt2) = cp2(&w);
    let c2 = Checkpoint::parse(&pt2).unwrap();
    // an empty delta on the state of day 20775 gives the same roots
    assert_eq!(s1.catch_up(&c2, (D + 1) * DAY).unwrap(), s1);
    // from an empty state the roles root disagrees
    assert_eq!(
        State::default().catch_up(&c2, (D + 1) * DAY).err(),
        Some(Error::Value)
    );
    // an incomplete delta: replay
    let mut c3 = c2.clone();
    c3.complete = false;
    assert_eq!(s1.catch_up(&c3, (D + 1) * DAY).err(), Some(Error::NotHeld));
    // a role taken away, a setting unset, a lift, a timeout ended or run out
    let mut s = s1.clone();
    s.settings.insert(3, vec![1]);
    s.bans.insert(([7; 32], 1));
    s.bans.insert(([8; 32], 2));
    s.timeouts.insert([9; 32], 10);
    s.timeouts.insert([10; 32], 1_000);
    let key = *s.roles.keys().next().unwrap();
    let d = kryfo_ktk::checkpoint::Delta {
        roles: vec![kryfo_ktk::checkpoint::RoleItem {
            key,
            role: 0,
            card: [0; 32],
        }],
        settings: vec![kryfo_ktk::checkpoint::SettingItem {
            field: 3,
            value: vec![],
        }],
        bans: vec![
            kryfo_ktk::checkpoint::BanItem {
                line: [7; 32],
                kind: 0,
            },
            kryfo_ktk::checkpoint::BanItem {
                line: [8; 32],
                kind: 0,
            },
        ],
        timeouts: vec![kryfo_ktk::checkpoint::TimeoutItem { key: [9; 32], end: 0 }],
    };
    s.apply(&d, 1_000);
    assert!(s.roles.is_empty() && s.settings.is_empty() && s.timeouts.is_empty());
    assert_eq!(
        s.bans.iter().collect::<Vec<_>>(),
        vec![&([8; 32], 2)],
        "a lift leaves a frozen line"
    );
}

/// V51's checkpoint of day 20778 (a ban and its lift in one window, net no ban item) taken from the state of
/// day 20775's checkpoint by its delta: every root a member recomputes matches
#[test]
fn v51_checkpoint_from_the_state() {
    let w = world();
    let x = dv();
    let v = &x["V51_lift_in_ban_window"]["value"];
    let c = Checkpoint::parse(&hx(&v["checkpoint plaintext"])).unwrap();
    let time = v["entries (ban, lift, rekey, checkpoint)"][3]["time"]
        .as_u64()
        .unwrap();
    let s1 = State::default()
        .catch_up(&Checkpoint::parse(&w.checkpoint).unwrap(), D * DAY)
        .unwrap();
    let s = s1.catch_up(&c, time).unwrap();
    assert!(s.bans.is_empty());
    assert_eq!(c.ban_root, a32(&v["ban set root"]));
}

/// the keeper's checkpoint writer (checkpoint::write) gives the plaintexts of the parts chain (the first, every
/// item new), V22a (nothing changed since) and V51 (a ban lifted in its window: no ban item, the line's key
/// in the removed set) from the states alone
#[test]
fn checkpoints_come_from_the_state() {
    let w = world();
    let x = dv();
    let role = role_item(&w);
    let mut st = State::default();
    st.roles.insert(
        role[..32].try_into().unwrap(),
        (role[32], role[33..].try_into().unwrap()),
    );
    let none = set_root(SetKind::Removed, &[]);
    let (c, kept) = checkpoint::write([0; 32], &State::default(), &st, none, 8, D * DAY).unwrap();
    assert_eq!(c.encode().unwrap(), w.checkpoint);
    assert_eq!(kept, st);
    let (c2, _) = checkpoint::write(w.e(4).id(), &st, &st, none, 8, (D + 1) * DAY).unwrap();
    assert_eq!(
        c2.encode().unwrap(),
        hx(&x["V22a_daily_digest"]["value"]["checkpoint plaintext"])
    );
    let (cp, _) = cp2(&w);
    let l65 = line(0x65);
    let (c3, _) = checkpoint::write(
        cp.id(),
        &st,
        &st,
        set_root(SetKind::Removed, &[&l65]),
        8,
        (D + 3) * DAY,
    )
    .unwrap();
    assert_eq!(
        c3.encode().unwrap(),
        hx(&x["V51_lift_in_ban_window"]["value"]["checkpoint plaintext"])
    );
}

/// V62 to V64 (vectors/days/more.json, model/days/more.py): running digests at 06:00 of day 20777 from the
/// window that starts at (E3, 00:00), after the V51 rekey (E4): with E4 alone, with a grow after it, and with
/// a root-only rekey after it. Each list holds the window's rekeys; members present all day open it
#[test]
fn v62_v63_v64_running_digests_with_lists() {
    let w = world();
    let x = dv();
    let m = load("days/more.json");
    let v51 = &x["V51_lift_in_ban_window"]["value"];
    let (cp, _) = cp2(&w);
    let rk = Entry::parse(&hx(&v51["entries (ban, lift, rekey, checkpoint)"][2]["wire"])).unwrap();
    let e3 = w.e(6).id();
    let start = (D + 2) * DAY;
    let (ps, end) = (per(start), start + 6 * 3600);
    let (pe, t_x) = (per(end), start + 5 * 3600);
    // the tree after E4 and the window as the keeper holds it then
    let mut t = w.tree.clone();
    let n = t.remove_nodes(&[65]).unwrap().len();
    let r4 = t
        .remove(
            &[65],
            &draws("ban 65", n),
            &RekeyInput {
                salt: salt(&v51["rekey salt (caller)"]),
                prev: rk.header.prefix.prev,
                period: rk.header.prefix.period,
                back: None,
            },
        )
        .unwrap();
    assert_eq!(r4.root.to_vec(), hx(&v51["rekey root"]));
    let mut win = DayWindow::open(&w.tree, e3, ps).unwrap();
    win.rekeyed(&r4, rk.id(), &[]).unwrap();
    let input = |salt: u8, prev: Id| RekeyInput {
        salt: seq(salt),
        prev,
        period: per(t_x),
        back: None,
    };
    // the grow and the root-only rekey after E4, each with its entry
    let mut tg = t.clone();
    let r5g = tg
        .grow(&draws("grow", tg.grow_fresh_count()), &input(0x56, rk.id()))
        .unwrap();
    let mut tr = t.clone();
    let r5r = tr
        .root_rekey(&draws("root only", 1), &input(0x57, rk.id()))
        .unwrap();
    let rekey_entry = |r: &kryfo_ktk::tree::Rekey| {
        entry::build(
            prefix(types::REKEY, w.cid, 10, rk.id(), t_x, rk.id(), w.tk1.kid()),
            r.header(5, RA_PUB).encode(),
            &w.tk1,
            Trailer::default(),
        )
    };
    let (gk, rr) = (rekey_entry(&r5g), rekey_entry(&r5r));
    let vg = &m["V63_running_digest_across_a_grow"]["value"];
    let vr = &m["V64_running_digest_with_root_only_rekey"]["value"];
    assert_eq!(r5g.root.to_vec(), hx(&vg["grow"]["root"]));
    check_entry(&gk, &vg["grow"]["entry"], "grow");
    assert_eq!(r5r.root.to_vec(), hx(&vr["root-only rekey"]["root"]));
    assert_eq!(r5r.parts_root.to_vec(), hx(&vr["root-only rekey"]["parts root"]));
    check_entry(&rr, &vr["root-only rekey"]["entry"], "root-only rekey");
    let mut wg = win.clone();
    wg.rekeyed(&r5g, gk.id(), &[]).unwrap();
    let mut wr = win.clone();
    wr.rekeyed(&r5r, rr.id(), &[]).unwrap();
    let list = |rs: &[(&kryfo_ktk::tree::Rekey, Id)]| -> Vec<ListEntry> {
        rs.iter()
            .map(|(r, id)| ListEntry {
                epoch: *id,
                period: r.period,
                root: r.root.clone(),
            })
            .collect()
    };
    let cases = [
        (
            "V62_running_digest_with_list",
            &win,
            &t,
            &r4,
            &rk,
            list(&[(&r4, rk.id())]),
        ),
        (
            "V63_running_digest_across_a_grow",
            &wg,
            &tg,
            &r5g,
            &gk,
            list(&[(&r4, rk.id()), (&r5g, gk.id())]),
        ),
        (
            "V64_running_digest_with_root_only_rekey",
            &wr,
            &tr,
            &r5r,
            &rr,
            list(&[(&r4, rk.id()), (&r5r, rr.id())]),
        ),
    ];
    for (name, win, tree, last, head, entries) in cases {
        let v = &m[name]["value"];
        let want: Vec<u32> = v["nodes made fresh in the window, numbered at the end"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(win.fresh(), want, "{name}");
        assert!(win.carries_list(2, end));
        let x_w = a32(&v["X_W"]);
        let b = win
            .build(
                tree,
                DigestIn {
                    dtype: 2,
                    end_time: end,
                    end_head: head_of(head),
                    build_period: pe,
                    salt: salt(&v["salt S"]),
                    read_auth_seed: &last.read_auth_seed,
                    checkpoint: cp.id(),
                    x_w: Some(&x_w),
                    throwaway: Zeroizing::new(vec![]),
                },
                |b| DigestHeader::build(b, &w.tk1, &mut 0),
            )
            .unwrap();
        assert!(b.next.is_none());
        let d = &v["digest"];
        assert_eq!(b.header.encode(), hx(&d["header"]), "{name}");
        let parts =
            part::build_all(&w.cid, &b.header.id(), end, &b.bodies, &b.header.encode(), &w.tk1).unwrap();
        check_parts(&parts, d, name);
        let h0 = &b.header;
        assert_eq!(h0.list_len as usize, entries.len());
        assert_eq!(
            h0.open_extras(&tree.key_at(1, pe).unwrap()).unwrap().checkpoint,
            cp.id()
        );
        let (dw, cw) = (
            wraps_of(&b.bodies, part::TYPE_RUNNING),
            // the cover is node 1 alone, which wrap::parse_items (children only) does not take
            b.bodies
                .iter()
                .filter(|b| b.ptype == part::TYPE_COVER)
                .flat_map(|b| b.items.chunks_exact(52))
                .map(|c| Wrap {
                    child: u32::from_be_bytes(c[..4].try_into().unwrap()),
                    ct: c[4..].try_into().unwrap(),
                })
                .collect::<Vec<_>>(),
        );
        assert_eq!(cw.iter().map(|x| x.child).collect::<Vec<_>>(), vec![1]);
        // members present all day, from their keys at the window start
        for j in [0u32, 5, 7, 202, 255] {
            let mp = MemberPath::from_join(w.cid, History::Off, 8, j, ps, &w.tree.path_keys(j, ps).unwrap())
                .unwrap();
            let after = window::catch_up(&mp, h0, &dw).unwrap();
            assert_eq!(*after.root(), *tree.key_at(1, pe).unwrap(), "{name} leaf {j}");
            assert_eq!(after.depth(), tree.depth());
            let xw = window::present_key(&after, h0, &cw).unwrap();
            assert_eq!(*xw, x_w);
            let sr = window::start_root(&mp, h0).unwrap();
            assert_eq!(
                window::open_missed(h0, &sr, &xw, &list_items(&b.bodies)).unwrap(),
                entries,
                "{name} leaf {j}"
            );
        }
        // leaf 65, removed by E4: nothing
        let gone = MemberPath::from_join(w.cid, History::Off, 8, 65, ps, &w.tree.path_keys(65, ps).unwrap())
            .unwrap();
        assert_eq!(
            window::catch_up(&gone, h0, &dw).err(),
            Some(Error::NotHeld),
            "{name}"
        );
    }
}
