//! the chain of vectors/parts/parts.json rebuilt by the core: a history-off tree of depth 8 with its first
//! keying, a requests entry, the checkpoint of day 20775, the removal of leaves 64 and 200 and the join of
//! leaf 7. vectors/days/days.json goes on from it.
#![allow(dead_code)]

use super::fixture::keys;
use super::*;

use kryfo_ktk::checkpoint::{Checkpoint, Delta, RoleItem};
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer, types};
use kryfo_ktk::epoch::{EpochKeys, tick_n};
use kryfo_ktk::label::h;
use kryfo_ktk::owner::{self, Genesis};
use kryfo_ktk::part::Held;
use kryfo_ktk::rekey::RekeyHeader;
use kryfo_ktk::request::{self, Action, Request};
use kryfo_ktk::sets::{SetKind, set_root};
use kryfo_ktk::sig::{Keypair, PublicKey};
use kryfo_ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart};
use kryfo_ktk::tree::{History, KeeperTree, Mode, Rekey, RekeyInput};
use kryfo_ktk::types::{Er, Head, Id, Pos, Role};
use serde_json::Value;

pub const P: u64 = 900;
pub const DAY: u64 = 86_400;
pub const D: u64 = 20_775;
pub const MEMBERS: [u32; 7] = [0, 5, 64, 65, 200, 202, 255];
pub const RA_PUB: [u8; 32] = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = 0xAB + i as u8;
        i += 1;
    }
    a
};

pub fn per(t: u64) -> u32 {
    (t / P) as u32
}

pub fn draws(tag: &str, n: usize) -> Vec<[u8; 32]> {
    (0..n as u32)
        .map(|i| h(&[b"parts vectors ", tag.as_bytes(), &i.to_be_bytes()]))
        .collect()
}

pub fn pv() -> Value {
    let p = vectors_dir().join("parts/parts.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("parts.json")).expect("json")
}

pub fn salt(v: &Value) -> [u8; 16] {
    hx(v).try_into().unwrap()
}

/// the whole world rebuilt: entries, keeper tree and its three rekeys
pub struct World {
    pub cid: [u8; 32],
    pub tk1: Keypair,
    pub entries: Vec<Entry>,
    pub rekeys: Vec<(Rekey, Entry)>,
    pub tree: KeeperTree,
    pub grant: Request,
    pub checkpoint: Vec<u8>,
    /// the keeper tree as it stood at the checkpoint, 00:00 of day 20775
    pub tree_cp: KeeperTree,
    /// the nodes the remove and the join gave fresh keys, ascending
    pub fresh: Vec<u32>,
    pub genesis: Genesis,
}

impl Held for World {
    fn rekey(&self, id: &Id) -> Option<(RekeyHeader, PublicKey)> {
        let (_, e) = self.rekeys.iter().find(|(_, e)| e.id() == *id)?;
        Some((RekeyHeader::parse(&e.body).ok()?, self.tk1.public()))
    }
    fn term_key(&self, rotations: u16, term: u32, signer: &[u8; 8]) -> Option<PublicKey> {
        (rotations == 0 && term == 1 && *signer == self.tk1.kid()).then(|| self.tk1.public())
    }
}

impl World {
    pub fn r1(&self) -> &Rekey {
        &self.rekeys[0].0
    }
    /// R(E1, p): the first keying's root ticked to p
    pub fn root_e1(&self, p: u32) -> [u8; 32] {
        *tick_n(&self.cid, &self.r1().root, p - self.r1().period).unwrap()
    }
    /// R(E3, p): the join's root ticked to p
    pub fn root_e3(&self, p: u32) -> [u8; 32] {
        let r = &self.rekeys[2].0;
        *tick_n(&self.cid, &r.root, p - r.period).unwrap()
    }
    pub fn e(&self, i: usize) -> &Entry {
        &self.entries[i]
    }
    pub fn head(&self, i: usize) -> Head {
        Head {
            pos: self.e(i).header.prefix.pos,
            id: self.e(i).id(),
        }
    }
}

pub fn prefix(etype: u8, cid: [u8; 32], seq: u64, prev: Id, time: u64, epoch: Id, signer: [u8; 8]) -> Prefix {
    Prefix {
        etype,
        flags: 0,
        cid,
        pos: Pos::new(0, 1, seq),
        prev,
        time,
        epoch,
        period: per(time),
        signer,
    }
}

pub fn world() -> World {
    let v = V::new();
    let x = pv();
    let c = &x["chain"]["value"];
    let k = keys(&v);
    let salts: Vec<[u8; 16]> = c["caller salts"].as_array().unwrap().iter().map(salt).collect();
    let gbody = hx(&v.v3["V28_missed_epoch_list"]["value"]["history-off genesis body"]);
    let g = Genesis::parse(&gbody).unwrap();
    let cid = g.cid();
    assert_eq!(cid, a32(&c["cid (V28, history off)"]));
    let ge = owner::build_genesis(&g, &k.o0);
    let t1 = (D - 1) * DAY + 43_200;
    let sh = StartHeader {
        cid,
        rotations: 0,
        term: 1,
        base: ge.id(),
        time: t1,
        epoch: [0; 32],
        period: per(t1),
    };
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: k.adm[0].public(),
        term_key: k.tk1.public(),
        relay_write_key: a32(&c["relay write key"]),
        owner: Some(OwnerFields {
            pinned_rotation: ge.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![k.adm[1].public(), k.adm[2].public(), k.adm[3].public()],
        }),
    };
    let os = term::build_owner_start(&sh, &ts, &k.o0);
    let tk = k.tk1.kid();
    // first keying, kind 3
    let t_fk = t1 + 60;
    let n = 2 * 256 - 1;
    let input = RekeyInput {
        salt: salts[0],
        prev: os.id(),
        period: per(t_fk),
        back: None,
    };
    let (mut tree, r1) = KeeperTree::first_keying(
        cid,
        Mode::Private,
        History::Off,
        8,
        &MEMBERS,
        &draws("first keying", n),
        &input,
    )
    .unwrap();
    let fk = entry::build(
        prefix(types::REKEY, cid, 1, os.id(), t_fk, [0; 32], tk),
        r1.header(1, RA_PUB).encode(),
        &k.tk1,
        Trailer::default(),
    );
    let e1 = fk.id();
    let root_e1 = |p: u32| *tick_n(&cid, &r1.root, p - r1.period).unwrap();
    let lk = |p: u32| *EpochKeys::derive(&root_e1(p), &cid, &Er { epoch: e1, period: p }).log;
    // one owner grant in a requests entry
    let t_rq = t1 + 120;
    let card = h(&[b"admin channel card K"]);
    let grant = Request::sign(
        &k.o0,
        cid,
        Head {
            pos: fk.header.prefix.pos,
            id: e1,
        },
        t_rq - 30,
        seq(0x30),
        Action::Grant {
            target: k.adm[0].public(),
            role: Role::KeeperAdmin,
            card,
        },
    );
    let rq_pt = request::encode_requests(core::slice::from_ref(&grant));
    let p_rq = prefix(types::REQUESTS, cid, 2, e1, t_rq, e1, tk);
    let rq = entry::build_sealed(p_rq, &lk(per(t_rq)), &seq(0x31), &rq_pt, &k.tk1);
    // the checkpoint at 00:00 of day 20775: one role, every other set empty
    let mut role = k.adm[0].public().to_vec();
    role.push(5);
    role.extend_from_slice(&card);
    let cp = Checkpoint {
        previous: [0; 32],
        roles_root: set_root(SetKind::Roles, &[&role]),
        settings_hash: set_root(SetKind::Settings, &[]),
        ban_root: set_root(SetKind::Bans, &[]),
        removed_root: set_root(SetKind::Removed, &[]),
        timeout_root: set_root(SetKind::Timeouts, &[]),
        depth: 8,
        complete: true,
        delta: Delta {
            roles: vec![RoleItem {
                key: k.adm[0].public(),
                role: 5,
                card,
            }],
            ..Delta::default()
        },
    };
    let cp_pt = cp.encode().unwrap();
    let t_cp = D * DAY;
    let cpe = entry::build_sealed(
        prefix(types::CHECKPOINT, cid, 3, rq.id(), t_cp, e1, tk),
        &lk(per(t_cp)),
        &seq(0x32),
        &cp_pt,
        &k.tk1,
    );
    let tree_cp = tree.clone();
    // remove leaves 64 and 200 at 05:00, join leaf 7 at 06:00
    let t_rm = D * DAY + 5 * 3600;
    let nodes = tree.remove_nodes(&[64, 200]).unwrap();
    let mut fresh = nodes.clone();
    let input = RekeyInput {
        salt: salts[1],
        prev: cpe.id(),
        period: per(t_rm),
        back: None,
    };
    let r2 = tree
        .remove(&[64, 200], &draws("remove", nodes.len()), &input)
        .unwrap();
    let rm = entry::build(
        prefix(types::REKEY, cid, 4, cpe.id(), t_rm, e1, tk),
        r2.header(2, RA_PUB).encode(),
        &k.tk1,
        Trailer::default(),
    );
    let t_jn = D * DAY + 6 * 3600;
    let nodes = tree.path_nodes(&[], &[7]).unwrap();
    fresh.extend(&nodes);
    fresh.sort();
    fresh.dedup();
    let input = RekeyInput {
        salt: salts[2],
        prev: rm.id(),
        period: per(t_jn),
        back: None,
    };
    let draw = a32(&c["leaf 7 draw"]);
    let r3 = tree
        .path_rekey(&[], &[(7, draw)], &draws("join", nodes.len()), &input)
        .unwrap();
    let jn = entry::build(
        prefix(types::REKEY, cid, 5, rm.id(), t_jn, rm.id(), tk),
        r3.header(3, RA_PUB).encode(),
        &k.tk1,
        Trailer::default(),
    );
    World {
        cid,
        tk1: Keypair::from_seed(&a32(&v.v2["keys"]["value"]["term key 1 seed"])),
        entries: vec![ge, os, fk.clone(), rq, cpe, rm.clone(), jn.clone()],
        rekeys: vec![(r1, fk), (r2, rm), (r3, jn)],
        tree,
        grant,
        checkpoint: cp_pt,
        tree_cp,
        fresh,
        genesis: g,
    }
}
