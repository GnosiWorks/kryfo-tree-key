//! vectors/repair/repair.json, rebuilt by the core: the repair rekey (kind 2, FK-6) on a base tree and two voided
//! branches, history on (type 7 part, late joiner's walk) and off. made by model/repair/repair.py from the spec
//! text, so the core's repair meets a second implementation here.

mod common;
use common::*;

use kryfo_ktk::epoch::{self, EpochKeys, Key};
use kryfo_ktk::part;
use kryfo_ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, Rekey, RekeyInput, Voided};
use kryfo_ktk::types::Er;
use kryfo_ktk::wrap::RepairWrap;
use serde_json::Value;
use std::collections::BTreeMap;

fn keys_of(v: &Value) -> Vec<Key> {
    v.as_array().unwrap().iter().map(a32).collect()
}

fn leaves(v: &Value) -> Vec<u32> {
    serde_json::from_value(v.clone()).unwrap()
}

fn input<'a>(x: &Value, period: u32, back: Option<&'a (Key, Key)>) -> RekeyInput<'a> {
    RekeyInput {
        salt: hx(&x["caller salt"]).try_into().unwrap(),
        prev: a32(&x["prev"]),
        period,
        back: back.map(|(ck, hs)| Back { ck, hs }),
    }
}

fn repair_wrap(b: &[u8]) -> RepairWrap {
    RepairWrap {
        child: u32::from_be_bytes(b[..4].try_into().unwrap()),
        hint: b[4..8].try_into().unwrap(),
        ct: b[8..].try_into().unwrap(),
    }
}

/// the rekey fields every kind shares, against the reference
fn check_common(r: &Rekey, x: &Value, display: u32) {
    assert_eq!(r.kind as u64, x["kind"].as_u64().unwrap());
    assert_eq!(r.depth as u64, x["depth"].as_u64().unwrap());
    assert_eq!(r.salt.to_vec(), hx(&x["salt S"]));
    assert_eq!(r.root.to_vec(), hx(&x["root"]));
    assert_eq!(r.kcv.to_vec(), hx(&x["KCV"]));
    assert_eq!(r.read_auth_seed.to_vec(), hx(&x["read-auth seed"]));
    assert_eq!(r.history_secret.to_vec(), hx(&x["history secret"]));
    assert_eq!(
        r.history_link.map(|l| l.to_vec()).unwrap_or_default(),
        hx(&x["history link"])
    );
    assert_eq!(r.header(display, seq(0xAB)).encode(), hx(&x["body"]));
}

struct Line {
    cid: [u8; 32],
    mode: Mode,
    hist: History,
    depth: u8,
    keeper: Option<KeeperTree>,
    back: Option<(Key, Key)>,
    /// (epoch id, content key, history secret) of each rekey on this line
    epochs: Vec<([u8; 32], Key, Key)>,
}

impl Line {
    /// one step of the reference; the rekey it made, if any
    fn step(&mut self, s: &Value) -> Option<Rekey> {
        let op = s["op"].as_str().unwrap();
        let p = s["period"].as_u64().unwrap() as u32;
        let back = if self.hist == History::On { self.back } else { None };
        let r = match op {
            "rebuild" => {
                let x = &s["rekey"];
                let (k, r) = KeeperTree::first_keying(
                    self.cid,
                    self.mode,
                    self.hist,
                    self.depth,
                    &leaves(&s["leaves"]),
                    &keys_of(&s["fresh keys"]),
                    &input(x, p, back.as_ref()),
                )
                .unwrap();
                self.keeper = Some(k);
                r
            }
            "join" => {
                let k = self.keeper.as_mut().unwrap();
                let leaf = s["leaf"].as_u64().unwrap() as u32;
                assert!(!k.join_needs_rekey(leaf, p));
                let keys = k.join(leaf, &a32(&s["leaf key"]), p).unwrap();
                assert_eq!(&keys[..], &keys_of(&s["path keys"])[..]);
                return None;
            }
            "remove" | "join rekey" => {
                let k = self.keeper.as_mut().unwrap();
                let joins = leaves(&s["joins"]);
                let joined: Vec<(u32, Key)> = joins.iter().copied().zip(keys_of(&s["leaf keys"])).collect();
                let rm = leaves(&s["leaves"]);
                assert_eq!(k.path_nodes(&rm, &joins).unwrap(), leaves(&s["fresh nodes"]));
                k.path_rekey(
                    &rm,
                    &joined,
                    &keys_of(&s["fresh keys"]),
                    &input(&s["rekey"], p, back.as_ref()),
                )
                .unwrap()
            }
            _ => panic!("unknown op {op}"),
        };
        let x = &s["rekey"];
        check_common(&r, x, s["display epoch number"].as_u64().unwrap() as u32);
        let got: Vec<Vec<u8>> = r.wraps.iter().map(|w| w.encode().to_vec()).collect();
        let want: Vec<Vec<u8>> = x["wrap items"].as_array().unwrap().iter().map(hx).collect();
        assert_eq!(got, want);
        assert_eq!(r.parts_root.to_vec(), hx(&x["parts root"]));
        let eid = a32(&s["epoch id (fixed input)"]);
        let (ck, hs) = r.back_keys(&self.cid, eid);
        assert_eq!(ck.to_vec(), hx(&s["content key"]));
        if self.hist == History::On {
            self.back = Some((*ck, *hs));
        }
        self.epochs.push((eid, *ck, *hs));
        Some(r)
    }
}

fn run(sc: &Value) {
    let cid = a32(&sc["cid"]);
    let hist = if sc["history"].as_bool().unwrap() {
        History::On
    } else {
        History::Off
    };
    assert_eq!(sc["mode"].as_str().unwrap(), "public");
    let depth = sc["depth"].as_u64().unwrap() as u8;
    let mut line = Line {
        cid,
        mode: Mode::Public,
        hist,
        depth,
        keeper: None,
        back: None,
        epochs: Vec::new(),
    };
    for s in sc["pre"].as_array().unwrap() {
        line.step(s);
    }
    let mut base = line.keeper.clone().unwrap();
    if let Some(b) = sc["base back (content key, history secret)"].as_array() {
        assert_eq!(line.back.unwrap().0.to_vec(), hx(&b[0]));
        assert_eq!(line.back.unwrap().1.to_vec(), hx(&b[1]));
    }

    // the two voided branches: the tree after each step is a state some device can hold
    let mut states: Vec<KeeperTree> = Vec::new();
    let mut voided: Vec<([u8; 32], Key, Key)> = Vec::new();
    for (_, steps) in sc["branches"].as_object().unwrap() {
        let mut b = Line {
            keeper: Some(base.clone()),
            back: line.back,
            epochs: Vec::new(),
            ..line
        };
        for s in steps.as_array().unwrap() {
            b.step(s);
            states.push(b.keeper.clone().unwrap());
        }
        voided.extend(b.epochs);
    }
    voided.sort_by_key(|a| a.0);

    let rp = &sc["repair"];
    let x = &rp["rekey"];
    let p = rp["period"].as_u64().unwrap() as u32;
    let removed = leaves(&rp["removed"]);
    let joined = leaves(&rp["joined"]);
    let refs: Vec<&KeeperTree> = states.iter().collect();
    assert_eq!(
        base.repair_nodes(&refs, &removed, &joined, p).unwrap(),
        leaves(&x["fresh nodes"])
    );
    let want_voided: Vec<Vec<u8>> = rp["voided epochs (id, content key, history secret)"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| [hx(&v[0]), hx(&v[1]), hx(&v[2])].concat())
        .collect();
    let have: Vec<Vec<u8>> = voided
        .iter()
        .map(|(e, c, h)| [&e[..], &c[..], &h[..]].concat())
        .collect();
    if hist == History::On {
        assert_eq!(have, want_voided);
    }
    let vs: Vec<Voided> = if hist == History::On {
        voided
            .iter()
            .map(|(e, c, h)| Voided {
                epoch: *e,
                ck: c,
                hs: h,
            })
            .collect()
    } else {
        Vec::new()
    };
    let back = if hist == History::On { line.back } else { None };
    let r = base
        .repair(
            &refs,
            &removed,
            &joined,
            &keys_of(&rp["fresh keys"]),
            &input(x, p, back.as_ref()),
            &vs,
        )
        .unwrap();
    check_common(&r, x, rp["display epoch number"].as_u64().unwrap() as u32);
    assert!(r.wraps.is_empty());
    let got: Vec<Vec<u8>> = r.repair_wraps.iter().map(|w| w.encode().to_vec()).collect();
    let want: Vec<Vec<u8>> = x["wrap items"].as_array().unwrap().iter().map(hx).collect();
    assert_eq!(got, want, "repair wraps");
    let got: Vec<Vec<u8>> = r.voided.iter().map(|v| v.to_vec()).collect();
    let want: Vec<Vec<u8>> = x["voided epoch link items"]
        .as_array()
        .unwrap()
        .iter()
        .map(hx)
        .collect();
    assert_eq!(got, want, "voided epoch link items");
    let bodies = part::rekey_bodies(&r).unwrap();
    let parts = x["parts"].as_array().unwrap();
    assert_eq!(bodies.len(), parts.len());
    for (b, q) in bodies.iter().zip(parts) {
        assert_eq!(b.ptype as u64, q["type"].as_u64().unwrap());
        assert_eq!(b.bucket as u64, q["bucket"].as_u64().unwrap());
        assert_eq!(b.index as u64, q["index"].as_u64().unwrap());
        assert_eq!(b.count as u64, q["count"].as_u64().unwrap());
        assert_eq!(b.items, hx(&q["items"]));
    }
    assert_eq!(part::root_of(&bodies).to_vec(), hx(&x["parts root"]));
    assert_eq!(part::leaf_list(&bodies), hx(&x["leaf list"]));
    let eid = a32(&rp["epoch id (fixed input)"]);
    let er = Er {
        epoch: eid,
        period: p,
    };
    assert_eq!(
        EpochKeys::derive(&r.root, &cid, &er).content.to_vec(),
        hx(&rp["content key"])
    );

    // every path a device can hold, applied to the reference's wraps: members reach the new path, the shut out
    // open no wrap with any key
    let wire: Vec<RepairWrap> = x["wrap items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| repair_wrap(&hx(w)))
        .collect();
    let after = sc["members after"].as_object().unwrap();
    let mut members: BTreeMap<u32, MemberPath> = BTreeMap::new();
    for h in sc["holders"].as_array().unwrap() {
        let leaf = h["leaf"].as_u64().unwrap() as u32;
        let at = h["held at"].as_u64().unwrap() as u32;
        let keys = keys_of(&h["keys"]);
        let m = MemberPath::from_join(cid, hist, depth, leaf, at, &keys).unwrap();
        let got = m.apply_repair(&r.reference(), &wire);
        if h["opens"].as_bool().unwrap() {
            let m = got.unwrap();
            assert_eq!(m.keys(), &keys_of(&after[&leaf.to_string()])[..], "leaf {leaf}");
            assert_eq!(&base.path_keys(leaf, p).unwrap()[..], m.keys());
            members.insert(leaf, m);
        } else {
            assert!(got.is_err(), "shut out leaf {leaf} opened the repair");
            for k in &keys {
                let k = epoch::tick_n(&cid, k, p - at).unwrap();
                for w in &wire {
                    assert!(w.open(&k, &r.salt, &cid, &r.prev).is_err(), "leaf {leaf}");
                }
            }
        }
    }
    assert_eq!(members.len(), after.len());
    assert_eq!(base.members() as usize, after.len());

    // history on: a rekey and a join after the repair; the joiner walks back through it from its root alone
    let Some(then) = sc.get("after") else {
        assert!(sc.get("late joiner walk").is_none());
        return;
    };
    let (ck, hs) = r.back_keys(&cid, eid);
    let mut a = Line {
        keeper: Some(base),
        back: Some((*ck, *hs)),
        epochs: Vec::new(),
        ..line
    };
    let mut last = None;
    for s in then.as_array().unwrap() {
        if let Some(x) = a.step(s) {
            last = Some(x);
        }
    }
    let last = last.unwrap();
    let w = &sc["late joiner walk"];
    let j = then.as_array().unwrap().last().unwrap();
    let jkeys = keys_of(&j["path keys"]);
    let root = jkeys.last().unwrap();
    let hs0 = epoch::history_secret(root, &last.salt, &cid, &last.prev);
    let (ck1, hs1) = epoch::open_history_link(&hs0, &cid, &last.prev, &last.history_link.unwrap()).unwrap();
    assert_eq!(ck1.to_vec(), hx(&w["repair"][0]));
    assert_eq!(*hs1, *r.history_secret);
    for (item, v) in r.voided.iter().zip(w["voided"].as_array().unwrap()) {
        let (e, c, h) = epoch::open_voided_link(&hs1, &r.salt, &cid, item).unwrap();
        assert_eq!(
            [&e[..], &c[..], &h[..]].concat(),
            [hx(&v[0]), hx(&v[1]), hx(&v[2])].concat()
        );
    }
    let (ckb, hsb) = epoch::open_history_link(&hs1, &cid, &r.prev, &r.history_link.unwrap()).unwrap();
    assert_eq!(ckb.to_vec(), hx(&w["base"][0]));
    assert_eq!(hsb.to_vec(), hx(&w["base"][1]));
}

#[test]
fn repair_history_on() {
    run(&load("repair/repair.json")["history on depth 4"]["value"]);
}

#[test]
fn repair_history_off() {
    run(&load("repair/repair.json")["history off depth 3"]["value"]);
}

#[test]
fn repair_has_every_scenario() {
    let v = load("repair/repair.json");
    let names: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(names, ["about", "history off depth 3", "history on depth 4"]);
}

/// V75 (vectors/f5f8, Amendment 41): the repair stamped at the voided rekey's period, a branch more than D
/// ahead left out, then the repair as the model makes it; at the old stamp (the start's period) it is refused
#[test]
fn v75_repair_period() {
    use kryfo_ktk::Error;
    use kryfo_ktk::keeper::{self, Tick};
    let v = &load("f5f8/f5f8.json")["V75_repair_period"]["value"];
    let s = &v["stamp"];
    let n = |x: &Value| x.as_u64().unwrap();
    let branches: Vec<Vec<(u64, u32)>> = s["branches (entry time, period)"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            b.as_array()
                .unwrap()
                .iter()
                .map(|e| (n(&e[0]), n(&e[1]) as u32))
                .collect()
        })
        .collect();
    let (now, p, start) = (n(&s["now"]), n(&s["P"]) as u16, n(&s["start period"]) as u32);
    let st = keeper::repair_stamp(now, p, start, &branches);
    assert_eq!(u64::from(st.period), n(&s["period"]));
    assert_eq!(st.time, n(&s["time"]));
    assert_eq!(
        st.kept,
        leaves(&s["kept"]).iter().map(|&x| x as usize).collect::<Vec<_>>()
    );
    assert_eq!(u64::from(st.period), n(&v["repair"]["period"]));
    let tick = Tick {
        now,
        p,
        in_force: true,
        start_period: start,
        ..Tick::default()
    };
    let old = keeper::plan(0, false, &tick).period;
    assert_eq!(u64::from(old), n(&s["old stamp period (5.6, the start's)"]));
    run(v);

    // the old stamp, on the same base and branch
    let mut line = Line {
        cid: a32(&v["cid"]),
        mode: Mode::Public,
        hist: History::Off,
        depth: v["depth"].as_u64().unwrap() as u8,
        keeper: None,
        back: None,
        epochs: Vec::new(),
    };
    for x in v["pre"].as_array().unwrap() {
        line.step(x);
    }
    let base = line.keeper.clone().unwrap();
    let mut b = Line {
        keeper: Some(base.clone()),
        epochs: Vec::new(),
        ..line
    };
    for x in v["branches"]["A"].as_array().unwrap() {
        b.step(x);
    }
    let state = b.keeper.unwrap();
    assert_eq!(
        base.repair_nodes(&[&state], &leaves(&v["repair"]["removed"]), &[], old)
            .err(),
        Some(Error::Period)
    );
}

/// V76 (vectors/f5f8, Amendments 32, 39 and 42): the pending list derived from the chain at the base holds the
/// line banned and lifted in its window; the repair naming its leaf as the model makes it
#[test]
fn v76_lifted_ban_pending() {
    use kryfo_ktk::bans::{self, Bans};
    use kryfo_ktk::request::Request;
    use kryfo_ktk::sets::{SetKind, set_root};
    let v = &load("f5f8/f5f8.json")["V76_lifted_ban_pending"]["value"];
    let c = &v["chain at the base"];
    let reqs: Vec<Request> = c["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Request::parse(&hx(r)).unwrap())
        .collect();
    let at_base = Bans::new(&[]).unwrap();
    assert_eq!(at_base.root().to_vec(), hx(&c["ban set root at the base"]));
    let named = bans::named_at_base(&reqs);
    let want: Vec<[u8; 32]> = c["named lines (derived from the chain)"]
        .as_array()
        .unwrap()
        .iter()
        .map(a32)
        .collect();
    assert_eq!(named.lines, want);
    let leaf_of = c["line heads (leaf)"].as_object().unwrap();
    let pending: Vec<u32> = named
        .lines
        .iter()
        .map(|h| leaf_of[&hex::encode(h)].as_u64().unwrap() as u32)
        .collect();
    assert_eq!(pending, leaves(&c["pending leaves"]));
    assert_eq!(pending, leaves(&v["repair"]["removed"]));
    let from_set: Vec<u32> = want
        .iter()
        .filter(|h| at_base.is_banned(h))
        .map(|h| leaf_of[&hex::encode(h)].as_u64().unwrap() as u32)
        .collect();
    assert_eq!(
        from_set,
        leaves(&c["pending from the ban set alone (the old reading)"])
    );
    let out = bans::restate_bans(&at_base, &named.lines, &[], &[], |h| Some(*h));
    let items: Vec<&[u8]> = out.removed.iter().map(|x| x.as_slice()).collect();
    assert_eq!(
        set_root(SetKind::Removed, &items).to_vec(),
        hx(&c["removed set root after"])
    );
    run(v);
}
