//! the key tree against the spec's vectors (V8, V9, V37) and the tree reference (vectors/tree).

use kryfo_ktk::Error;
use kryfo_ktk::epoch::{self, EpochKeys, Key};
use kryfo_ktk::label;
use kryfo_ktk::rekey::RekeyHeader;
use kryfo_ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, RekeyInput, RekeyRef, grow_map, path};
use kryfo_ktk::types::Er;
use kryfo_ktk::wrap::{self, Wrap};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).expect("vector file")).expect("json")
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().expect("length")
}

fn wraps_of(v: &Value) -> Vec<Wrap> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|w| wrap::parse_items(&hx(w), 18).unwrap().remove(0))
        .collect()
}

const CID: &str = "44be560fd505de97ec2b8d4e722a0aa2fc78fc77e7060368ff9702780326e12a";

fn cid() -> [u8; 32] {
    hex::decode(CID).unwrap().try_into().unwrap()
}

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

#[test]
fn v8_wraps_kcv_and_links() {
    let v = &load("vectors-0.2.json")["rekey"]["value"];
    let r1: Key = a(&v["root R"]);
    let s1: [u8; 16] = a(&v["salt S"]);
    let c = cid();
    // the owner start id is the rekey's prev
    let prev: [u8; 32] = hex::decode("985eb5900d2399c6364cead3638809d1e1b8471b89ec2fa24c35a210012d2eb4")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(epoch::kcv(&r1, &c, 0), a::<16>(&v["KCV"]));
    assert!(epoch::kcv_matches(&r1, &c, 0, &a(&v["KCV"])));
    assert!(!epoch::kcv_matches(&r1, &c, 1, &a(&v["KCV"])));
    assert_eq!(
        *epoch::read_auth_seed(&r1, &s1, &c),
        a::<32>(&v["read-auth seed"])
    );
    let child: Key = seq(0x88);
    let node: Key = seq(0x99);
    assert_eq!(
        *wrap::wrap_key(&child, &s1, &c, 1, &prev, 3),
        a::<32>(&v["wrap key (child 3)"])
    );
    let w = Wrap::seal(&child, &s1, &c, 1, &prev, 3, &node);
    assert_eq!(w.encode().to_vec(), hx(&v["wrap item"]));
    assert_eq!(*w.open(&child, &s1, &c, 1, &prev).unwrap(), node);
    assert!(w.open(&node, &s1, &c, 1, &prev).is_err());
    assert!(w.open(&child, &s1, &c, 2, &prev).is_err());
    let w5 = Wrap::seal(&child, &s1, &c, 1, &prev, 5, &node);
    let parts = [&w, &w5].map(|x| wrap::Part {
        bucket: 0xFF,
        index: 0,
        count: 1,
        items: x.encode().to_vec(),
    });
    assert_eq!(wrap::parts_root(&parts).to_vec(), hx(&v["parts root (2 bodies)"]));
    let hs = epoch::history_secret(&r1, &s1, &c, &prev);
    assert_eq!(*hs, a::<32>(&v["history secret (standalone)"]));
    let link = epoch::seal_history_link(&hs, &c, &prev, &seq(0x77), &seq(0x55));
    assert_eq!(link.to_vec(), hx(&v["history link (standalone)"]));
    let (ck, back) = epoch::open_history_link(&hs, &c, &prev, &link).unwrap();
    assert_eq!((*ck, *back), (seq::<32>(0x77), seq::<32>(0x55)));
    let body = hx(&v["body"]);
    let h = RekeyHeader::parse(&body).unwrap();
    assert_eq!(h.encode(), body);
    assert_eq!((h.kind, h.depth, h.wrap_count, h.part_count), (3, 17, 2, 2));
    assert_eq!(h.kcv, epoch::kcv(&r1, &c, 0));
    assert_eq!(h.parts_root, wrap::parts_root(&parts));
}

#[test]
fn v9_key_schedule() {
    let v2 = load("vectors-0.2.json");
    let r1: Key = a(&v2["rekey"]["value"]["root R"]);
    let e1 = a(&v2["rekey"]["value"]["epoch id E1 = entry id"]);
    let s = &v2["key_schedule_E1"]["value"];
    let er = Er { epoch: e1, period: 0 };
    let k = EpochKeys::derive(&r1, &cid(), &er);
    assert_eq!(*k.content, a::<32>(&s["content"]));
    assert_eq!(*k.log, a::<32>(&s["log"]));
    assert_eq!(*k.mention, a::<32>(&s["mention"]));
    assert_eq!(
        *epoch::room_key(&r1, &cid(), &seq(0), &er),
        a::<32>(&s["room 00..0f"])
    );
}

#[test]
fn v37_grow() {
    let v = &load("vectors-0.5.json")["V37_grow"]["value"];
    let c = cid();
    let r1: Key = a(&load("vectors-0.2.json")["rekey"]["value"]["root R"]);
    let prev: [u8; 32] = a(&v["prev (V36 checkpoint)"]);
    let s2: [u8; 16] = a(&v["salt S"]);
    let r2: Key = a(&v["new root R (node 1)"]);
    let k3: Key = a(&v["fresh node 3 key"]);
    // the keeper's draws bound to the grow of a depth 17 tree with leaf 5 alone, at period 0, under the
    // one held key it wraps under: the old root as node 2
    let mut taken = vec![0u8; 1 << 14];
    taken[0] = 1 << 5;
    let zero = 0u32.to_be_bytes();
    let (one, two) = (1u32.to_be_bytes(), 2u32.to_be_bytes());
    let op = kryfo_ktk::label::hl("rekey op", &[&[17], &taken, &zero, &zero, &zero, &one, &two, &r1]);
    assert_eq!(
        op,
        a::<32>(&v["rekey op (old tree: leaf 5 alone, period 0, held node 2 = R1)"])
    );
    let caller: [u8; 16] = a(&v["caller salt"]);
    let fk = |d: &str, n: u32| epoch::fresh_key(&a(&v[d]), &caller, &c, 4, &prev, n, &op);
    assert_eq!((fk("draw node 1", 1), fk("draw node 3", 3)), (r2, k3));
    assert_eq!(epoch::rekey_salt(&r2, &caller), s2);
    let items = wraps_of(&v["wrap items (child 2 under the old root, child 3 under the fresh node 3)"]);
    assert_eq!(items[0], Wrap::seal(&r1, &s2, &c, 1, &prev, 2, &r2));
    assert_eq!(items[1], Wrap::seal(&k3, &s2, &c, 1, &prev, 3, &r2));
    let parts = wrap::split(&items);
    assert_eq!(parts.len(), 1);
    assert_eq!(wrap::parts_root(&parts), a::<32>(&v["parts root"]));
    assert_eq!(epoch::kcv(&r2, &c, 0), a::<16>(&v["KCV"]));
    assert_eq!(
        *epoch::read_auth_seed(&r2, &s2, &c),
        a::<32>(&v["read-auth seed"])
    );
    // E2's link carries E1's content key and history secret, which is V8's history secret
    let hs1: Key = a(&load("vectors-0.2.json")["rekey"]["value"]["history secret (standalone)"]);
    let ck1: Key = a(&load("vectors-0.2.json")["key_schedule_E1"]["value"]["content"]);
    let hs2 = epoch::history_secret(&r2, &s2, &c, &prev);
    let link = epoch::seal_history_link(&hs2, &c, &prev, &ck1, &hs1);
    assert_eq!(
        link.to_vec(),
        hx(&v["history link (CK and hs of E1 under E2's hs)"])
    );
    let (ck, back) = epoch::open_history_link(&hs2, &c, &prev, &link).unwrap();
    assert_eq!((*ck, *back), (ck1, hs1));
    let body = hx(&v["body"]);
    let h = RekeyHeader::parse(&body).unwrap();
    assert_eq!(h.encode(), body);
    assert_eq!(h.history_link, Some(link));
    assert_eq!((h.kind, h.depth, h.wrap_count, h.part_count), (4, 18, 2, 1));
    let e2 = a(&v["epoch id E2 = entry id"]);
    let k = EpochKeys::derive(&r2, &c, &Er { epoch: e2, period: 0 });
    let s = &v["key schedule E2"];
    assert_eq!(*k.content, a::<32>(&s["content"]));
    assert_eq!(*k.log, a::<32>(&s["log"]));
    assert_eq!(*k.mention, a::<32>(&s["mention"]));
    // a member at leaf 5 holding the old root renumbers and opens node 1
    let before: Vec<u32> =
        serde_json::from_value(v["member at leaf 5: held path before (leaf first)"].clone()).unwrap();
    let after: Vec<u32> =
        serde_json::from_value(v["member at leaf 5: path after (leaf first)"].clone()).unwrap();
    assert_eq!(before, path(17, 5).unwrap());
    assert_eq!(after, path(18, 5).unwrap());
    assert_eq!(
        before.iter().map(|&n| grow_map(n).unwrap()).collect::<Vec<_>>(),
        after[..18].to_vec()
    );
    let mut keys = vec![[0x11u8; 32]; 17];
    keys.push(r1);
    let m = MemberPath::from_join(c, History::On, 17, 5, 0, &keys).unwrap();
    let rr = RekeyRef::new(&h, prev, 0);
    let m2 = m.apply(&rr, &items).unwrap();
    assert_eq!(m2.depth(), 18);
    assert_eq!(*m2.root(), r2);
    assert_eq!(m2.nodes(), after);
    for (d, map) in v["renumbering, depths 1 to 3 (old node: new node)"]
        .as_object()
        .unwrap()
    {
        let d: u8 = d.parse().unwrap();
        let map = map.as_object().unwrap();
        assert_eq!(map.len() as u32, (2u32 << d) - 1);
        for (o, n) in map {
            assert_eq!(grow_map(o.parse().unwrap()), Ok(n.as_u64().unwrap() as u32));
        }
    }
}

/// V37 again, built by the keeper: a depth 17 tree whose root is R1 and whose only member is leaf 5 grows
/// with V37's draws and caller salt, and every field of the body comes out byte for byte
#[test]
#[cfg_attr(debug_assertions, ignore = "large trees run in release")]
fn v37_grow_from_the_keeper() {
    let v = &load("vectors-0.5.json")["V37_grow"]["value"];
    let v2 = load("vectors-0.2.json");
    let c = cid();
    let r1: Key = a(&v2["rekey"]["value"]["root R"]);
    let ck1: Key = a(&v2["key_schedule_E1"]["value"]["content"]);
    let hs1: Key = a(&v2["rekey"]["value"]["history secret (standalone)"]);
    // the old tree as a keeper blob: every node at period 0, R1 at node 1, leaf 5 taken
    let cap = 1usize << 17;
    let mut b = vec![1u8];
    b.extend(c);
    b.extend([3, 17, 0, 0, 0, 0]);
    let mut taken = vec![0u8; cap / 8];
    taken[0] = 1 << 5;
    b.extend(&taken);
    for i in 1..2 * cap {
        let k: Key = match i {
            1 => r1,
            i if i < cap || i == cap + 5 => kryfo_ktk::label::h(&[&(i as u32).to_be_bytes()]),
            _ => [0; 32],
        };
        b.extend([0; 4]);
        b.extend(k);
    }
    let mut k = KeeperTree::from_bytes(&c, Mode::Public, History::On, &b).unwrap();
    assert_eq!((k.members(), k.is_member(5)), (1, true));
    let mut g: Vec<Key> = (0..k.grow_fresh_count() as u32)
        .map(|i| kryfo_ktk::label::h(&[b"g", &i.to_be_bytes()]))
        .collect();
    g[0] = a(&v["draw node 1"]);
    g[1] = a(&v["draw node 3"]);
    let inp = RekeyInput {
        salt: a(&v["caller salt"]),
        prev: a(&v["prev (V36 checkpoint)"]),
        period: 0,
        back: Some(Back { ck: &ck1, hs: &hs1 }),
    };
    let r = k.grow(&g, &inp).unwrap();
    assert_eq!(*r.root, a::<32>(&v["new root R (node 1)"]));
    assert_eq!(r.salt, a::<16>(&v["salt S"]));
    assert_eq!(
        r.wraps,
        wraps_of(&v["wrap items (child 2 under the old root, child 3 under the fresh node 3)"])
    );
    assert_eq!(r.header(2, seq(0xAC)).encode(), hx(&v["body"]));
    assert_eq!(r.kcv, a::<16>(&v["KCV"]));
    assert_eq!(*r.read_auth_seed, a::<32>(&v["read-auth seed"]));
    assert_eq!(
        *r.history_secret,
        *epoch::history_secret(&r.root, &r.salt, &c, &inp.prev)
    );
    assert_eq!(k.depth(), 18);
    assert_eq!(&*k.key_at(2, 0).unwrap(), &r1);
    assert_eq!(*k.key_at(3, 0).unwrap(), a::<32>(&v["fresh node 3 key"]));
    let p: Vec<u32> = serde_json::from_value(v["member at leaf 5: path after (leaf first)"].clone()).unwrap();
    assert_eq!(k.path_keys(5, 0).unwrap().len(), p.len());
}

// ---- the tree reference: every step replayed, every byte compared

struct Replay {
    cid: [u8; 32],
    keeper: Option<KeeperTree>,
    members: BTreeMap<u32, MemberPath>,
    /// members removed so far, to check that a later rekey opens nothing for them
    gone: Vec<MemberPath>,
    /// the previous epoch's content key and history secret
    back: Option<(Key, Key)>,
    history: bool,
}

fn keys_of(v: &Value) -> Vec<Key> {
    v.as_array().unwrap().iter().map(a::<32>).collect()
}

fn fetched(r: &kryfo_ktk::tree::Rekey, m: &MemberPath) -> Vec<Wrap> {
    let b = m.bucket();
    r.wraps
        .iter()
        .filter(|w| [wrap::TOP, b].contains(&wrap::bucket(w.child)))
        .cloned()
        .collect()
}

fn check_rekey(r: &kryfo_ktk::tree::Rekey, s: &Value) {
    let x = &s["rekey"];
    assert_eq!(r.kind as u64, x["kind"].as_u64().unwrap());
    assert_eq!(r.depth as u64, x["depth"].as_u64().unwrap());
    assert_eq!(r.salt.to_vec(), hx(&x["salt S"]));
    assert_eq!(r.salt, epoch::rekey_salt(&r.root, &a(&x["caller salt"])));
    let got: Vec<Vec<u8>> = r.wraps.iter().map(|w| w.encode().to_vec()).collect();
    let want: Vec<Vec<u8>> = x["wrap items"].as_array().unwrap().iter().map(hx).collect();
    assert_eq!(got, want);
    let parts = x["parts"].as_array().unwrap();
    assert_eq!(r.parts.len(), parts.len());
    for (p, q) in r.parts.iter().zip(parts) {
        assert_eq!(p.bucket as u64, q["bucket"].as_u64().unwrap());
        assert_eq!(p.index as u64, q["index"].as_u64().unwrap());
        assert_eq!(p.count as u64, q["count"].as_u64().unwrap());
        assert_eq!(p.items, hx(&q["items"]));
    }
    assert_eq!(r.parts_root.to_vec(), hx(&x["parts root"]));
    assert_eq!(r.root.to_vec(), hx(&x["root"]));
    assert_eq!(r.kcv.to_vec(), hx(&x["KCV"]));
    assert_eq!(r.read_auth_seed.to_vec(), hx(&x["read-auth seed"]));
    assert_eq!(r.history_secret.to_vec(), hx(&x["history secret"]));
    assert_eq!(
        r.history_link.map(|l| l.to_vec()).unwrap_or_default(),
        hx(&x["history link"])
    );
    let display = s["display epoch number"].as_u64().unwrap() as u32;
    let body = r.header(display, seq(0xAB)).encode();
    assert_eq!(body, hx(&x["body"]));
    let h = RekeyHeader::parse(&body).unwrap();
    assert!(RekeyRef::new(&h, r.prev, r.period) == r.reference());
}

fn check_members(t: &Replay, s: &Value) {
    let want = s["members"].as_object().unwrap();
    assert_eq!(want.len(), t.members.len());
    let k = t.keeper.as_ref().unwrap();
    for (j, m) in &t.members {
        let w = keys_of(&want[&j.to_string()]);
        assert_eq!(m.keys(), &w[..], "member {j}");
        if k.period() == m.period() {
            assert_eq!(&k.path_keys(*j, m.period()).unwrap()[..], m.keys());
        }
    }
}

fn input<'a>(s: &Value, period: u32, back: Option<&'a (Key, Key)>) -> RekeyInput<'a> {
    let x = &s["rekey"];
    RekeyInput {
        salt: a(&x["caller salt"]),
        prev: a(&x["prev"]),
        period,
        back: back.map(|(ck, hs)| Back { ck, hs }),
    }
}

fn replay(sc: &Value) {
    let mut t = Replay {
        cid: a(&sc["cid"]),
        keeper: None,
        members: BTreeMap::new(),
        gone: Vec::new(),
        back: None,
        history: sc["history"].as_bool().unwrap(),
    };
    let depth0 = sc["depth"].as_u64().unwrap() as u8;
    let hist = if t.history { History::On } else { History::Off };
    let mode = match sc["mode"].as_str().unwrap() {
        "private" => Mode::Private,
        "public" => Mode::Public,
        m => panic!("unknown mode {m}"),
    };
    // every rekey so far, to check that a private joiner reaches none of them
    let mut done: Vec<kryfo_ktk::tree::Rekey> = Vec::new();
    for s in sc["steps"].as_array().unwrap() {
        let op = s["op"].as_str().unwrap();
        let period = s
            .get("rekey")
            .map(|x| &x["period"])
            .or(s.get("period"))
            .and_then(|p| p.as_u64())
            .unwrap_or(0) as u32;
        let pck = if t.history { t.back } else { None };
        let r = match op {
            "rebuild" => {
                let leaves: Vec<u32> = serde_json::from_value(s["leaves"].clone()).unwrap();
                let fresh = keys_of(&s["fresh keys"]);
                let inp = input(s, period, pck.as_ref());
                let (k, r) =
                    KeeperTree::first_keying(t.cid, mode, hist, depth0, &leaves, &fresh, &inp).unwrap();
                let cap = k.capacity();
                for &j in &leaves {
                    // the leaf key is the draw bound to the rekey; the members' check compares its bytes
                    assert_ne!(*k.leaf_key(j).unwrap(), fresh[(cap + j - 1) as usize]);
                    let probe = MemberPath::from_join(
                        t.cid,
                        hist,
                        k.depth(),
                        j,
                        period,
                        &vec![[0; 32]; k.depth() as usize + 1],
                    )
                    .unwrap();
                    let m = MemberPath::from_first_keying(
                        t.cid,
                        hist,
                        &r.reference(),
                        j,
                        &k.leaf_key(j).unwrap(),
                        &fetched(&r, &probe),
                    )
                    .unwrap();
                    t.members.insert(j, m);
                }
                t.keeper = Some(k);
                r
            }
            "join" => {
                let leaf = s["leaf"].as_u64().unwrap() as u32;
                let k = t.keeper.as_mut().unwrap();
                assert!(!k.join_needs_rekey(leaf, period));
                let keys = k.join(leaf, &a(&s["leaf key"]), period).unwrap();
                assert_eq!(&keys[..], &keys_of(&s["path keys"])[..]);
                let m = MemberPath::from_join(t.cid, hist, k.depth(), leaf, period, &keys).unwrap();
                t.members.insert(leaf, m);
                continue;
            }
            "advance" => {
                for m in t.members.values_mut() {
                    *m = m.advance(period).unwrap();
                }
                check_members(&t, s);
                continue;
            }
            "remove" => {
                let leaves: Vec<u32> = serde_json::from_value(s["leaves"].clone()).unwrap();
                let k = t.keeper.as_mut().unwrap();
                let nodes: Vec<u32> = serde_json::from_value(s["fresh nodes"].clone()).unwrap();
                assert_eq!(k.remove_nodes(&leaves).unwrap(), nodes);
                let r = k
                    .remove(
                        &leaves,
                        &keys_of(&s["fresh keys"]),
                        &input(s, period, pck.as_ref()),
                    )
                    .unwrap();
                for j in &leaves {
                    let gone = t.members.remove(j).unwrap();
                    assert!(gone.apply(&r.reference(), &r.wraps).is_err());
                    t.gone.push(gone);
                }
                for m in t.members.values_mut() {
                    *m = m.apply(&r.reference(), &fetched(&r, m)).unwrap();
                }
                r
            }
            "root only" => {
                let k = t.keeper.as_mut().unwrap();
                let fresh = keys_of(&s["fresh keys"]);
                assert_eq!(
                    serde_json::from_value::<Vec<u32>>(s["fresh nodes"].clone()).unwrap(),
                    [1]
                );
                // 8.2: op binds the depth, the taken leaves, no removed and no joined leaf, the period and
                // the held keys, nodes 2 and 3 where a member sits below, rebuilt here from the keeper
                let cap = k.capacity();
                let mut taken = vec![0u8; (cap as usize).div_ceil(8)];
                for &j in t.members.keys() {
                    taken[j as usize / 8] |= 1 << (j % 8);
                }
                let held: Vec<u32> = [2, 3].into_iter().filter(|&c| k.members_under(c) > 0).collect();
                let want: Vec<u32> = serde_json::from_value(s["children wrapped"].clone()).unwrap();
                assert_eq!(held, want);
                let mut op_in = label::lbl("rekey op");
                op_in.push(k.depth());
                op_in.extend_from_slice(&taken);
                for x in [0, 0, period, held.len() as u32] {
                    op_in.extend_from_slice(&x.to_be_bytes());
                }
                for &c in &held {
                    op_in.extend_from_slice(&c.to_be_bytes());
                    op_in.extend_from_slice(&*k.key_at(c, period).unwrap());
                }
                assert_eq!(op_in, hx(&s["op input"]));
                let op = label::h(&[&op_in]);
                assert_eq!(op.to_vec(), hx(&s["op hash"]));
                let inp = input(s, period, pck.as_ref());
                let root = epoch::fresh_key(&fresh[0], &inp.salt, &t.cid, 1, &inp.prev, 1, &op);
                let r = k.root_rekey(&fresh, &inp).unwrap();
                assert_eq!(r.kind, 1);
                assert_eq!(*r.root, root);
                assert_eq!(r.wraps.iter().map(|w| w.child).collect::<Vec<u32>>(), held);
                assert_eq!(r.parts.len(), 1);
                assert_eq!(r.parts[0].bucket, wrap::TOP);
                for g in &t.gone {
                    assert!(g.apply(&r.reference(), &r.wraps).is_err());
                    let g = g.advance(period).unwrap_or_else(|_| g.clone());
                    for w in &r.wraps {
                        for key in g.keys() {
                            assert!(w.open(key, &r.salt, &t.cid, 1, &r.prev).is_err());
                        }
                    }
                }
                for m in t.members.values_mut() {
                    *m = m.apply(&r.reference(), &fetched(&r, m)).unwrap();
                }
                r
            }
            "join rekey" => {
                let leaves: Vec<u32> = serde_json::from_value(s["leaves"].clone()).unwrap();
                let joins: Vec<u32> = serde_json::from_value(s["joins"].clone()).unwrap();
                let lks = keys_of(&s["leaf keys"]);
                let joined: Vec<(u32, Key)> = joins.iter().copied().zip(lks).collect();
                let k = t.keeper.as_mut().unwrap();
                let nodes: Vec<u32> = serde_json::from_value(s["fresh nodes"].clone()).unwrap();
                assert_eq!(k.path_nodes(&leaves, &joins).unwrap(), nodes);
                // a public tree takes joins in a path rekey only where a plain join is refused
                if mode == Mode::Public {
                    assert!(k.join_needs_rekey(joins[0], period));
                    let mut plain = k.clone();
                    assert_eq!(
                        plain.join(joins[0], &joined[0].1, period).err(),
                        Some(Error::Value)
                    );
                }
                let r = k
                    .path_rekey(
                        &leaves,
                        &joined,
                        &keys_of(&s["fresh keys"]),
                        &input(s, period, pck.as_ref()),
                    )
                    .unwrap();
                for j in &leaves {
                    let gone = t.members.remove(j).unwrap();
                    assert!(gone.apply(&r.reference(), &r.wraps).is_err());
                }
                for m in t.members.values_mut() {
                    *m = m.apply(&r.reference(), &fetched(&r, m)).unwrap();
                }
                for &j in &joins {
                    let keys = k.path_keys(j, period).unwrap();
                    assert_eq!(&keys[..], &keys_of(&s["path keys"][&j.to_string()])[..]);
                    let m = MemberPath::from_join(t.cid, hist, k.depth(), j, period, &keys).unwrap();
                    for old in &done {
                        assert_ne!(m.root(), &*old.root);
                        if old.period == period {
                            for w in &old.wraps {
                                for key in keys.iter() {
                                    assert!(w.open(key, &old.salt, &t.cid, 1, &old.prev).is_err());
                                }
                            }
                        }
                    }
                    t.members.insert(j, m);
                }
                r
            }
            "grow" => {
                let k = t.keeper.as_mut().unwrap();
                let fresh = keys_of(&s["fresh keys"]);
                assert_eq!(fresh.len(), k.grow_fresh_count());
                let r = k.grow(&fresh, &input(s, period, pck.as_ref())).unwrap();
                for m in t.members.values_mut() {
                    *m = m.apply(&r.reference(), &fetched(&r, m)).unwrap();
                }
                r
            }
            _ => panic!("unknown op {op}"),
        };
        check_rekey(&r, s);
        done.push(r.clone());
        let er = Er {
            epoch: a(&s["epoch id (fixed input)"]),
            period,
        };
        let ks = EpochKeys::derive(&r.root, &t.cid, &er);
        assert_eq!(ks.content.to_vec(), hx(&s["key schedule"]["content"]));
        assert_eq!(ks.log.to_vec(), hx(&s["key schedule"]["log"]));
        assert_eq!(ks.mention.to_vec(), hx(&s["key schedule"]["mention"]));
        assert_eq!(
            epoch::room_key(&r.root, &t.cid, &seq(0), &er).to_vec(),
            hx(&s["key schedule"]["room 00..0f"])
        );
        for m in t.members.values() {
            assert_eq!(m.root(), &*r.root);
            assert_eq!(*m.epoch_keys(er.epoch).content, *ks.content);
        }
        // history on: every member walks every link back to the first keying from its root alone
        if t.history {
            for m in t.members.values() {
                let mut hs = epoch::history_secret(m.root(), &r.salt, &t.cid, &r.prev);
                for (old, older) in done.iter().rev().zip(done.iter().rev().skip(1)) {
                    let (ck, back) =
                        epoch::open_history_link(&hs, &t.cid, &old.prev, &old.history_link.unwrap()).unwrap();
                    assert_eq!(*back, *older.history_secret);
                    let _ = ck;
                    hs = back;
                }
            }
        }
        let (ck, hs) = r.back_keys(&t.cid, er.epoch);
        assert_eq!((*ck, *hs), (*ks.content, *r.history_secret));
        t.back = Some((*ck, *hs));
        check_members(&t, s);
    }
}

#[test]
fn reference_small_history_on() {
    replay(&load("tree/tree.json")["small history on"]["value"]);
}

#[test]
fn reference_ticks_history_off() {
    replay(&load("tree/tree.json")["ticks history off"]["value"]);
}

#[test]
fn reference_buckets_depth_8() {
    replay(&load("tree/tree.json")["buckets depth 8"]["value"]);
}

#[test]
fn reference_private_joins_history_off() {
    replay(&load("tree/tree.json")["private joins history off"]["value"]);
}

#[test]
fn reference_public_joins_history_off() {
    replay(&load("tree/tree.json")["public joins history off"]["value"]);
}

#[test]
fn reference_private_buckets_depth_8() {
    replay(&load("tree/tree.json")["private buckets depth 8"]["value"]);
}

#[test]
fn root_only_one_side_history_on() {
    replay(&load("tree/rootonly.json")["one side history on"]["value"]);
}

#[test]
fn root_only_one_side_history_off() {
    replay(&load("tree/rootonly.json")["one side history off"]["value"]);
}

#[test]
fn root_only_both_sides_history_off() {
    replay(&load("tree/rootonly.json")["both sides history off"]["value"]);
}

#[test]
fn root_only_has_every_case() {
    let v = load("tree/rootonly.json");
    let names: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        [
            "about",
            "both sides history off",
            "one side history off",
            "one side history on"
        ]
    );
}

#[test]
fn reference_has_every_scenario() {
    let v = load("tree/tree.json");
    let names: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        [
            "about",
            "buckets depth 8",
            "private buckets depth 8",
            "private joins history off",
            "public joins history off",
            "small history on",
            "ticks history off"
        ]
    );
}
