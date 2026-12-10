//! late member keys (spec 18 O-5) against V82 to V84: the chain and the tree replayed byte-equal to the
//! spec-text model, the keeper's list, the member's checks and refusals, fail closed, the 12,288 B pieces.

use kryfo_ktk::Error;
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer, types};
use kryfo_ktk::epoch::kcv;
use kryfo_ktk::label::h;
use kryfo_ktk::latelist::{self, HeaderRef, KeeperInput, MemberInput, Record};
use kryfo_ktk::missed::ListEntry;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::{History, KeeperTree, Mode, RekeyInput};
use kryfo_ktk::types::{Er, Pos};
use serde_json::Value;
use std::path::PathBuf;
use zeroize::Zeroizing;

fn load() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/latelist/latelist.json");
    serde_json::from_str(&std::fs::read_to_string(&p).expect("vector file")).expect("json")
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().expect("length")
}

fn n(v: &Value) -> u64 {
    v.as_u64().expect("number")
}

const RA: [u8; 32] = {
    let mut x = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        x[i] = 0xAB + i as u8;
        i += 1;
    }
    x
};

struct Run {
    tree: KeeperTree,
    wires: Vec<Entry>,
    records: Vec<Record>,
}

/// the model's steps on a private history-off tree, each rekey an entry under the term key, compared
/// byte for byte with the model's wire, epoch id and root
fn replay(cid: &[u8; 32], term: &Keypair, steps: &[Value]) -> Run {
    let mut tree: Option<KeeperTree> = None;
    let (mut wires, mut records) = (Vec::new(), Vec::new());
    for s in steps {
        let fresh: Vec<[u8; 32]> = s["fresh keys"].as_array().unwrap().iter().map(a).collect();
        let input = RekeyInput {
            salt: a(&s["caller salt"]),
            prev: a(&s["prev"]),
            period: n(&s["period"]) as u32,
            back: None,
        };
        let u32s = |k: &str| -> Vec<u32> {
            s[k].as_array()
                .map(|x| x.iter().map(|v| n(v) as u32).collect())
                .unwrap_or_default()
        };
        let r = match s["op"].as_str().unwrap() {
            "first keying" => {
                let (t, r) = KeeperTree::first_keying(
                    *cid,
                    Mode::Private,
                    History::Off,
                    2,
                    &u32s("leaves"),
                    &fresh,
                    &input,
                )
                .unwrap();
                tree = Some(t);
                r
            }
            "path" => {
                let draws: Vec<[u8; 32]> = s["leaf key draws"].as_array().unwrap().iter().map(a).collect();
                let joined: Vec<(u32, [u8; 32])> = u32s("joined").into_iter().zip(draws).collect();
                let t = tree.as_mut().unwrap();
                t.path_rekey(&u32s("removed"), &joined, &fresh, &input).unwrap()
            }
            "grow" => tree.as_mut().unwrap().grow(&fresh, &input).unwrap(),
            x => panic!("no such step {x}"),
        };
        let body = r.header(n(&s["display epoch"]) as u32, RA).encode();
        let prefix = Prefix {
            etype: types::REKEY,
            flags: 0,
            cid: *cid,
            pos: Pos::new(0, 1, n(&s["seq"])),
            prev: a(&s["prev"]),
            time: n(&s["time"]),
            epoch: a(&s["replaces"]),
            period: input.period,
            signer: term.kid(),
        };
        let e = entry::build(prefix, body, term, Trailer::default());
        assert_eq!(e.encode(), hx(&s["wire"]), "wire of step {}", s["seq"]);
        assert_eq!(e.id(), a::<32>(&s["epoch id"]));
        assert_eq!(*r.root, a::<32>(&s["root"]));
        records.push(Record::of(cid, &e, &r.root).unwrap());
        wires.push(e);
    }
    Run {
        tree: tree.unwrap(),
        wires,
        records,
    }
}

struct V {
    cid: [u8; 32],
    term: Keypair,
    rh: [u8; 32],
    er: Er,
    leaf_key: [u8; 32],
    v: Value,
}

fn v() -> V {
    let v = load();
    let x = &v["V82_late_list"]["value"];
    let er = hx(&x["ER"]);
    V {
        cid: a(&x["cid"]),
        term: Keypair::from_seed(&a(&x["term key seed"])),
        rh: a(&x["request hash"]),
        er: Er {
            epoch: er[..32].try_into().unwrap(),
            period: u32::from_be_bytes(er[32..].try_into().unwrap()),
        },
        leaf_key: a(&x["leaf key at ER"]),
        v,
    }
}

fn entries(x: &Value) -> Vec<ListEntry> {
    x.as_array()
        .unwrap()
        .iter()
        .map(|e| ListEntry {
            epoch: a(&e["epoch"]),
            period: n(&e["period"]) as u32,
            root: Zeroizing::new(a(&e["root"])),
        })
        .collect()
}

fn keeper(v: &V, run: &Run, case: &Value, now: u64) -> kryfo_ktk::Result<Vec<u8>> {
    let newest = run.wires.last().unwrap().id();
    let x = KeeperInput {
        tree: &run.tree,
        newest: &newest,
        term: &v.term,
        leaf: n(&case["late leaf"]) as u32,
        request_hash: &v.rh,
        period: n(&case["packet period"]) as u32,
        now,
    };
    latelist::keeper_list(&x, &run.records)
}

fn headers(v: &V, run: &Run) -> Vec<HeaderRef> {
    run.wires
        .iter()
        .map(|e| HeaderRef::checked(&v.cid, &v.term.public(), &e.encode()).unwrap())
        .collect()
}

fn member<'a>(v: &'a V, pk: &'a [u8; 32]) -> MemberInput<'a> {
    MemberInput {
        cid: &v.cid,
        er: &v.er,
        request_hash: &v.rh,
        leaf_key: &v.leaf_key,
        term: pk,
    }
}

fn first_time(run: &Run) -> u64 {
    run.wires[0].header.prefix.time
}

/// V84: a grow with no path through the left edge since keeps a listed root live: no list, on node 2 and,
/// after two grows, node 4 too; after a path rekey through node 2 the list is V82's
#[test]
fn v84_fail_closed() {
    let v = v();
    let cases = &v.v["V84_fail_closed"]["value"];
    for (name, case) in cases.as_object().unwrap() {
        let run = replay(&v.cid, &v.term, case["steps"].as_array().unwrap());
        let now = first_time(&run) + 3600;
        let got = keeper(&v, &run, case, now);
        if case["list made"].as_bool().unwrap() {
            assert_eq!(got.unwrap(), hx(&v.v["V82_late_list"]["value"]["tl"]), "{name}");
        } else {
            assert_eq!(got.err(), Some(Error::Value), "{name}");
            // the same check alone, on the listed records
            let listed = &run.records[..run.records.len() - 1];
            let p = n(&case["packet period"]) as u32;
            assert_eq!(latelist::no_live_root(&run.tree, listed, p), Err(Error::Value));
            // and each node the model names holds a listed root at p
            for hit in case["nodes holding a listed root"].as_array().unwrap() {
                let k = run.tree.key_at(n(hit) as u32, p).unwrap();
                assert!(listed.iter().any(|r| {
                    *kryfo_ktk::epoch::tick_n(&v.cid, &r.entry.root, p - r.entry.period).unwrap() == *k
                }));
            }
        }
    }
}

/// V82: LT, plaintext, ciphertext, signature, the whole object, its one piece, and the member's checks
#[test]
fn v82_late_list() {
    let v = v();
    let x = &v.v["V82_late_list"]["value"];
    let es = entries(&x["entries"]);
    assert_eq!(
        *latelist::late_key(&v.leaf_key, &v.cid, &v.er, &v.rh),
        a::<32>(&x["LT"])
    );
    assert_eq!(*latelist::plaintext(&es).unwrap(), hx(&x["plaintext"]));
    let tl = latelist::build(&v.cid, &v.er, &v.rh, &es, &v.leaf_key, &v.term).unwrap();
    assert_eq!(tl, hx(&x["tl"]));
    assert_eq!(&tl[latelist::HEAD_LEN..tl.len() - 64], &hx(&x["ciphertext"])[..]);
    assert_eq!(&tl[tl.len() - 64..], &hx(&x["signature"])[..]);
    let pieces = latelist::cut(&tl).unwrap();
    let want: Vec<Vec<u8>> = x["pieces"].as_array().unwrap().iter().map(hx).collect();
    assert_eq!(pieces, want);
    assert_eq!(latelist::join(&pieces).unwrap(), tl);
    // the member: the chain from the first keying to the packet's epoch, under the term key
    let case = &v.v["V84_fail_closed"]["value"]["after a path rekey through node 2"];
    let run = replay(&v.cid, &v.term, case["steps"].as_array().unwrap());
    assert_eq!(
        run.tree
            .key_at(run.tree.capacity() + n(&x["late leaf"]) as u32, v.er.period)
            .unwrap()[..],
        v.leaf_key
    );
    let pk = v.term.public();
    let got = latelist::open(&member(&v, &pk), &tl, &headers(&v, &run)).unwrap();
    assert_eq!(got, es);
}

/// V82b: 900 entries fill the 64 KB class, five pieces of 12,288 B and one of 4,096; 901 are refused
#[test]
fn v82b_nine_hundred() {
    let v = v();
    let x = &v.v["V82b_late_list_900"]["value"];
    let p0 = n(&x["P0"]) as u32;
    let mut prev = [0u8; 32];
    let (mut hs, mut es) = (Vec::new(), Vec::new());
    for i in 0..=900u32 {
        let id = h(&[&b"latelist vectors synthetic epoch"[..], &i.to_be_bytes()]);
        let root = h(&[&b"latelist vectors synthetic root"[..], &i.to_be_bytes()]);
        hs.push(HeaderRef {
            id,
            replaces: prev,
            kind: if i == 0 { 3 } else { 1 },
            period: p0 + i,
            kcv: kcv(&root, &v.cid, p0 + i),
        });
        es.push(ListEntry {
            epoch: id,
            period: p0 + i,
            root: Zeroizing::new(root),
        });
        prev = id;
    }
    let er_b = hx(&x["ER"]);
    let er = Er {
        epoch: er_b[..32].try_into().unwrap(),
        period: u32::from_be_bytes(er_b[32..].try_into().unwrap()),
    };
    let tl = latelist::build(&v.cid, &er, &v.rh, &es[..900], &v.leaf_key, &v.term).unwrap();
    assert_eq!(tl.len(), 65_536);
    assert_eq!(h(&[&tl[..]]), a::<32>(&x["H(tl)"]));
    let pieces = latelist::cut(&tl).unwrap();
    for (p, w) in pieces.iter().zip(x["pieces"].as_array().unwrap()) {
        assert_eq!(p.len() as u64, n(&w["length"]));
        assert_eq!(h(&[p]), a::<32>(&w["H"]));
    }
    assert_eq!(pieces.len(), 6);
    let pk = v.term.public();
    let m = MemberInput {
        er: &er,
        ..member(&v, &pk)
    };
    let joined = latelist::join(&pieces).unwrap();
    assert_eq!(latelist::open(&m, &joined, &hs).unwrap(), es[..900]);
    assert_eq!(
        latelist::build(&v.cid, &er, &v.rh, &es, &v.leaf_key, &v.term).err(),
        Some(Error::Cap)
    );
}

/// V83: each refusal with its code; every list but the signature cases is sealed and signed as a good one
#[test]
fn v83_refusals() {
    let v = v();
    let case = &v.v["V84_fail_closed"]["value"]["after a path rekey through node 2"];
    let run = replay(&v.cid, &v.term, case["steps"].as_array().unwrap());
    let hs = headers(&v, &run);
    let pk = v.term.public();
    let m = member(&v, &pk);
    for c in v.v["V83_late_list_refusals"]["value"].as_array().unwrap() {
        let code = n(&c["refused"]) as u16;
        let got = match c.get("tl") {
            Some(tl) => latelist::open(&m, &hx(tl), &hs),
            None => {
                let skip: Vec<HeaderRef> = [0, 2, 3, 4, 5, 5].iter().map(|&i| hs[i].clone()).collect();
                latelist::open(&m, &hx(&v.v["V82_late_list"]["value"]["tl"]), &skip)
            }
        };
        assert_eq!(got.err().map(Error::code), Some(code), "{}", c["name"]);
    }
}

/// the keeper's refusals besides fail closed: history on, the term, the 14 days, the chain, the leaf, the cap
#[test]
fn keeper_refusals() {
    let v = v();
    let case = &v.v["V84_fail_closed"]["value"]["after a path rekey through node 2"];
    let mut run = replay(&v.cid, &v.term, case["steps"].as_array().unwrap());
    let t0 = first_time(&run);
    let ok = |run: &Run, now: u64| keeper(&v, run, case, now);
    assert!(ok(&run, t0 + latelist::KEEP_SECS - 1).is_ok());
    assert_eq!(ok(&run, t0 + latelist::KEEP_SECS).err(), Some(Error::Period));
    // the same bytes again: one LT seals one plaintext (1.2)
    assert_eq!(ok(&run, t0).unwrap(), ok(&run, t0 + 7).unwrap());
    let keep = run.records.clone();
    let mut with = |f: &dyn Fn(&mut Vec<Record>)| {
        let mut r = keep.clone();
        f(&mut r);
        run.records = r;
        let got = ok(&run, t0).err();
        run.records = keep.clone();
        got
    };
    assert_eq!(
        with(&|r| {
            r.remove(2);
        }),
        Some(Error::Prev)
    );
    assert_eq!(with(&|r| r.truncate(1)), Some(Error::Value));
    assert_eq!(with(&|r| r.truncate(5)), Some(Error::Epoch));
    assert_eq!(with(&|r| r.clear()), Some(Error::Value));
    assert_eq!(
        with(&|r| {
            r.remove(0);
        }),
        Some(Error::Value)
    );
    assert_eq!(with(&|r| r[2].pos.term = 2), Some(Error::Value));
    assert_eq!(with(&|r| r[1].signer = [9; 8]), Some(Error::Signer));
    assert_eq!(with(&|r| r[5].kind = 3), Some(Error::Value));
    assert_eq!(with(&|r| r[5].entry.epoch[0] ^= 1), Some(Error::Epoch));
    // a leaf that is not a member, a period below the join's
    let newest = run.wires.last().unwrap().id();
    let p = n(&case["packet period"]) as u32;
    let mut x = KeeperInput {
        tree: &run.tree,
        newest: &newest,
        term: &v.term,
        leaf: 6,
        request_hash: &v.rh,
        period: p,
        now: t0,
    };
    assert_eq!(
        latelist::keeper_list(&x, &run.records).err(),
        Some(Error::NotHeld)
    );
    x.leaf = 5;
    x.period = p - 1;
    assert_eq!(latelist::keeper_list(&x, &run.records).err(), Some(Error::Period));
    // a later period: the leaf key ticked, still a list
    x.period = p + 3;
    let later = latelist::keeper_list(&x, &run.records).unwrap();
    assert_ne!(later, hx(&v.v["V82_late_list"]["value"]["tl"]));
    // over 900 listed: no list
    let mut many = vec![run.records[0].clone(); 901];
    many.push(run.records[5].clone());
    x.period = p;
    assert_eq!(latelist::keeper_list(&x, &many).err(), Some(Error::Cap));
    // a record survives its bytes, and needs the root the header's KCV names
    for r in &run.records {
        assert_eq!(Record::parse(&r.encode()).unwrap(), *r);
    }
    assert_eq!(
        Record::of(&v.cid, &run.wires[1], &[7; 32]).err(),
        Some(Error::Kcv)
    );
}

/// the pieces: 1 to 6, all full but the last, at most 64 KB
#[test]
fn pieces() {
    let one = vec![1u8; 768];
    assert_eq!(latelist::cut(&one).unwrap(), vec![&one[..]]);
    let full = vec![2u8; 12_288];
    let p = latelist::cut(&full).unwrap();
    assert_eq!(p.len(), 1);
    let two = vec![3u8; 16_384];
    let p = latelist::cut(&two).unwrap();
    assert_eq!((p.len(), p[1].len()), (2, 4_096));
    assert_eq!(latelist::join(&p).unwrap(), two);
    assert_eq!(latelist::join(&[]).err(), Some(Error::Value));
    assert_eq!(
        latelist::join(&[&two[..4_096], &two[..12_288]]).err(),
        Some(Error::Value)
    );
    assert_eq!(latelist::join(&[&full[..], &[][..]]).err(), Some(Error::Value));
    let seven = vec![&full[..]; 7];
    assert_eq!(latelist::join(&seven).err(), Some(Error::Cap));
    let six = [
        &full[..],
        &full[..],
        &full[..],
        &full[..],
        &full[..],
        &full[..8_193],
    ];
    assert_eq!(latelist::join(&six).err(), Some(Error::Cap));
    assert_eq!(latelist::cut(&[]).err(), Some(Error::Value));
    assert_eq!(latelist::cut(&vec![0u8; 65_537]).err(), Some(Error::Cap));
}

/// history on: no late list (a joiner opens the links back to the first keying)
#[test]
fn history_on_is_unsupported() {
    let v = v();
    let input = RekeyInput {
        salt: [1; 16],
        prev: [2; 32],
        period: 0,
        back: None,
    };
    let fresh = vec![[3u8; 32]; 7];
    let (t, _) =
        KeeperTree::first_keying(v.cid, Mode::Private, History::On, 2, &[0], &fresh, &input).unwrap();
    let x = KeeperInput {
        tree: &t,
        newest: &[0; 32],
        term: &v.term,
        leaf: 0,
        request_hash: &v.rh,
        period: 0,
        now: 0,
    };
    assert_eq!(latelist::keeper_list(&x, &[]).err(), Some(Error::Unsupported));
}

/// two builds for one late join in one period with a path rekey between: the leaf key is the same, the ER is
/// not, so LT and the sealed bytes differ (LT binds ER; no key seals two plaintexts)
#[test]
fn two_builds_in_one_period_take_two_keys() {
    let v = v();
    let case = &v.v["V84_fail_closed"]["value"]["after a path rekey through node 2"];
    let mut run = replay(&v.cid, &v.term, case["steps"].as_array().unwrap());
    let p = n(&case["packet period"]) as u32;
    let leaf = n(&case["late leaf"]) as u32;
    let now = first_time(&run) + 3600;
    let first = keeper(&v, &run, case, now).unwrap();
    assert_eq!(first, hx(&v.v["V82_late_list"]["value"]["tl"]));
    let key_before = run.tree.key_at(run.tree.capacity() + leaf, p).unwrap();
    // another path rekey in the same period: leaf 2 removed, the late leaf untouched
    let last = run.wires.last().unwrap().clone();
    let fresh: Vec<[u8; 32]> = (0..3u8).map(|i| [0xd0 + i; 32]).collect();
    let input = RekeyInput {
        salt: [0x5a; 16],
        prev: last.id(),
        period: p,
        back: None,
    };
    let r = run.tree.remove(&[2], &fresh, &input).unwrap();
    let prefix = Prefix {
        etype: types::REKEY,
        flags: 0,
        cid: v.cid,
        pos: Pos::new(0, 1, last.header.prefix.pos.seq + 1),
        prev: last.id(),
        time: last.header.prefix.time + 60,
        epoch: last.id(),
        period: p,
        signer: v.term.kid(),
    };
    let e = entry::build(prefix, r.header(7, RA).encode(), &v.term, Trailer::default());
    run.records.push(Record::of(&v.cid, &e, &r.root).unwrap());
    run.wires.push(e);
    let key_after = run.tree.key_at(run.tree.capacity() + leaf, p).unwrap();
    assert_eq!(*key_before, *key_after);
    let second = keeper(&v, &run, case, now).unwrap();
    // one more entry, so another class or count: what matters is the key
    let er_of = |tl: &[u8]| {
        let mut r = kryfo_ktk::codec::Reader::new(&tl[33..33 + Er::LEN]);
        Er::read(&mut r).unwrap()
    };
    let (er1, er2) = (er_of(&first), er_of(&second));
    assert_ne!(er1, er2);
    assert_eq!(er1.period, er2.period);
    let lt1 = latelist::late_key(&key_before, &v.cid, &er1, &v.rh);
    let lt2 = latelist::late_key(&key_after, &v.cid, &er2, &v.rh);
    assert_eq!(*lt1, a::<32>(&v.v["V82_late_list"]["value"]["LT"]));
    assert_ne!(*lt1, *lt2);
    // no shared keystream: ct1 ^ ct2 is not pt1 ^ pt2 over the first block
    let listed = |k: usize| -> Vec<ListEntry> { run.records[..k].iter().map(|r| r.entry.clone()).collect() };
    let n = run.records.len();
    let (pt1, pt2) = (
        latelist::plaintext(&listed(n - 2)).unwrap(),
        latelist::plaintext(&listed(n - 1)).unwrap(),
    );
    let x = |a: &[u8], b: &[u8]| -> Vec<u8> { a.iter().zip(b).take(16).map(|(p, q)| p ^ q).collect() };
    let h = latelist::HEAD_LEN;
    assert_ne!(x(&first[h..], &second[h..]), x(&pt1, &pt2));
}
