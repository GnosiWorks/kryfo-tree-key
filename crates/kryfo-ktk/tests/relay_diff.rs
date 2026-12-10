//! the core's verdicts on the relay checker's differential corpus (relaycheck/diff_test.go). KTK_DIFF_CORPUS
//! names the corpus and KTK_DIFF_OUT the file the verdicts go to; without them there is nothing to do.

use kryfo_ktk::descriptor::Descriptor;
use kryfo_ktk::digest::DigestHeader;
use kryfo_ktk::door::DoorContent;
use kryfo_ktk::entry::Entry;
use kryfo_ktk::evidence::Evidence;
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::heartbeat::Heartbeat;
use kryfo_ktk::label::{h, kid};
use kryfo_ktk::owner::{self, Genesis, Rotation, Transfer};
use kryfo_ktk::part::{self, Held, Part};
use kryfo_ktk::rekey::RekeyHeader;
use kryfo_ktk::sig;
use kryfo_ktk::term::{LostReport, TermStart, Vote};
use kryfo_ktk::{Error, Result};
use serde_json::{Value, json};

fn code(r: Result<()>) -> u16 {
    r.err().map(Error::code).unwrap_or(0)
}

fn a32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

/// the V5 community, term key 1, and the step below count 1: c_1, the genesis id, O_0
struct Ctx {
    cid: [u8; 32],
    tk1: [u8; 32],
    c1: [u8; 32],
    gid: [u8; 32],
    o0: [u8; 32],
    p: Parts,
}

/// the tree of vectors/parts/parts.json: its rekeys held, term key 1, the top parts 0 of the remove rekey (E2)
/// and of the 03:00 running digest, the parts the harness checks against them, the two rekeys' roots
struct Parts {
    cid: [u8; 32],
    tk1: [u8; 32],
    rekeys: Vec<([u8; 32], RekeyHeader)>,
    top_e2: Vec<u8>,
    b16_e2: Vec<u8>,
    top_d3: Vec<u8>,
    list_d3: Vec<u8>,
    root_e1: [u8; 32],
    root_e2: [u8; 32],
}

impl Held for Parts {
    fn rekey(&self, id: &[u8; 32]) -> Option<(RekeyHeader, [u8; 32])> {
        self.rekeys
            .iter()
            .find(|x| x.0 == *id)
            .map(|x| (x.1.clone(), self.tk1))
    }
    fn term_key(&self, rotations: u16, term: u32, signer: &[u8; 8]) -> Option<[u8; 32]> {
        (rotations == 0 && term == 1 && kid(&self.tk1) == *signer).then_some(self.tk1)
    }
}

impl Parts {
    fn load(tk1: [u8; 32]) -> Parts {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/parts/parts.json");
        let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let x = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
        let c = &v["chain"]["value"];
        let rekeys = c["entries (genesis, owner start, first keying, requests, checkpoint, remove, join)"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Entry::parse(&x(&e["wire"])).unwrap())
            .filter(|e| e.header.prefix.etype == 0x0A)
            .map(|e| (e.id(), RekeyHeader::parse(&e.body).unwrap()))
            .collect();
        let v23 = &v["V23_parts"]["value"];
        let e2 = &v23["remove leaves 64 and 200 (E2)"];
        let d3 = &v["V22b_running_digests"]["value"]["hour 3"]["parts"];
        Parts {
            cid: a32(&x(&c["cid (V28, history off)"])),
            tk1,
            rekeys,
            top_e2: x(&e2["parts"][0]),
            b16_e2: x(&e2["parts"][1]),
            top_d3: x(&d3[0]),
            list_d3: x(&d3[2]),
            root_e1: a32(&x(&v23["first keying (E1)"]["parts root"])),
            root_e2: a32(&x(&e2["parts root"])),
        }
    }

    fn verdict(&self, kind: &str, b: &[u8]) -> Result<()> {
        self.checked(kind, b).map(|_| ())
    }

    /// a part check's result, None for the kinds that are not one
    fn check(&self, kind: &str, b: &[u8]) -> Option<Result<part::Checked>> {
        let c = &self.cid;
        Some(match kind {
            "part alone" => part::check(b, None, c, self),
            "part e2" => part::check(b, Some(&self.top_e2), c, self),
            "top e2" => part::check(&self.b16_e2, Some(b), c, self),
            "part d3" => part::check(b, Some(&self.top_d3), c, self),
            "top d3" => part::check(&self.list_d3, Some(b), c, self),
            _ => return None,
        })
    }

    fn checked(&self, kind: &str, b: &[u8]) -> Result<()> {
        if let Some(r) = self.check(kind, b) {
            return r.map(|_| ());
        }
        match kind {
            "part" => Part::parse(b).map(|_| ()),
            "digest header" => DigestHeader::parse(b).map(|_| ()),
            "leaf list e1" => part::parse_leaf_list(b, &self.root_e1, 65).map(|_| ()),
            "leaf list e2" => part::parse_leaf_list(b, &self.root_e2, 3).map(|_| ()),
            _ => panic!("no kind {kind}"),
        }
    }
}

fn verdict(kind: &str, b: &[u8], x: &Ctx) -> u16 {
    let (cid, tk1) = (&x.cid, &x.tk1);
    code(match kind {
        "entry" => Entry::parse(b).map(|_| ()),
        "insert" => Store::new(*cid).insert(b).map(|_| ()),
        "genesis" => Genesis::parse(b).map(|_| ()),
        "rotation" => Rotation::parse(b).map(|_| ()),
        "start" => TermStart::parse(b).map(|_| ()),
        "vote" => Vote::parse(b).map(|_| ()),
        "lost" => LostReport::parse(b).map(|_| ()),
        "evidence" => Evidence::parse(b).map(|_| ()),
        "evidence tk1" => Evidence::parse(b).and_then(|e| e.check_entries(tk1)),
        "heartbeat" => Heartbeat::parse(b).map(|_| ()),
        "door" => DoorContent::parse(b).map(|_| ()),
        "rekey" => RekeyHeader::parse(b).map(|_| ()),
        "descriptor" => Descriptor::parse(b).map(|_| ()),
        "transfer" => Transfer::parse(b).map(|_| ()),
        "transfer alone" => Entry::parse(b).and_then(|e| owner::check_transfer_alone(&e, cid).map(|_| ())),
        "transfer pinned" => Entry::parse(b)
            .and_then(|e| owner::check_transfer_pinned(&e, cid, &x.c1, &x.gid, &x.o0).map(|_| ())),
        "evidence steps" => Evidence::parse(b).and_then(|e| e.owner_steps().map(|_| ())),
        "sig" if b.len() < 96 => Err(Error::Truncated),
        "sig" => sig::verify_raw(
            &a32(&b[..32]),
            &b[96..],
            &<[u8; 64]>::try_from(&b[32..96]).unwrap(),
        ),
        "key" if b.len() != 32 => Err(Error::KeyAtIssue),
        "key" => sig::check_key(&a32(b)),
        k if k.starts_with("part")
            || k.starts_with("top")
            || k.starts_with("leaf list")
            || k == "digest header" =>
        {
            x.p.verdict(k, b)
        }
        _ => panic!("no kind {kind}"),
    })
}

fn state(s: &Store, now: u64) -> Value {
    let Some(st) = resolve(s, now) else {
        return json!({});
    };
    json!({
        "path": st.path.iter().map(hex::encode).collect::<Vec<_>>(),
        "head": hex::encode(st.head.id),
        "disputed": st.disputed,
        "fork_at": st.fork_at,
        "term_start": st.term_start.map(hex::encode),
        "settled": st.settled.map(|x| hex::encode(x.id)),
        "dispute": st.dispute.iter().map(hex::encode).collect::<Vec<_>>(),
        "frozen": st.frozen,
    })
}

fn item_hash(it: &Value) -> String {
    let mut b = Vec::new();
    b.extend_from_slice(it["k"].as_str().unwrap().as_bytes());
    b.extend_from_slice(it["x"].as_str().unwrap_or("").as_bytes());
    for o in it["o"].as_array().into_iter().flatten() {
        b.extend_from_slice(o.as_str().unwrap().as_bytes());
    }
    hex::encode(&h(&[b.as_slice()])[..8])
}

/// the V5 community the corpus items are checked against
fn ctx() -> Ctx {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/vectors-0.2.json");
    let v: Value = serde_json::from_slice(&std::fs::read(dir).unwrap()).unwrap();
    let field = |a: &str, b: &str| a32(&hex::decode(v[a]["value"][b].as_str().unwrap()).unwrap());
    Ctx {
        cid: field("genesis", "cid"),
        tk1: field("keys", "term key 1"),
        c1: field("owner_chain", "c_1"),
        gid: field("genesis", "entry id"),
        o0: field("keys", "O_0"),
        p: Parts::load(field("keys", "term key 1")),
    }
}

/// the core's verdict on one corpus item, as relaycheck/diff_test.go reads it
fn answer(it: &Value, x: &Ctx) -> Value {
    let k = it["k"].as_str().unwrap();
    let hsh = item_hash(it);
    if k == "held" {
        let c = it["c"].as_str().map_or(x.cid, |c| a32(&hex::decode(c).unwrap()));
        let mut s = Store::new(c);
        // go leaves out empty fields
        let add: Vec<u16> = it["o"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|o| code(s.insert(&hex::decode(o.as_str().unwrap()).unwrap()).map(|_| ())))
            .collect();
        let now = it["now"].as_u64().unwrap_or(0);
        return json!({"h": hsh, "v": 0, "add": add, "state": state(&s, now)});
    }
    let b = hex::decode(it["x"].as_str().unwrap_or("")).unwrap();
    // go leaves out a false pending
    let pending = matches!(x.p.check(k, &b), Some(Ok(c)) if c.is_pending());
    if pending {
        json!({"h": hsh, "v": verdict(k, &b, x), "p": true})
    } else {
        json!({"h": hsh, "v": verdict(k, &b, x)})
    }
}

#[test]
fn relay_diff_verdicts() {
    let (Ok(corpus), Ok(out)) = (std::env::var("KTK_DIFF_CORPUS"), std::env::var("KTK_DIFF_OUT")) else {
        return;
    };
    let x = ctx();
    let items: Vec<Value> = serde_json::from_slice(&std::fs::read(corpus).unwrap()).unwrap();
    let res: Vec<Value> = items.iter().map(|it| answer(it, &x)).collect();
    std::fs::write(out, serde_json::to_vec(&res).unwrap()).unwrap();
}

/// the live differential fuzzer's helper (relaycheck/difffuzz_test.go): corpus items as json lines on fd 3,
/// one verdict line each on fd 4, until fd 3 ends. only with KTK_DIFF_HELPER set; a panic ends the process,
/// which the fuzzer reports with the input
#[test]
fn relay_diff_helper() {
    use std::io::{BufRead, Write};
    if std::env::var_os("KTK_DIFF_HELPER").is_none() {
        return;
    }
    let x = ctx();
    let r = std::io::BufReader::new(std::fs::File::open("/dev/fd/3").unwrap());
    let mut w = std::io::BufWriter::new(std::fs::OpenOptions::new().write(true).open("/dev/fd/4").unwrap());
    for line in r.lines() {
        let it: Value = serde_json::from_str(&line.unwrap()).unwrap();
        serde_json::to_writer(&mut w, &answer(&it, &x)).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }
}
