//! V89 and V90 (vectors/seed/seed.json): evidence above a carried transfer, and outside signatures under the
//! owner key of a descriptor, checked by the core against the bytes relaycheck and the python model made
mod common;

use common::*;
use kryfo_ktk::descriptor::Descriptor;
use kryfo_ktk::entry::{self, Entry, Prefix, Trailer, types};
use kryfo_ktk::evidence::{self, Evidence, Kind};
use kryfo_ktk::fork::{Store, resolve};
use kryfo_ktk::label::{h, kid};
use kryfo_ktk::owner::{Rotation, Transfer};
use kryfo_ktk::sig::{self, Keypair};
use kryfo_ktk::types::{Head, Pos};
use kryfo_ktk::{Error, Result};
use serde_json::Value;

fn seed() -> Value {
    load("seed/seed.json")
}

fn nine() -> Value {
    load("vectors-0.9.json")
}

fn v47() -> Descriptor {
    Descriptor::parse(&hx(&nine()["V47_descriptor_transfer"]["value"]["descriptor"])).unwrap()
}

/// the transfer at count 2 rebuilt from its inputs: rotation 2's first three fields, based on the pin of the
/// V44 transfer, signed by s'_1
fn transfer_at_2(x: &Value) -> Entry {
    let v44 = &nine()["V44_owner_transfer"]["value"];
    let inp = &x["inputs"];
    let rot2 = Entry::parse(&hx(&v44["rotation 2"]["wire"])).unwrap();
    let r = Rotation::parse(&rot2.body).unwrap();
    let xt = Entry::parse(&hx(&v44["transfer"]["wire"])).unwrap();
    let pin = xt.trailer.pin.as_deref().unwrap();
    let t = Transfer {
        revealed: r.owner_key,
        pq: r.pq,
        next: r.next,
        base: Head {
            pos: pin.pos(),
            id: pin.id(),
        },
        predecessor: xt.id(),
        new_owner: Keypair::from_seed(&a32(&inp["new owner key seed"])).public(),
        new_head: a32(&inp["new head"]),
        new_salt: hx(&inp["new salt"]).try_into().unwrap(),
    };
    let prefix = Prefix {
        etype: types::TRANSFER,
        flags: 0,
        cid: xt.header.prefix.cid,
        pos: Pos::new(2, 0, 0),
        prev: xt.id(),
        time: inp["time"].as_u64().unwrap(),
        epoch: [0u8; 32],
        period: 0,
        signer: kid(&r.owner_key),
    };
    let s1 = Keypair::from_seed(&a32(&v44["new chain"]["s'_1"]));
    assert_eq!(s1.public(), r.owner_key);
    entry::build(prefix, t.encode(), &s1, Trailer::default())
}

#[test]
fn v89_bytes_from_the_core() {
    let x = &seed()["V89_evidence_above_transfer"]["value"];
    let v44 = &nine()["V44_owner_transfer"]["value"];
    let tr = transfer_at_2(x);
    assert_eq!(tr.encode(), hx(&x["transfer at count 2"]["wire"]));
    assert_eq!(tr.id().to_vec(), hx(&x["transfer at count 2"]["entry id"]));
    let rot2 = hx(&v44["rotation 2"]["wire"]);
    let (mut a, mut b) = (tr.encode(), rot2);
    if Entry::parse(&a).unwrap().id() > Entry::parse(&b).unwrap().id() {
        core::mem::swap(&mut a, &mut b);
    }
    let ev = evidence::encode(Kind::OwnerSteps, &tr.header.prefix.cid, &a, &b);
    assert_eq!(ev, hx(&x["evidence"]));
    assert_eq!(ev.len() as u64, x["evidence length"].as_u64().unwrap());
    assert_eq!(h(&[&ev]).to_vec(), hx(&x["sha-256"]));
}

/// the core holds the chain the descriptor stands for: the V44 transfer with its pin. evidence at count 2 is
/// checked on the step below it and freezes, as relaycheck's seeded chain does
#[test]
fn v89_verdicts_on_the_core() {
    let x = &seed()["V89_evidence_above_transfer"]["value"];
    let rel = &x["relay"];
    let v44 = &nine()["V44_owner_transfer"]["value"];
    let d = v47();
    let ev = hx(&x["evidence"]);
    let now = x["inputs"]["now"].as_u64().unwrap();
    let e = Evidence::parse(&ev).unwrap();
    // the step below count 2: c'_1 in force, the transfer id, O'_0
    let xt = Entry::parse(&hx(&v44["transfer"]["wire"])).unwrap();
    let nc = &v44["new chain"];
    e.check_owner_steps(&a32(&nc["c'_1"]), &[xt.id()], &a32(&nc["O'_0"]))
        .unwrap();
    // on the old line (O_1, c_2 and the genesis below) it is not evidence of anything held
    let oc = &load("vectors-0.2.json")["owner_chain"]["value"];
    assert!(
        e.check_owner_steps(&a32(&oc["c_2"]), &[d.genesis.id()], &a32(&oc["O_1"]))
            .is_err()
    );

    let start = hx(&load("vectors-0.2.json")["owner_term_start"]["value"]["wire"]);
    let chain = |with_transfer: bool| {
        let mut s = Store::new(d.cid);
        s.insert(&d.genesis.encode()).unwrap();
        s.insert(&start).unwrap();
        if with_transfer {
            s.insert(&xt.encode()).unwrap();
        } else {
            // the descriptor's copy has no pin: the control stream refuses it, as relaycheck's Add does
            assert!(s.insert(&d.rotations[0].encode()).is_err());
        }
        s.insert(&d.starts[0].encode()).ok();
        s
    };

    let mut s = chain(true);
    let before = resolve(&s, now).unwrap();
    assert_eq!(before.frozen, rel["seeded, frozen before"].as_bool().unwrap());
    s.insert_evidence(&ev).unwrap();
    let st = resolve(&s, now).unwrap();
    assert_eq!(st.frozen, rel["seeded, frozen after"].as_bool().unwrap());
    assert_eq!(
        st.term_start.is_some(),
        rel["seeded, term start held"].as_bool().unwrap()
    );
    assert_eq!(st.evidence, vec![hx(&rel["seeded, owner evidence"])]);

    // without the transfer the line stops at count 0: the steps do not freeze it (relaycheck: NotHeld)
    let mut u = chain(false);
    let _ = u.insert_evidence(&ev);
    let ust = resolve(&u, now).unwrap();
    assert!(!ust.frozen);
    assert_eq!(rel["unseeded"].as_str().unwrap(), "NotHeld");

    // the last byte flipped: refused before it is evidence
    let mut tamp = ev.clone();
    *tamp.last_mut().unwrap() ^= 1;
    assert_eq!(
        Evidence::parse(&tamp)
            .and_then(|e| e.owner_steps().map(|_| ()))
            .err()
            .map(Error::code),
        Some(error_code(rel["seeded, last byte flipped"].as_str().unwrap()))
    );
}

fn error_code(name: &str) -> u16 {
    match name {
        "Truncated" => 1,
        "Trailing" => 2,
        "Cap" => 3,
        "Value" => 6,
        "Signature" => 14,
        "NotHeld" => 29,
        _ => panic!("no code {name}"),
    }
}

fn outside_ok(r: Result<()>) -> &'static str {
    match r {
        Ok(()) => "ok",
        Err(Error::Signature) => "Signature",
        Err(Error::Value) => "Value",
        Err(Error::Cap) => "Cap",
        Err(_) => "other",
    }
}

/// O(r) of a descriptor at its carried count r, as 11.4 reads it: O_0 with no step, else the newest step's
/// revealed key (rotation) or new owner key (transfer)
fn owner_key(d: &Descriptor) -> (u16, [u8; 32]) {
    match d.rotations.last() {
        None => (0, a32_slice(&d.genesis.body[..32])),
        Some(e) if e.etype() == types::ROTATION => {
            (e.pos().rotations, Rotation::parse(&e.body).unwrap().owner_key)
        }
        Some(e) => (e.pos().rotations, Transfer::parse(&e.body).unwrap().new_owner),
    }
}

fn a32_slice(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

/// the core's side of VerifyOutside: the two outside labels only, 64 KiB before the signature, SIG-1 under O(r)
fn verify_outside(d: &Descriptor, label: &str, msg: &[u8], sg: &[u8]) -> Result<()> {
    if label != "discover listing" && label != "discover withdraw" {
        return Err(Error::Value);
    }
    if msg.len() > 65_536 {
        return Err(Error::Cap);
    }
    let sg: [u8; 64] = sg.try_into().map_err(|_| Error::Signature)?;
    sig::verify(&owner_key(d).1, label, msg, &sg)
}

#[test]
fn v90_outside_signatures_on_the_core() {
    let x = &seed()["V90_outside_signatures"]["value"];
    let descs = &x["descriptors"];
    let desc = |k: &str| Descriptor::parse(&hx(&descs[k]["bytes"])).unwrap();
    for (k, dv) in descs.as_object().unwrap() {
        let (r, key) = owner_key(&desc(k));
        assert_eq!(u64::from(r), dv["count"].as_u64().unwrap(), "{k}");
        assert_eq!(key.to_vec(), hx(&dv["owner key"]), "{k}");
    }
    let mut n = 0;
    for c in x["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let d = desc(c["descriptor"].as_str().unwrap());
        let msg = match &c["message"] {
            Value::String(_) => hx(&c["message"]),
            m => {
                // a long message as its head (cid, r), fill byte and length
                let mut b = hx(&m["head"]);
                b.resize(
                    m["length"].as_u64().unwrap() as usize,
                    m["fill"].as_u64().unwrap() as u8,
                );
                b
            }
        };
        let label = c["label"].as_str().unwrap();
        let sg = hx(&c["signature"]);
        // the count inside the signed bytes, compared by the verifier (11.4): below refused, above held
        let r = u16::from_be_bytes([msg[32], msg[33]]);
        let have = owner_key(&d).0;
        let got = if msg[..32] != d.cid {
            "Cid"
        } else if r < have {
            "refused"
        } else if r > have {
            "held"
        } else {
            outside_ok(verify_outside(&d, label, &msg, &sg))
        };
        assert_eq!(got, c["verdict"].as_str().unwrap(), "{name}");
        n += 1;
    }
    assert!(n >= 12);
}
