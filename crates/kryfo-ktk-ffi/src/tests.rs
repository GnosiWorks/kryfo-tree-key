//! tests through the c abi: every call is made through its exported symbol, its output read back and freed

use std::ptr;

use ktk::entry::{self, Entry, Prefix, Trailer, types};
use ktk::label::h;
use ktk::owner::{self, Genesis};
use ktk::sig::Keypair;
use ktk::term::{self, OwnerFields, Reason, StartHeader, TermStart};
use ktk::tree::{History, KeeperTree, MemberPath, Mode, RekeyInput};
use ktk::types::{Head, Pos};
use serde_json::Value;

use crate::wire::{Reader, Writer};
use crate::*;

pub(crate) type Ext = unsafe extern "C" fn(*const u8, usize, *mut *mut u8, *mut usize) -> i32;

/// the input in a heap block of its own whose last byte ends a 16 byte tag granule, so under heap tagging
/// (mtecheck.sh) a read one byte past the end leaves the block and traps. the bytes start at the offset
pub(crate) fn tail_aligned(inp: &[u8]) -> (Vec<u8>, usize) {
    let pad = inp.len().wrapping_neg() & 15;
    let mut b = Vec::with_capacity(pad + inp.len());
    b.resize(pad, 0);
    b.extend_from_slice(inp);
    (b, pad)
}

/// one call through the abi: the output copied out and freed, or the code
pub(crate) fn ffi(f: Ext, inp: &[u8]) -> Result<Vec<u8>, i32> {
    let mut p: *mut u8 = ptr::null_mut();
    let mut n = 0usize;
    let (buf, at) = tail_aligned(inp);
    let inp = &buf[at..];
    // SAFETY: inp is a live slice, p and n are writable locals
    let rc = unsafe { f(inp.as_ptr(), inp.len(), &mut p, &mut n) };
    cover(f, rc);
    if rc != KTK_OK {
        assert!(p.is_null() && n == 0, "an error hands out no buffer");
        return Err(rc);
    }
    if p.is_null() {
        assert_eq!(n, 0);
        return Ok(Vec::new());
    }
    // SAFETY: on success p holds n bytes made by the call
    let v = unsafe { std::slice::from_raw_parts(p, n) }.to_vec();
    // SAFETY: p and n as the call handed them out, freed once
    unsafe { ktk_free(p, n) };
    Ok(v)
}

/// with MTECHECK_COVER set, a successful call appends its function's offset from ktk_free to that file, so
/// mtecheck.sh can name every export that never succeeded
fn cover(f: Ext, rc: i32) {
    use std::io::Write;
    let Some(path) = std::env::var_os("MTECHECK_COVER") else {
        return;
    };
    if rc != KTK_OK {
        return;
    }
    let base = ktk_free as unsafe extern "C" fn(*mut u8, usize) as usize;
    let line = format!("{}\n", (f as usize).wrapping_sub(base) as isize);
    let file = std::fs::OpenOptions::new().append(true).create(true).open(path);
    file.and_then(|mut h| h.write_all(line.as_bytes()))
        .expect("cover file");
}

/// every top level field of an output
pub(crate) fn fields(b: &[u8]) -> Vec<Vec<u8>> {
    let mut r = Reader::new(b);
    let mut out = Vec::new();
    while let Ok(f) = r.bytes() {
        out.push(f.to_vec());
    }
    r.end().expect("fields only");
    out
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn a32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

pub(crate) fn load(name: &str) -> Value {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

const T1: u64 = 1_795_000_000;

/// the V2 chain: genesis, owner start (0, 1), rekey E1 (0, 1, 1)
pub(crate) struct V2 {
    pub(crate) cid: [u8; 32],
    pub(crate) genesis: Entry,
    pub(crate) start: Entry,
    pub(crate) rekey: Entry,
    pub(crate) tk1: Keypair,
    pub(crate) adm: Vec<Keypair>,
    log: [u8; 32],
}

pub(crate) fn v2() -> V2 {
    let v = load("vectors-0.2.json");
    let k = &v["keys"]["value"];
    let o0 = Keypair::from_seed(&a32(&hx(&k["O_0 seed"])));
    let tk1 = Keypair::from_seed(&a32(&hx(&k["term key 1 seed"])));
    let adm: Vec<Keypair> = k["admin seeds K,A,B,C"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Keypair::from_seed(&a32(&hx(s))))
        .collect();
    let g = Genesis::parse(&hx(&v["genesis"]["value"]["body"])).unwrap();
    let genesis = owner::build_genesis(&g, &o0);
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: adm[0].public(),
        term_key: tk1.public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![adm[1].public(), adm[2].public(), adm[3].public()],
        }),
    };
    let sh = StartHeader {
        cid: g.cid(),
        rotations: 0,
        term: 1,
        base: genesis.id(),
        time: T1,
        epoch: [0; 32],
        period: 0,
    };
    let start = term::build_owner_start(&sh, &ts, &o0);
    let r = &v["rekey"]["value"];
    let mut w = hx(&r["header"]);
    w.extend(hx(&r["body"]));
    w.extend(hx(&r["signature"]));
    w.extend([0, 0]);
    let rekey = Entry::parse(&w).unwrap();
    V2 {
        cid: g.cid(),
        genesis,
        start,
        rekey,
        tk1,
        adm,
        log: a32(&hx(&v["key_schedule_E1"]["value"]["log"])),
    }
}

fn insert(cid: &[u8; 32], blob: &[u8], now: u64, wires: &[Vec<u8>], ev: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let inp = Writer::default()
        .bytes(cid)
        .bytes(blob)
        .u64(now)
        .list(wires.iter().map(|x| x.as_slice()))
        .list(ev.iter().map(|x| x.as_slice()))
        .done();
    fields(&ffi(ktk_store_insert, &inp).unwrap())
}

#[test]
fn abi_and_version() {
    assert_eq!(ktk_abi_version(), KTK_ABI_VERSION);
    let f = fields(&ffi(ktk_version, &[]).unwrap());
    assert_eq!(u32le(&f[0]), KTK_ABI_VERSION);
    assert_eq!(u32le(&f[1]), KTK_PROTOCOL_VERSION);
    assert_eq!(f[2], env!("CARGO_PKG_VERSION").as_bytes());
    // the call takes nothing
    assert_eq!(ffi(ktk_version, &[0, 0, 0, 0]), Err(KTK_ERR_FRAMING));
}

#[test]
fn codes_are_the_spec_table() {
    use ktk::Error as E;
    let all = [
        (E::Truncated, KTK_ERR_TRUNCATED),
        (E::Trailing, KTK_ERR_TRAILING),
        (E::Cap, KTK_ERR_CAP),
        (E::Version, KTK_ERR_VERSION),
        (E::Reserved, KTK_ERR_RESERVED),
        (E::Value, KTK_ERR_VALUE),
        (E::Text, KTK_ERR_TEXT),
        (E::Order, KTK_ERR_ORDER),
        (E::Tag, KTK_ERR_TAG),
        (E::RefusedType, KTK_ERR_REFUSED_TYPE),
        (E::UnknownType, KTK_ERR_UNKNOWN_TYPE),
        (E::Cid, KTK_ERR_CID),
        (E::Body, KTK_ERR_BODY),
        (E::Signature, KTK_ERR_SIGNATURE),
        (E::KeyAtIssue, KTK_ERR_KEY_AT_ISSUE),
        (E::Signer, KTK_ERR_SIGNER),
        (E::Position, KTK_ERR_POSITION),
        (E::Prev, KTK_ERR_PREV),
        (E::Epoch, KTK_ERR_EPOCH),
        (E::Period, KTK_ERR_PERIOD),
        (E::Commitment, KTK_ERR_COMMITMENT),
        (E::Predecessor, KTK_ERR_PREDECESSOR),
        (E::TermStart, KTK_ERR_TERM_START),
        (E::Votes, KTK_ERR_VOTES),
        (E::Trigger, KTK_ERR_TRIGGER),
        (E::Trailer, KTK_ERR_TRAILER),
        (E::Padding, KTK_ERR_PADDING),
        (E::Aead, KTK_ERR_AEAD),
        (E::NotHeld, KTK_ERR_NOT_HELD),
        (E::Unsupported, KTK_ERR_UNSUPPORTED),
        (E::Evidence, KTK_ERR_EVIDENCE),
        (E::Blob, KTK_ERR_BLOB),
        (E::NotNewer, KTK_ERR_NOT_NEWER),
        (E::Kcv, KTK_ERR_KCV),
        (E::Kem, KTK_ERR_KEM),
    ];
    for (i, (e, c)) in all.iter().enumerate() {
        assert_eq!(i32::from(e.code()), *c);
        assert_eq!(*c, i as i32 + 1);
        assert_eq!(Code::from(*e).0, *c);
    }
}

fn boom(_: &[u8]) -> Result<Out, Code> {
    panic!("a value that must not leave")
}

fn huge(_: &[u8]) -> Result<Out, Code> {
    Ok(zeroize::Zeroizing::new(vec![1u8; KTK_MAX_OUTPUT + 1]))
}

fn empty(_: &[u8]) -> Result<Out, Code> {
    Ok(zeroize::Zeroizing::new(Vec::new()))
}

/// reads one byte past its input, the bug mtecheck.sh has to catch
fn past_end(inp: &[u8]) -> Result<Out, Code> {
    // SAFETY: none, on purpose: only the mtecheck plant calls this, where the read must trap
    let b = unsafe { inp.as_ptr().add(inp.len()).read_volatile() };
    Ok(zeroize::Zeroizing::new(vec![b]))
}

/// the checks behind mtecheck.sh, a no-op without MTECHECK. on: heap pointers carry tags.
/// plant: a read one byte past a 33 byte input through `call`, which has to trap
#[test]
fn mte_probes() {
    match std::env::var("MTECHECK").as_deref() {
        Ok("on") => {
            let held: Vec<Box<[u8; 24]>> = (0..8).map(|_| Box::new([0u8; 24])).collect();
            let tags: Vec<usize> = held
                .iter()
                .map(|b| ((&raw const **b as usize) >> 56) & 15)
                .collect();
            assert!(
                tags.iter().any(|&t| t != 0),
                "heap pointers carry no tags: {tags:?}"
            );
        }
        Ok("plant") => {
            let (buf, at) = tail_aligned(&[7u8; 33]);
            let (mut p, mut n) = (ptr::null_mut(), 0usize);
            // SAFETY: a live slice and writable slots; the op itself reads past the end on purpose
            let rc = unsafe { call(past_end, buf[at..].as_ptr(), 33, &mut p, &mut n) };
            panic!("the read past the end did not trap (rc {rc})");
        }
        _ => {}
    }
}

#[test]
fn boundary_pointers_lengths_panics() {
    let mut p: *mut u8 = ptr::dangling_mut();
    let mut n = 7usize;
    let cid = [1u8; 36];
    // SAFETY: each case passes pointers the contract allows, or null where the call must refuse
    unsafe {
        assert_eq!(
            ktk_store_new(cid.as_ptr(), cid.len(), ptr::null_mut(), &mut n),
            KTK_ERR_FRAMING
        );
        assert_eq!(
            ktk_store_new(cid.as_ptr(), cid.len(), &mut p, ptr::null_mut()),
            KTK_ERR_FRAMING
        );
        assert_eq!(ktk_store_new(ptr::null(), 5, &mut p, &mut n), KTK_ERR_FRAMING);
        assert!(p.is_null() && n == 0, "slots are cleared before any refusal");
        assert_eq!(ktk_store_new(ptr::null(), 0, &mut p, &mut n), KTK_ERR_FRAMING);
        // over the cap: refused on the length alone, the pointer is never read
        let far: *const u8 = ptr::dangling();
        assert_eq!(ktk_store_new(far, KTK_MAX_INPUT + 1, &mut p, &mut n), KTK_ERR_CAP);
        assert_eq!(ktk_store_new(far, usize::MAX, &mut p, &mut n), KTK_ERR_CAP);
        assert!(p.is_null() && n == 0);
        ktk_free(ptr::null_mut(), 99);
        assert_eq!(call(boom, cid.as_ptr(), cid.len(), &mut p, &mut n), KTK_ERR_PANIC);
        assert!(p.is_null() && n == 0);
        assert_eq!(call(huge, ptr::null(), 0, &mut p, &mut n), KTK_ERR_OUTPUT_CAP);
        assert!(p.is_null() && n == 0);
        assert_eq!(call(empty, ptr::null(), 0, &mut p, &mut n), KTK_OK);
        assert!(p.is_null() && n == 0);
    }
    // a length field past the end, a short cid, bytes left over
    let mut bad = Writer::default().bytes(&[1u8; 32]).done().to_vec();
    bad[0] = 0xff;
    assert_eq!(ffi(ktk_store_new, &bad), Err(KTK_ERR_FRAMING));
    let short = Writer::default().bytes(&[1u8; 31]).done();
    assert_eq!(ffi(ktk_store_new, &short), Err(KTK_ERR_FRAMING));
    let mut long = Writer::default().bytes(&[1u8; 32]).done().to_vec();
    long.push(0);
    assert_eq!(ffi(ktk_store_new, &long), Err(KTK_ERR_FRAMING));
}

#[test]
fn chain_insert_and_state_match_the_core() {
    let c = v2();
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let wires: Vec<Vec<u8>> = [&c.genesis, &c.start, &c.rekey]
        .iter()
        .map(|e| e.encode())
        .collect();
    let now = T1 + 3600;
    let out = insert(&c.cid, &blob, now, &wires, &[]);
    assert_eq!(out[1], vec![0, 0, 0, 0, 0, 0], "three new objects");
    let view = fields(&out[2]);
    assert_eq!(u32le(&view[0]), 1);
    // the core on the same objects
    let mut s = ktk::fork::Store::new(c.cid);
    for w in &wires {
        s.insert(w).unwrap();
    }
    let st = ktk::fork::resolve(&s, now).unwrap();
    assert_eq!(view[1], st.genesis);
    assert_eq!(view[2], st.head.pos.bytes());
    assert_eq!(view[3], st.head.id);
    assert_eq!(view[3], c.rekey.id());
    assert_eq!(view[5], c.tk1.public());
    assert_eq!(view[6], c.adm[0].public());
    assert_eq!(view[7], st.voters.as_flattened());
    assert_eq!(view[8], c.rekey.id(), "the epoch in force is E1");
    assert_eq!(u32le(&view[13]), 0, "no flags");
    assert_eq!(u32le(&view[16]), 0);
    assert_eq!(view[17], st.owners.keys[0]);
    // the same objects again are duplicates; junk is refused with a code; a stranger's cid too
    let mut junk = c.start.encode();
    junk[200] ^= 1;
    let again = insert(&c.cid, &out[0], now, &[wires[1].clone(), junk], &[]);
    assert_eq!(again[1][..2], [2, 0]);
    assert_eq!(again[1][2], 3);
    assert!((1..=35).contains(&again[1][3]));
    // the blob read again gives the same view
    let st2 = ffi(
        ktk_store_state,
        &Writer::default().bytes(&c.cid).bytes(&again[0]).u64(now).done(),
    )
    .unwrap();
    assert_eq!(st2, out[2]);
    // a blob under another cid is refused
    let other = Writer::default()
        .bytes(&[9u8; 32])
        .bytes(&again[0])
        .u64(now)
        .done();
    assert_eq!(ffi(ktk_store_state, &other), Err(KTK_ERR_BLOB));
    // no genesis yet: no state
    let empty = ffi(
        ktk_store_state,
        &Writer::default().bytes(&c.cid).bytes(&blob).u64(now).done(),
    )
    .unwrap();
    assert_eq!(fields(&empty), vec![0u32.to_le_bytes().to_vec()]);
}

fn entry_at(e: &Entry) -> Vec<u8> {
    [&e.pos().bytes()[..], &e.id()[..]].concat()
}

/// a term 2 owner start on the term 1 start voids the rekey at (0, 1, 1): on_chain reads it off from the
/// path, and door_again takes the request it applied once more; entries on the chain, above the head or
/// not stored yet are dropped
#[test]
fn on_chain_and_door_again_through_the_abi() {
    let c = v2();
    let v = load("vectors-0.2.json");
    let o0 = Keypair::from_seed(&a32(&hx(&v["keys"]["value"]["O_0 seed"])));
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: c.adm[0].public(),
        term_key: Keypair::from_seed(&TERM2_SEED).public(),
        relay_write_key: seq(0xE0),
        owner: Some(OwnerFields {
            pinned_rotation: c.genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![c.adm[1].public(), c.adm[2].public(), c.adm[3].public()],
        }),
    };
    let sh = StartHeader {
        cid: c.cid,
        rotations: 0,
        term: 2,
        base: c.start.id(),
        time: T1 + 600,
        epoch: [0; 32],
        period: 0,
    };
    let s2 = term::build_owner_start(&sh, &ts, &o0);
    let now = T1 + 3600;
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let before = insert(
        &c.cid,
        &blob,
        now,
        &[c.genesis.encode(), c.start.encode(), c.rekey.encode()],
        &[],
    );
    let on = |blob: &[u8], items: &[Vec<u8>]| {
        let w = Writer::default()
            .bytes(&c.cid)
            .bytes(blob)
            .u64(now)
            .list(items.iter().map(|x| x.as_slice()))
            .done();
        fields(&ffi(ktk_store_on_chain, &w).unwrap())[0].clone()
    };
    let again = |blob: &[u8], applied: &[u8]| {
        let w = Writer::default()
            .bytes(&c.cid)
            .bytes(blob)
            .u64(now)
            .bytes(applied)
            .done();
        u32le(&fields(&ffi(ktk_door_again, &w).unwrap())[0])
    };
    let unknown = |pos: Pos| [&pos.bytes()[..], &[0x5A; 32][..]].concat();
    let ask = [
        entry_at(&c.genesis),
        entry_at(&c.start),
        entry_at(&c.rekey),
        unknown(Pos::new(0, 1, 1)),
        unknown(Pos::new(0, 1, 2)),
    ];
    assert_eq!(on(&before[0], &ask), vec![2, 1, 1, 3, 0]);
    assert_eq!(
        again(&before[0], &entry_at(&c.rekey)),
        0,
        "a plain replay is dropped"
    );
    assert_eq!(again(&before[0], &[]), 0, "nothing applied yet");
    let after = insert(&c.cid, &before[0], now, &[s2.encode()], &[]);
    assert_eq!(after[1], vec![0, 0]);
    let mut ask2 = ask.to_vec();
    ask2.push(entry_at(&s2));
    ask2.push(unknown(Pos::new(0, 2, 1)));
    assert_eq!(on(&after[0], &ask2), vec![2, 2, 3, 3, 3, 1, 0]);
    assert_eq!(
        again(&after[0], &entry_at(&c.rekey)),
        1,
        "voided: taken once more"
    );
    assert_eq!(
        again(&after[0], &entry_at(&s2)),
        0,
        "the new applying entry stands"
    );
    assert_eq!(again(&after[0], &unknown(Pos::new(0, 2, 1))), 0, "above the head");
    // no state yet: nothing proven; a known id at another position, an item that is no (pos, id): refused
    assert_eq!(on(&blob, &ask[..1]), vec![0]);
    assert_eq!(again(&blob, &entry_at(&c.rekey)), 0);
    let wrong = [&Pos::new(0, 1, 5).bytes()[..], &c.rekey.id()[..]].concat();
    let w = Writer::default()
        .bytes(&c.cid)
        .bytes(&before[0])
        .u64(now)
        .list([&wrong[..]])
        .done();
    assert_eq!(ffi(ktk_store_on_chain, &w), Err(KTK_ERR_VALUE));
    let w = Writer::default()
        .bytes(&c.cid)
        .bytes(&before[0])
        .u64(now)
        .bytes(&wrong[..45])
        .done();
    assert!(ffi(ktk_door_again, &w).is_err());
    let w = Writer::default()
        .bytes(&c.cid)
        .bytes(&before[0])
        .u64(now)
        .list([&[][..]])
        .done();
    assert_eq!(ffi(ktk_store_on_chain, &w), Err(KTK_ERR_FRAMING));
}

#[test]
fn sealed_entry_opens_with_the_log_key() {
    let c = v2();
    let pt = b"requests in the clear".to_vec();
    let p = Prefix {
        etype: types::REQUESTS,
        flags: 0,
        cid: c.cid,
        pos: Pos::new(0, 1, 2),
        prev: c.rekey.id(),
        time: T1 + 600,
        epoch: c.rekey.id(),
        period: 0,
        signer: c.tk1.kid(),
    };
    let e = entry::build_sealed(p, &c.log, &seq(0x31), &pt, &c.tk1);
    let f = fields(
        &ffi(
            ktk_entry_open,
            &Writer::default()
                .bytes(&c.log)
                .bytes(&c.tk1.public())
                .bytes(&e.encode())
                .done(),
        )
        .unwrap(),
    );
    assert_eq!(u32le(&f[0]), u32::from(types::REQUESTS));
    assert_eq!(f[1], e.pos().bytes());
    assert_eq!(f[2], e.id());
    assert_eq!(f[3], pt);
    let wrong = Writer::default()
        .bytes(&[0u8; 32])
        .bytes(&c.tk1.public())
        .bytes(&e.encode())
        .done();
    assert_eq!(ffi(ktk_entry_open, &wrong), Err(KTK_ERR_AEAD));
    // a clear entry comes back as its body
    let f = fields(
        &ffi(
            ktk_entry_open,
            &Writer::default()
                .bytes(&c.log)
                .bytes(&c.tk1.public())
                .bytes(&c.rekey.encode())
                .done(),
        )
        .unwrap(),
    );
    assert_eq!(f[3], c.rekey.body);
    // a member holds the log key: a sealed entry it signs itself is refused before anything is opened
    let forger = Keypair::from_seed(&[0x77; 32]);
    let own = entry::build_sealed(
        Prefix {
            signer: forger.kid(),
            ..p
        },
        &c.log,
        &seq(0x31),
        b"forged",
        &forger,
    );
    let under_term = |e: &Entry| {
        ffi(
            ktk_entry_open,
            &Writer::default()
                .bytes(&c.log)
                .bytes(&c.tk1.public())
                .bytes(&e.encode())
                .done(),
        )
    };
    assert_eq!(under_term(&own), Err(KTK_ERR_SIGNER));
    let mut posing = entry::build_sealed(p, &c.log, &seq(0x31), b"forged", &forger);
    assert_eq!(under_term(&posing), Err(KTK_ERR_SIGNATURE));
    posing.sig = e.sig;
    assert_eq!(under_term(&posing), Err(KTK_ERR_SIGNATURE));
}

pub(crate) const CID: [u8; 32] = [0x31; 32];
pub(crate) const TERM_SEED: [u8; 32] = [0x41; 32];

pub(crate) struct Joiner {
    pub(crate) request: Vec<u8>,
    pub(crate) hash: Vec<u8>,
    pub(crate) mc: [u8; 32],
    pub(crate) xw: [u8; 32],
}

pub(crate) fn join_request(cid: &[u8; 32]) -> Joiner {
    let inp = Writer::default()
        .bytes(cid)
        .bytes(&[1; 32])
        .bytes(&[3; 32])
        .bytes(b"Aster")
        .bytes(&[5; 16])
        .u64(1_790_000_000)
        .bytes(b"hi")
        .done();
    let f = fields(&ffi(ktk_join_request, &inp).unwrap());
    assert_eq!(f.len(), 6);
    Joiner {
        request: f[0].clone(),
        hash: f[1].clone(),
        mc: a32(&f[2]),
        xw: a32(&f[4]),
    }
}

pub(crate) fn door_key(cid: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let f = fields(
        &ffi(
            ktk_door_key,
            &Writer::default().bytes(cid).u32(20_000).bytes(&TERM_SEED).done(),
        )
        .unwrap(),
    );
    (f[0].clone(), f[1].clone())
}

pub(crate) fn door_seal(cid: &[u8; 32], public: &[u8], request: &[u8]) -> Vec<u8> {
    let mut gate = [7u8; 17];
    gate[16] = 12;
    let inp = Writer::default()
        .bytes(cid)
        .bytes(public)
        .u32(20_000)
        .u32(1)
        .bytes(&gate)
        .bytes(request)
        .done();
    ffi(ktk_door_seal, &inp).unwrap()
}

#[test]
fn door_round_trip() {
    let j = join_request(&CID);
    let (seed, public) = door_key(&CID);
    let content = door_seal(&CID, &public, &j.request);
    assert_eq!(content.len(), ktk::door::CONTENT_LEN);
    let f = fields(
        &ffi(
            ktk_door_open,
            &Writer::default().bytes(&CID).bytes(&seed).bytes(&content).done(),
        )
        .unwrap(),
    );
    assert_eq!(f[0], j.request);
    assert_eq!(f[1], j.hash);
    assert_eq!(u32le(&f[2]), 1);
    assert_eq!(f[3], Keypair::from_seed(&j.mc).public());
    assert_eq!(u32le(&f[4]), 20_000);
    assert_eq!(u32le(&f[5]), 1);
    assert_eq!(f[6][16], 12);
    // another door seed, another cid, a flipped byte: refused with a code
    let (other, _) = door_key(&CID);
    let x = ffi(
        ktk_door_open,
        &Writer::default().bytes(&CID).bytes(&other).bytes(&content).done(),
    );
    assert!(matches!(x, Err(1..=35)));
    let x = ffi(
        ktk_door_open,
        &Writer::default()
            .bytes(&[0x32; 32])
            .bytes(&seed)
            .bytes(&content)
            .done(),
    );
    assert!(matches!(x, Err(1..=35)));
    let mut bent = content.clone();
    bent[3000] ^= 1;
    let x = ffi(
        ktk_door_open,
        &Writer::default().bytes(&CID).bytes(&seed).bytes(&bent).done(),
    );
    assert!(matches!(x, Err(1..=35)));
    // a request for another community is not sealed to this door
    let k = join_request(&[0x32; 32]);
    let inp = Writer::default()
        .bytes(&CID)
        .bytes(&public)
        .u32(20_000)
        .u32(1)
        .bytes(&[0; 17])
        .bytes(&k.request)
        .done();
    assert_eq!(ffi(ktk_door_seal, &inp), Err(KTK_ERR_CID));
    // a name past 64 bytes
    let inp = Writer::default()
        .bytes(&CID)
        .bytes(&[1; 32])
        .bytes(&[3; 32])
        .bytes(&[b'a'; 65])
        .bytes(&[5; 16])
        .u64(1)
        .bytes(b"")
        .done();
    assert_eq!(ffi(ktk_join_request, &inp), Err(KTK_ERR_CAP));
}

/// the rekey entry fields of a keeper call
pub(crate) fn entry_fields(w: &mut Writer, seq_: u64, prev: &[u8], epoch: &[u8], period: u32) {
    w.bytes(&TERM_SEED)
        .bytes(&Pos::new(0, 1, seq_).bytes())
        .bytes(prev)
        .u64(1_790_000_000 + seq_)
        .bytes(epoch)
        .u32(period)
        .u32(seq_ as u32)
        .bytes(&[5; 32])
        .u32(period);
}

pub(crate) struct Rk {
    pub(crate) keeper: Vec<u8>,
    pub(crate) wire: Vec<u8>,
    pub(crate) epoch: Vec<u8>,
    /// every part's items
    pub(crate) parts: Vec<Vec<u8>>,
    /// the leaf list of top part 0
    pub(crate) list: Vec<u8>,
}

pub(crate) fn rk(out: &[u8]) -> Rk {
    let f = fields(out);
    Rk {
        keeper: f[0].clone(),
        wire: f[1].clone(),
        epoch: f[2].clone(),
        parts: fields(&f[5]),
        list: f[6].clone(),
    }
}

pub(crate) const CTX: fn(&mut Writer) -> &mut Writer = |w| w.bytes(&CID).u32(1).u32(0);

pub(crate) fn first_keying(depth: u32, leaves: &[u32]) -> Rk {
    let mut w = Writer::default();
    CTX(&mut w)
        .u32(depth)
        .bytes(&leaves.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<u8>>());
    entry_fields(&mut w, 1, &[7; 32], &[0; 32], 3);
    rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap())
}

pub(crate) fn leaves(l: &[u32]) -> Vec<u8> {
    l.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// a rekey signed by another term's key at a given position
fn rekey_in(
    keeper: &[u8],
    kind: u32,
    removed: &[u32],
    pos: Pos,
    prev: &[u8],
    period: u32,
    seed: &[u8; 32],
) -> Rk {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(keeper)
        .u32(kind)
        .bytes(&leaves(removed))
        .bytes(&leaves(&[]))
        .bytes(seed)
        .bytes(&pos.bytes())
        .bytes(prev)
        .u64(1_790_000_000 + pos.seq)
        .bytes(prev)
        .u32(period)
        .u32(pos.seq as u32)
        .bytes(&[5; 32])
        .u32(period);
    rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap())
}

const TERM2_SEED: [u8; 32] = [0x42; 32];

pub(crate) fn rekey(
    keeper: &[u8],
    kind: u32,
    removed: &[u32],
    joined: &[u32],
    at: u64,
    prev: &[u8],
    period: u32,
) -> Result<Rk, i32> {
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(keeper)
        .u32(kind)
        .bytes(&leaves(removed))
        .bytes(&leaves(joined));
    entry_fields(&mut w, at, prev, prev, period);
    ffi(ktk_keeper_rekey, &w.done()).map(|o| rk(&o))
}

/// the inside of a list field: its items framed one after another
pub(crate) fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::default();
    for it in items {
        w.bytes(it);
    }
    w.done().to_vec()
}

/// a member of the first keying: its rebuild seal, then its path
pub(crate) fn rebuilt_member(r: &Rk, leaf: u32, first: bool, held: &[u8]) -> Result<Vec<u8>, i32> {
    let (cert, mc) = cert_for(leaf, &TERM_SEED);
    rebuilt_with(r, leaf, first, &cert, &mc, held)
}

fn rebuilt_with(
    r: &Rk,
    leaf: u32,
    first: bool,
    cert: &[u8],
    mc: &[u8; 32],
    held: &[u8],
) -> Result<Vec<u8>, i32> {
    rebuilt_under(r, leaf, first, cert, mc, held, &term_pub())
}

/// a member's rebuild in another term: its certificate issued there under that term's key
fn rebuilt_in(r: &Rk, leaf: u32, held: &[u8], seed: &[u8; 32], term_n: u32) -> Result<Vec<u8>, i32> {
    let (cert, mc) = cert_in(leaf, seed, term_n);
    let tpub = Keypair::from_seed(seed).public();
    rebuilt_under(r, leaf, false, &cert, &mc, held, &tpub)
}

#[allow(clippy::too_many_arguments)]
fn rebuilt_under(
    r: &Rk,
    leaf: u32,
    first: bool,
    cert: &[u8],
    mc: &[u8; 32],
    held: &[u8],
    tpub: &[u8; 32],
) -> Result<Vec<u8>, i32> {
    let seed = [leaf as u8 + 0x60; 32];
    let public = ktk::xwing::public_key(&seed).unwrap();
    let page = Writer::default()
        .u32(leaf)
        .bytes(&public)
        .bytes(cert)
        .done()
        .to_vec();
    let mut w = Writer::default();
    CTX(&mut w).bytes(&r.keeper);
    w.bytes(&list(&[page]));
    let seals = fields(&ffi(ktk_keeper_rebuild_seals, &w.done())?);
    let items = fields(&seals[0]);
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .u32(u32::from(first))
        .bytes(tpub)
        .bytes(mc)
        .bytes(held)
        .bytes(&r.wire)
        .u32(leaf)
        .bytes(&seed)
        .bytes(&items[0])
        .bytes(&r.list);
    w.bytes(&list(&r.parts));
    let f = fields(&ffi(ktk_member_rebuilt, &w.done())?);
    assert_eq!(f[1], cert);
    Ok(f[0].clone())
}

pub(crate) fn term_pub() -> [u8; 32] {
    Keypair::from_seed(&TERM_SEED).public()
}

/// a certificate as the keeper's admin gives it, for the member at a leaf, and that member's pseudonym
pub(crate) fn cert_for(leaf: u32, signer: &[u8; 32]) -> ([u8; ktk::certificate::LEN], [u8; 32]) {
    cert_in(leaf, signer, 1)
}

/// the same, issued in another term
fn cert_in(leaf: u32, signer: &[u8; 32], term_n: u32) -> ([u8; ktk::certificate::LEN], [u8; 32]) {
    let mc = Keypair::from_seed(&[leaf as u8 + 0x90; 32]).public();
    let term = Keypair::from_seed(signer);
    let c = ktk::certificate::Certificate {
        cid: CID,
        mc,
        mention_commitment: [1; 32],
        rollover_commitment: [2; 32],
        role: 1,
        term: term_n,
        issued: 1,
        issuer: term.kid(),
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(&term);
    (c.encode().try_into().unwrap(), mc)
}

pub(crate) fn apply(m: &[u8], r: &Rk) -> Result<Vec<u8>, i32> {
    apply_under(m, r, &term_pub())
}

fn apply_under(m: &[u8], r: &Rk, term: &[u8]) -> Result<Vec<u8>, i32> {
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(m)
        .bytes(term)
        .bytes(&r.wire)
        .bytes(&r.list)
        .bytes(&list(&r.parts));
    ffi(ktk_member_apply, &w.done())
}

pub(crate) fn keys_of(m: &[u8], epoch: &[u8]) -> Vec<Vec<u8>> {
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(m)
        .bytes(epoch)
        .bytes(&[0xAB; 16])
        .done();
    fields(&ffi(ktk_epoch_keys, &w).unwrap())
}

fn info(m: &[u8]) -> Vec<u32> {
    let w = Writer::default().bytes(&CID).u32(0).bytes(m).done();
    fields(&ffi(ktk_member_info, &w).unwrap())[..4]
        .iter()
        .map(|x| u32le(x))
        .collect()
}

#[test]
fn keeper_and_members_end_to_end() {
    // a private tree of depth 4, history off, members at leaves 0 and 9
    let r1 = first_keying(4, &[0, 9]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let b = rebuilt_member(&r1, 9, true, &[]).unwrap();
    assert_eq!(info(&a), vec![0, 4, 3, 0xFF]);
    let ka = keys_of(&a, &r1.epoch);
    assert_eq!(ka, keys_of(&b, &r1.epoch));
    assert_eq!(ka.len(), 4);
    assert_eq!(fields(&ka[3]).len(), 1, "one room key");
    // a joiner through the door
    let j = join_request(&CID);
    let (seed, public) = door_key(&CID);
    let content = door_seal(&CID, &public, &j.request);
    let opened = fields(
        &ffi(
            ktk_door_open,
            &Writer::default().bytes(&CID).bytes(&seed).bytes(&content).done(),
        )
        .unwrap(),
    );
    let ki = fields(
        &ffi(
            ktk_keeper_info,
            &Writer::default()
                .bytes(&CID)
                .u32(1)
                .u32(0)
                .bytes(&r1.keeper)
                .done(),
        )
        .unwrap(),
    );
    assert_eq!(u32le(&ki[2]), 2);
    assert_eq!(ki[4], r1.epoch);
    let leaf = u32le(&ki[5]);
    assert!(leaf < 16 && leaf != 0 && leaf != 9);
    let r2 = rekey(&r1.keeper, 1, &[], &[leaf], 2, &r1.epoch, 3).unwrap();
    let a = apply(&a, &r2).unwrap();
    let b = apply(&b, &r2).unwrap();
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(&r2.keeper)
        .bytes(&TERM_SEED)
        .u32(0)
        .u32(leaf)
        .bytes(&opened[0])
        .u32(3)
        .u32(2)
        .u32(1)
        .u32(1)
        .u64(1_790_000_050)
        .bytes(b"Aster")
        .bytes(&[5; 16])
        .bytes(&Pos::new(0, 1, 2).bytes())
        .bytes(&r2.epoch)
        .bytes(&[0xAA; 32])
        .bytes(&list(&[vec![1, 2, 3]]))
        .bytes(&list(&[]));
    let p = fields(&ffi(ktk_keeper_join_packet, &w.done()).unwrap());
    let tpub = term_pub();
    let open = |enc: &[u8], ct: &[u8], term: &[u8]| {
        let w = Writer::default()
            .bytes(&CID)
            .u32(0)
            .bytes(&j.xw)
            .bytes(&j.request)
            .bytes(enc)
            .bytes(ct)
            .bytes(term)
            .done();
        ffi(ktk_join_packet_open, &w)
    };
    let got = fields(&open(&p[1], &p[2], &tpub).unwrap());
    let c = got[0].clone();
    assert_eq!(got[1], r2.epoch);
    assert_eq!(u32le(&got[4]), leaf);
    assert_eq!(got[6], p[3], "the certificate the keeper made");
    assert_eq!(got[10], [0xAA; 32]);
    assert_eq!(fields(&got[11]), vec![vec![1, 2, 3]]);
    assert_eq!(
        open(&p[1], &p[2], &[9; 32]).err().map(|e| (1..=35).contains(&e)),
        Some(true)
    );
    let k2 = keys_of(&a, &r2.epoch);
    assert_eq!(k2, keys_of(&b, &r2.epoch));
    assert_eq!(k2, keys_of(&c, &r2.epoch));
    assert_ne!(k2, ka);
    // b leaves: a and the joiner follow, b opens nothing
    let r3 = rekey(&r2.keeper, 1, &[9], &[], 3, &r2.epoch, 3).unwrap();
    let a = apply(&a, &r3).unwrap();
    let c = apply(&c, &r3).unwrap();
    assert!(matches!(apply(&b, &r3), Err(1..=35)));
    assert_eq!(keys_of(&a, &r3.epoch), keys_of(&c, &r3.epoch));
    // the clock moves on: every key ticks the same way
    let adv = |m: &[u8], p: u32| {
        ffi(
            ktk_member_advance,
            &Writer::default().bytes(&CID).u32(0).bytes(m).u32(p).done(),
        )
    };
    let a5 = adv(&a, 5).unwrap();
    let c5 = adv(&c, 5).unwrap();
    assert_eq!(keys_of(&a5, &r3.epoch), keys_of(&c5, &r3.epoch));
    assert_ne!(keys_of(&a5, &r3.epoch), keys_of(&a, &r3.epoch));
    assert_eq!(adv(&a5, 4), Err(KTK_ERR_PERIOD));
    // the tree grows a level
    let r4 = rekey(&r3.keeper, 4, &[], &[], 4, &r3.epoch, 5).unwrap();
    let a = apply(&a5, &r4).unwrap();
    let c = apply(&c5, &r4).unwrap();
    assert_eq!(info(&a)[1], 5);
    assert_eq!(keys_of(&a, &r4.epoch), keys_of(&c, &r4.epoch));
    // a rebuild: every member takes its seal
    let r5 = rekey(&r4.keeper, 3, &[], &[], 5, &r4.epoch, 5).unwrap();
    let leaf_c = info(&c)[0];
    assert_eq!(apply(&a, &r5), Err(KTK_ERR_VALUE), "a rebuild needs its seal");
    let a = rebuilt_member(&r5, 0, false, &a).unwrap();
    let c = rebuilt_member(&r5, leaf_c, false, &c).unwrap();
    assert_eq!(keys_of(&a, &r5.epoch), keys_of(&c, &r5.epoch));
    // b's leaf is free: no seal for it
    assert_eq!(rebuilt_member(&r5, 9, false, &a), Err(KTK_ERR_NOT_HELD));
    // refusals: a kind the abi does not build, leaves on a grow, a rebuild applied as a path rekey
    assert_eq!(
        rekey(&r5.keeper, 2, &[], &[], 6, &r5.epoch, 5).err(),
        Some(KTK_ERR_VALUE)
    );
    assert_eq!(
        rekey(&r5.keeper, 4, &[0], &[], 6, &r5.epoch, 5).err(),
        Some(KTK_ERR_VALUE)
    );
    assert_eq!(apply(&a, &r5), Err(KTK_ERR_EPOCH), "a member past it");
    // a keeper blob under another cid or bent
    let mut w = Writer::default();
    w.bytes(&[0x32; 32]).u32(1).u32(0).bytes(&r5.keeper);
    assert_eq!(ffi(ktk_keeper_info, &w.done()), Err(KTK_ERR_BLOB));
}

#[test]
fn public_tree_joins_without_a_rekey() {
    let mut w = Writer::default();
    w.bytes(&CID).u32(2).u32(0).u32(3).bytes(&leaves(&[1]));
    entry_fields(&mut w, 1, &[7; 32], &[0; 32], 3);
    let r1 = rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let j = join_request(&CID);
    let join = |period: u32| {
        let mut w = Writer::default();
        w.bytes(&CID)
            .u32(2)
            .u32(0)
            .bytes(&r1.keeper)
            .bytes(&TERM_SEED)
            .u32(1)
            .u32(5)
            .bytes(&j.request)
            .u32(period)
            .u32(1)
            .u32(1)
            .u32(1)
            .u64(1)
            .bytes(b"")
            .bytes(&[0; 16])
            .bytes(&Pos::new(0, 1, 1).bytes())
            .bytes(&r1.epoch)
            .bytes(&[0; 32])
            .bytes(&list(&[]))
            .bytes(&list(&[]));
        ffi(ktk_keeper_join_packet, &w.done())
    };
    // in the period of the rekey a public join needs one; a period later it takes the current path
    assert_eq!(join(3), Err(KTK_ERR_VALUE));
    let p = fields(&join(4).unwrap());
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&j.xw)
        .bytes(&j.request)
        .bytes(&p[1])
        .bytes(&p[2])
        .bytes(&Keypair::from_seed(&TERM_SEED).public())
        .done();
    let got = fields(&ffi(ktk_join_packet_open, &w).unwrap());
    assert_eq!(u32le(&got[4]), 5);
    let ki = fields(
        &ffi(
            ktk_keeper_info,
            &Writer::default().bytes(&CID).u32(2).u32(0).bytes(&p[0]).done(),
        )
        .unwrap(),
    );
    assert_eq!(u32le(&ki[2]), 2, "the keeper blob holds the joiner");
}

/// one top part as the keeper frames it
fn part(items: &[u8]) -> Vec<u8> {
    Writer::default()
        .u32(0xFF)
        .u32(0)
        .u32(1)
        .bytes(items)
        .done()
        .to_vec()
}

/// a repair (kind 2) built by the core, applied through the abi
#[test]
fn member_applies_a_repair() {
    let fresh = |tag: u8, n: usize| -> Vec<[u8; 32]> {
        (0..n).map(|i| h(&[&[tag], &(i as u32).to_be_bytes()])).collect()
    };
    let input = |n: u8| RekeyInput {
        salt: [n; 16],
        prev: [n; 32],
        period: 0,
        back: None,
    };
    let (base, r0) = KeeperTree::first_keying(
        CID,
        Mode::Private,
        History::Off,
        3,
        &[0, 1, 2, 3],
        &fresh(1, 15),
        &input(1),
    )
    .unwrap();
    let rr0 = r0.reference();
    let m0 = MemberPath::from_first_keying(CID, History::Off, &rr0, 0, &base.leaf_key(0).unwrap(), &r0.wraps)
        .unwrap();
    // a voided branch removed leaf 3
    let mut voided = base.clone();
    let nodes = voided.remove_nodes(&[3]).unwrap();
    voided.remove(&[3], &fresh(2, nodes.len()), &input(2)).unwrap();
    let mut t = base.clone();
    let n = t.repair_nodes(&[&voided], &[3], &[], 0).unwrap().len();
    let r = t
        .repair(&[&voided], &[3], &[], &fresh(3, n), &input(3), &[])
        .unwrap();
    let hd = r.header(1, [0; 32]);
    let tk = Keypair::from_seed(&TERM_SEED);
    let p = Prefix {
        etype: types::REKEY,
        flags: 0,
        cid: CID,
        pos: Pos::new(0, 1, 2),
        prev: r.prev,
        time: 1,
        epoch: [0; 32],
        period: 0,
        signer: tk.kid(),
    };
    let e = entry::build(p, hd.encode(), &tk, Trailer::default());
    let items: Vec<u8> = r.repair_wraps.iter().flat_map(|x| x.encode()).collect();
    let m0b = crate::tree::Member {
        path: m0.clone(),
        epoch: [0; 32],
        at: Pos::new(0, 1, 1),
        kid: Keypair::from_seed(&TERM_SEED).kid(),
        start: None,
        seeds: None,
    }
    .encode()
    .to_vec();
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(&m0b)
        .bytes(&term_pub())
        .bytes(&e.encode())
        .bytes(&[])
        .bytes(&list(&[part(&items)]));
    let m1 = ffi(ktk_member_apply, &w.done()).unwrap();
    // the repair's read-auth seed, from the root at its period; a version 1 blob had none before it
    let ra = fields(
        &ffi(
            ktk_member_read_auth,
            &Writer::default().bytes(&CID).u32(0).bytes(&m1).done(),
        )
        .unwrap(),
    );
    assert_eq!(ra[0], *r.read_auth_seed);
    assert!(ra[3].is_empty());
    let k = keys_of(&m1, &e.id());
    let want = ktk::epoch::EpochKeys::derive(
        &r.root,
        &CID,
        &ktk::types::Er {
            epoch: e.id(),
            period: 0,
        },
    );
    assert_eq!(k[0], *want.content);
    assert_eq!(k[1], *want.log);
    // a wrap cut short or bent: no longer the part under the parts root
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(&m0b)
        .bytes(&term_pub())
        .bytes(&e.encode())
        .bytes(&[])
        .bytes(&list(&[part(&items[..55])]));
    assert_eq!(ffi(ktk_member_apply, &w.done()), Err(KTK_ERR_VALUE));
    let mut bent = items;
    for b in bent.iter_mut().skip(8).step_by(56) {
        *b ^= 1;
    }
    let mut w = Writer::default();
    w.bytes(&CID)
        .u32(0)
        .bytes(&m0b)
        .bytes(&term_pub())
        .bytes(&e.encode())
        .bytes(&[])
        .bytes(&list(&[part(&bent)]));
    assert_eq!(ffi(ktk_member_apply, &w.done()), Err(KTK_ERR_VALUE));
}

#[test]
fn post_key_follows_8_6() {
    let call = |post: u8| {
        let w = Writer::default()
            .bytes(&[0x11; 32])
            .bytes(&CID)
            .bytes(&[0x22; 16])
            .bytes(&[0x33; 32])
            .u32(4)
            .bytes(&[post; 16])
            .done();
        fields(&ffi(ktk_post_key, &w).unwrap())
    };
    let f = call(1);
    let mut er = [0x33u8; 36].to_vec();
    er[32..].copy_from_slice(&4u32.to_be_bytes());
    let k = ktk::label::hkdf(&[0x11; 32], &[], "post", &[&CID, &[0x22; 16], &er, &[1; 16]]);
    assert_eq!(f[0], k);
    assert_eq!(f[1], ktk::label::hmac(&k, &[&ktk::label::lbl("commit")]));
    assert_ne!(call(2)[0], f[0]);
}

#[test]
fn owner_transfer_end_to_end() {
    let c = v2();
    let v = load("vectors-0.2.json");
    let oc = &v["owner_chain"]["value"];
    let ml = load("mldsa/mldsa-cross.json");
    let pq: Vec<u8> = ml["keys"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|x| owner::pq_hash(&hx(&x["pk"])))
        .collect();
    let s = hx(&oc["S"]);
    let salt = hx(&oc["genesis salt"]);
    let o0 = hx(&oc["O_0"]);
    let chain = ffi(
        ktk_owner_chain,
        &Writer::default()
            .bytes(&s)
            .bytes(&salt)
            .bytes(&o0)
            .bytes(&pq)
            .done(),
    )
    .unwrap();
    assert_eq!(chain.len(), 65 * 32);
    assert_eq!(chain[..32], hx(&oc["c_1"])[..]);
    let k1 = fields(
        &ffi(
            ktk_owner_key,
            &Writer::default().bytes(&s).bytes(&salt).bytes(&o0).u32(1).done(),
        )
        .unwrap(),
    );
    assert_eq!(k1[0], hx(&oc["s_1"]));
    assert_eq!(k1[1], hx(&oc["O_1"]));
    assert_eq!(k1[2], hx(&oc["q_1"]));
    // the successor's chain
    let new_o0 = Keypair::from_seed(&[0x51; 32]);
    let new_s = [0x52u8; 32];
    let new_salt = [0x53u8; 16];
    let new_pq: Vec<u8> = (0..64u8).flat_map(|j| h(&[b"made-up r'", &[j]])).collect();
    let nc = ffi(
        ktk_owner_chain,
        &Writer::default()
            .bytes(&new_s)
            .bytes(&new_salt)
            .bytes(&new_o0.public())
            .bytes(&new_pq)
            .done(),
    )
    .unwrap();
    let base = Head {
        pos: c.rekey.pos(),
        id: c.rekey.id(),
    };
    let xt = T1 + 7200;
    let mut w = Writer::default();
    w.bytes(&c.cid)
        .u32(1)
        .u64(xt)
        .bytes(&k1[1])
        .bytes(&pq[..32])
        .bytes(&chain[32..64])
        .bytes(&base.pos.bytes())
        .bytes(&base.id)
        .bytes(&c.genesis.id())
        .bytes(&new_o0.public())
        .bytes(&nc[..32])
        .bytes(&new_salt);
    let prep = fields(&ffi(ktk_transfer_prepare, &w.done()).unwrap());
    let body = prep[0].clone();
    let t = owner::Transfer::parse(&body).unwrap();
    assert_eq!(prep[1], t.entry_id(&c.cid, 1, xt));
    let tk2 = Keypair::from_seed(&[0x54; 32]);
    let pin = |seed: &[u8; 32]| {
        let mut w = Writer::default();
        w.bytes(&c.cid)
            .u32(1)
            .u64(xt)
            .bytes(&body)
            .bytes(seed)
            .u32(2)
            .u64(xt + 50)
            .bytes(&c.rekey.id())
            .u32(0)
            .bytes(&c.adm[0].public())
            .bytes(&tk2.public())
            .bytes(&seq::<32>(0xE1))
            .u32(360)
            .u32(20)
            .u32(120)
            .bytes(&[c.adm[1].public(), c.adm[2].public(), c.adm[3].public()].concat());
        ffi(ktk_transfer_pin, &w.done())
    };
    // a pin signed by anyone but the new owner is refused
    assert!(matches!(pin(&[0x55; 32]), Err(1..=35)));
    let p = pin(&[0x51; 32]).unwrap();
    let sign = |sn: &[u8]| {
        let w = Writer::default()
            .bytes(&c.cid)
            .u32(1)
            .u64(xt)
            .bytes(&body)
            .bytes(sn)
            .bytes(&p)
            .done();
        ffi(ktk_transfer_sign, &w)
    };
    assert_eq!(sign(&[0x56; 32]), Err(KTK_ERR_SIGNER));
    let x = sign(&k1[0]).unwrap();
    // the store takes the transfer: the new owner and its term are in force
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let wires: Vec<Vec<u8>> = vec![c.genesis.encode(), c.start.encode(), c.rekey.encode(), x];
    let out = insert(&c.cid, &blob, xt + 3600, &wires, &[]);
    assert_eq!(out[1], vec![0; 8]);
    let view = fields(&out[2]);
    assert_eq!(u32le(&view[16]), 1, "owner count 1");
    assert_eq!(view[17], new_o0.public());
    assert_eq!(view[5], tk2.public());
    // the successor's file
    let check = |seed: &[u8]| {
        ffi(
            ktk_transfer_check_file,
            &Writer::default().bytes(seed).bytes(&new_pq).bytes(&body).done(),
        )
    };
    assert_eq!(check(&new_s), Ok(Vec::new()));
    assert_eq!(check(&[0; 32]), Err(KTK_ERR_COMMITMENT));
}

#[test]
fn history_on_rekeys_carry_the_link() {
    let ctx = |w: &mut Writer| {
        w.bytes(&CID).u32(1).u32(1);
    };
    let mut w = Writer::default();
    ctx(&mut w);
    w.u32(3).bytes(&leaves(&[0, 4]));
    entry_fields(&mut w, 1, &[7; 32], &[0; 32], 0);
    let r1 = rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    let member = |leaf: u32| {
        let seed = [leaf as u8 + 0x70; 32];
        let (cert, mc) = cert_for(leaf, &TERM_SEED);
        let page = Writer::default()
            .u32(leaf)
            .bytes(&ktk::xwing::public_key(&seed).unwrap())
            .bytes(&cert)
            .done()
            .to_vec();
        let mut w = Writer::default();
        ctx(&mut w);
        w.bytes(&r1.keeper).bytes(&list(&[page]));
        let item = fields(&fields(&ffi(ktk_keeper_rebuild_seals, &w.done()).unwrap())[0])[0].clone();
        let w = Writer::default()
            .bytes(&CID)
            .u32(1)
            .u32(1)
            .bytes(&term_pub())
            .bytes(&mc)
            .bytes(&[])
            .bytes(&r1.wire)
            .u32(leaf)
            .bytes(&seed)
            .bytes(&item)
            .bytes(&r1.list)
            .bytes(&list(&r1.parts))
            .done();
        fields(&ffi(ktk_member_rebuilt, &w).unwrap())[0].clone()
    };
    let (a, b) = (member(0), member(4));
    // a period other than 0 is refused with history on
    let mut w = Writer::default();
    ctx(&mut w);
    w.bytes(&r1.keeper)
        .u32(1)
        .bytes(&leaves(&[]))
        .bytes(&leaves(&[2]));
    entry_fields(&mut w, 2, &r1.epoch, &r1.epoch, 1);
    assert_eq!(ffi(ktk_keeper_rekey, &w.done()).err(), Some(KTK_ERR_PERIOD));
    let mut w = Writer::default();
    ctx(&mut w);
    w.bytes(&r1.keeper)
        .u32(1)
        .bytes(&leaves(&[4]))
        .bytes(&leaves(&[2]));
    entry_fields(&mut w, 2, &r1.epoch, &r1.epoch, 0);
    let r2 = rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap());
    let e = Entry::parse(&r2.wire).unwrap();
    let hd = ktk::rekey::RekeyHeader::parse(&e.body).unwrap();
    assert!(hd.history_link.is_some());
    let first = ktk::rekey::RekeyHeader::parse(&Entry::parse(&r1.wire).unwrap().body).unwrap();
    assert!(first.history_link.is_none());
    let w = Writer::default()
        .bytes(&CID)
        .u32(1)
        .bytes(&a)
        .bytes(&term_pub())
        .bytes(&r2.wire)
        .bytes(&r2.list)
        .bytes(&list(&r2.parts))
        .done();
    let a2 = ffi(ktk_member_apply, &w).unwrap();
    // history on: the seed of each rekey, the first keying's moved back
    let ra = |m: &[u8]| {
        let w = Writer::default().bytes(&CID).u32(1).bytes(m).done();
        fields(&ffi(ktk_member_read_auth, &w).unwrap())
    };
    let off60 = |wire: &[u8]| {
        ktk::rekey::RekeyHeader::parse(&Entry::parse(wire).unwrap().body)
            .unwrap()
            .read_auth
            .to_vec()
    };
    assert_eq!(ra(&a)[2], off60(&r1.wire));
    assert_eq!(
        (ra(&a2)[2].clone(), ra(&a2)[5].clone()),
        (off60(&r2.wire), off60(&r1.wire))
    );
    let w = Writer::default()
        .bytes(&CID)
        .u32(1)
        .bytes(&b)
        .bytes(&term_pub())
        .bytes(&r2.wire)
        .bytes(&r2.list)
        .bytes(&list(&r2.parts))
        .done();
    assert!(
        matches!(ffi(ktk_member_apply, &w), Err(1..=35)),
        "the removed member opens nothing"
    );
    let w = Writer::default()
        .bytes(&CID)
        .u32(1)
        .bytes(&a2)
        .bytes(&r2.epoch)
        .bytes(&[])
        .done();
    assert_eq!(fields(&ffi(ktk_epoch_keys, &w).unwrap()).len(), 4);
}

/// the header names every export and constant of this file: a stale header fails here
#[test]
fn header_is_current() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(dir.join("src/lib.rs")).unwrap();
    let hdr = std::fs::read_to_string(dir.join("include/kryfo_ktk.h")).unwrap();
    let mut n = 0;
    for line in src.lines() {
        let name = line
            .split("extern \"C\" fn ")
            .nth(1)
            .or_else(|| line.strip_prefix("pub const "))
            .and_then(|r| r.split(['(', ':']).next());
        if let Some(name) = name.filter(|x| x.starts_with("ktk_") || x.starts_with("KTK_")) {
            assert!(hdr.contains(name), "{name} is not in the header");
            n += 1;
        }
    }
    assert!(n > 60);
    assert!(hdr.contains(&format!("#define KTK_ABI_VERSION {KTK_ABI_VERSION}\n")));
}

/// a member holds the root and its path, so a rekey it signs itself, or a seal certificate that is not
/// the term key's for its own pseudonym, is refused before any key work
#[test]
fn forged_rekeys_and_certificates_are_refused() {
    let r1 = first_keying(4, &[0, 9]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[9], &[], 2, &r1.epoch, 3).unwrap();
    let genuine = Entry::parse(&r2.wire).unwrap();
    let forger = Keypair::from_seed(&[0x90; 32]);
    let p = genuine.header.prefix;
    let forged = |e: Entry| Rk {
        keeper: Vec::new(),
        wire: e.encode(),
        epoch: e.id().to_vec(),
        parts: r2.parts.clone(),
        list: r2.list.clone(),
    };
    // signed by the member under its own kid, under the term key's kid, or a body changed under the term key's
    // signature
    let own = entry::build(
        Prefix {
            signer: forger.kid(),
            ..p
        },
        genuine.body.clone(),
        &forger,
        Trailer::default(),
    );
    assert_eq!(apply(&a, &forged(own)), Err(KTK_ERR_SIGNER));
    let posing = entry::build(p, genuine.body.clone(), &forger, Trailer::default());
    assert_eq!(apply(&a, &forged(posing)), Err(KTK_ERR_SIGNATURE));
    let mut bent = genuine.clone();
    bent.body[20] ^= 1;
    bent.header = entry::Header::for_body(p, &bent.body);
    assert_eq!(apply(&a, &forged(bent)), Err(KTK_ERR_SIGNATURE));
    // the genuine rekey under another term key
    assert_eq!(apply_under(&a, &r2, &forger.public()), Err(KTK_ERR_SIGNER));
    assert!(apply(&a, &r2).is_ok());
    // a rebuild seal: the certificate must be the term key's and name this member
    let (cert, mc) = cert_for(0, &TERM_SEED);
    assert!(rebuilt_with(&r1, 0, true, &cert, &mc, &[]).is_ok());
    let (_, other) = cert_for(5, &TERM_SEED);
    assert_eq!(rebuilt_with(&r1, 0, true, &cert, &other, &[]), Err(KTK_ERR_VALUE));
    let (stranger, smc) = cert_for(0, &[0x91; 32]);
    assert_eq!(
        rebuilt_with(&r1, 0, true, &stranger, &smc, &[]),
        Err(KTK_ERR_SIGNER)
    );
    // a rebuild entry the member signs itself
    let g = Entry::parse(&r1.wire).unwrap();
    let own = entry::build(
        Prefix {
            signer: forger.kid(),
            ..g.header.prefix
        },
        g.body.clone(),
        &forger,
        Trailer::default(),
    );
    let r1f = Rk {
        keeper: r1.keeper.clone(),
        wire: own.encode(),
        epoch: r1.epoch.clone(),
        parts: r1.parts.clone(),
        list: r1.list.clone(),
    };
    assert_eq!(rebuilt_with(&r1f, 0, true, &cert, &mc, &[]), Err(KTK_ERR_SIGNER));
}

/// a rekey rests on the epoch of the keeper's newest rekey, the one its history link carries back
#[test]
fn a_rekey_on_another_epoch_is_refused() {
    let r1 = first_keying(3, &[0, 5]);
    let mut w = Writer::default();
    CTX(&mut w)
        .bytes(&r1.keeper)
        .u32(1)
        .bytes(&leaves(&[5]))
        .bytes(&leaves(&[]));
    entry_fields(&mut w, 2, &r1.epoch, &[0x66; 32], 3);
    assert_eq!(ffi(ktk_keeper_rekey, &w.done()).err(), Some(KTK_ERR_EPOCH));
    assert!(rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).is_ok());
}

/// the free takes the length stored with the output, not the caller's, and leaves a pointer alone whose
/// header is not an output's
#[test]
fn free_trusts_its_own_length() {
    let mut p: *mut u8 = ptr::null_mut();
    let mut n = 0usize;
    let cid = Writer::default().bytes(&[1u8; 32]).done();
    for wrong in [0usize, 1, usize::MAX] {
        // SAFETY: valid input and out slots; the output is freed once below
        unsafe {
            assert_eq!(ktk_store_new(cid.as_ptr(), cid.len(), &mut p, &mut n), KTK_OK);
            assert!(n > 0);
            ktk_free(p, wrong);
        }
    }
    let mut not_ours = vec![0u8; 64];
    // SAFETY: 16 bytes in, so the header read stays inside the vector; no magic there, so nothing is written
    unsafe { ktk_free(not_ours.as_mut_ptr().add(16), 48) };
    assert!(not_ours.iter().all(|&x| x == 0));
}

/// a genuine older rekey of the same period does not roll a member back, and neither does an older
/// genuine rebuild (spec 5, header offset 89: a rekey names the epoch it replaces)
#[test]
fn an_older_genuine_rekey_is_refused() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    let r3 = rekey(&r2.keeper, 1, &[6], &[], 3, &r2.epoch, 3).unwrap();
    let a2 = apply(&a, &r2).unwrap();
    let a3 = apply(&a2, &r3).unwrap();
    assert_eq!(apply(&a3, &r2), Err(KTK_ERR_EPOCH));
    assert_eq!(apply(&a2, &r2), Err(KTK_ERR_EPOCH), "not twice either");
    assert_eq!(apply(&a, &r3), Err(KTK_ERR_EPOCH), "nor one skipped ahead");
    let w = Writer::default().bytes(&CID).u32(0).bytes(&a3).done();
    assert_eq!(fields(&ffi(ktk_member_info, &w).unwrap())[4], r3.epoch);
    // rebuilds: the first keying again, and an older rebuild, are refused once the member is past them
    let r4 = rekey(&r3.keeper, 3, &[], &[], 4, &r3.epoch, 3).unwrap();
    let a4 = rebuilt_member(&r4, 0, false, &a3).unwrap();
    let r5 = rekey(&r4.keeper, 3, &[], &[], 5, &r4.epoch, 3).unwrap();
    let a5 = rebuilt_member(&r5, 0, false, &a4).unwrap();
    assert_eq!(rebuilt_member(&r4, 0, false, &a5), Err(KTK_ERR_EPOCH));
    assert_eq!(rebuilt_member(&r1, 0, true, &a5), Err(KTK_ERR_EPOCH));
    assert_eq!(rebuilt_member(&r4, 0, false, &[]), Err(KTK_ERR_EPOCH));
}

/// parts count only with their items under the signed parts root (8.4)
#[test]
fn parts_outside_the_parts_root_are_refused() {
    // depth 7 puts wraps in buckets: several parts and a leaf list
    let r1 = first_keying(7, &[0, 1, 100, 101]);
    assert!(r1.parts.len() >= 2);
    assert_eq!(r1.list.len(), 35 * r1.parts.len());
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    // leaf 101 leaves: its sibling 100 takes a wrap deep in a bucket
    let r2 = rekey(&r1.keeper, 1, &[101], &[], 2, &r1.epoch, 3).unwrap();
    // a part with one wrap changed, a leaf list that does not hash to the root, no leaf list at all
    let bend = |r: &Rk, i: usize| {
        let mut x = r.clone_parts();
        let f = fields(&x.parts[i]);
        let mut items = f[3].clone();
        items[10] ^= 1;
        x.parts[i] = Writer::default()
            .bytes(&f[0])
            .bytes(&f[1])
            .bytes(&f[2])
            .bytes(&items)
            .done()
            .to_vec();
        x
    };
    let top = (0..r2.parts.len())
        .find(|&i| fields(&r2.parts[i])[0] == 0xFFu32.to_le_bytes())
        .unwrap();
    assert!(r2.parts.len() >= 2, "a removal deep in the tree reaches a bucket");
    assert_eq!(apply(&a, &bend(&r2, top)), Err(KTK_ERR_VALUE));
    let mut x = r2.clone_parts();
    x.list[40] ^= 1;
    assert_eq!(apply(&a, &x), Err(KTK_ERR_VALUE));
    let mut x = r2.clone_parts();
    x.list.clear();
    assert_eq!(apply(&a, &x), Err(KTK_ERR_VALUE));
    assert!(apply(&a, &r2).is_ok());
    // the rebuild's wraps too
    let t1 = (0..r1.parts.len())
        .find(|&i| fields(&r1.parts[i])[0] == 0xFFu32.to_le_bytes())
        .unwrap();
    assert_eq!(rebuilt_member(&bend(&r1, t1), 0, true, &[]), Err(KTK_ERR_VALUE));
    // a single-part rekey: its one part is the root
    let s1 = first_keying(3, &[0, 4]);
    assert_eq!(s1.parts.len(), 1);
    assert!(s1.list.is_empty());
    assert_eq!(rebuilt_member(&bend(&s1, 0), 0, true, &[]), Err(KTK_ERR_VALUE));
}

impl Rk {
    fn clone_parts(&self) -> Rk {
        Rk {
            keeper: self.keeper.clone(),
            wire: self.wire.clone(),
            epoch: self.epoch.clone(),
            parts: self.parts.clone(),
            list: self.list.clone(),
        }
    }
}

/// the keeper checks the request's signatures before it certifies its keys
#[test]
fn a_join_packet_needs_a_signed_request() {
    let r1 = first_keying(3, &[0]);
    let j = join_request(&CID);
    let mut bent = j.request.clone();
    let n = bent.len();
    bent[n - 1] ^= 1;
    let call = |req: &[u8]| {
        let mut w = Writer::default();
        CTX(&mut w)
            .bytes(&r1.keeper)
            .bytes(&TERM_SEED)
            .u32(0)
            .u32(0)
            .bytes(req)
            .u32(3)
            .u32(1)
            .u32(1)
            .u32(1)
            .u64(1)
            .bytes(b"")
            .bytes(&[0; 16])
            .bytes(&Pos::new(0, 1, 1).bytes())
            .bytes(&r1.epoch)
            .bytes(&[0; 32])
            .bytes(&list(&[]))
            .bytes(&list(&[]));
        ffi(ktk_keeper_join_packet, &w.done())
    };
    assert_eq!(call(&bent), Err(KTK_ERR_SIGNATURE));
    assert!(call(&j.request).is_ok());
}

/// a repair on a depth 7 tree: a voided branch removed leaf 5 and the removal is not restated, so node 66 is
/// fresh but not hot. its child wraps sit in bucket 2, and node 33 is wrapped under both of its versions. with
/// history on the list also names the type 7 part
struct DeepRepair {
    h: History,
    base: KeeperTree,
    r0: ktk::tree::Rekey,
    after: KeeperTree,
    bodies: Vec<ktk::part::Body>,
    list: Vec<u8>,
    e: Entry,
}

fn deep_repair(hist: History) -> DeepRepair {
    let fresh = |tag: u8, n: usize| -> Vec<[u8; 32]> {
        (0..n).map(|i| h(&[&[tag], &(i as u32).to_be_bytes()])).collect()
    };
    let on = hist == History::On;
    let leaves: Vec<u32> = (0..8).collect();
    let first = RekeyInput {
        salt: [1; 16],
        prev: [1; 32],
        period: 0,
        back: None,
    };
    let (base, r0) =
        KeeperTree::first_keying(CID, Mode::Private, hist, 7, &leaves, &fresh(1, 255), &first).unwrap();
    let b0 = r0.back_keys(&CID, [0x10; 32]);
    let back = on.then(|| ktk::tree::Back { ck: &b0.0, hs: &b0.1 });
    let input = |n: u8| RekeyInput {
        salt: [n; 16],
        prev: [n; 32],
        period: 0,
        back,
    };
    let mut voided = base.clone();
    let nodes = voided.remove_nodes(&[5]).unwrap();
    let rv = voided.remove(&[5], &fresh(2, nodes.len()), &input(2)).unwrap();
    let bv = rv.back_keys(&CID, [0x20; 32]);
    let items = if on {
        vec![ktk::tree::Voided {
            epoch: [0x20; 32],
            ck: &bv.0,
            hs: &bv.1,
        }]
    } else {
        vec![]
    };
    let mut after = base.clone();
    let n = after.repair_nodes(&[&voided], &[], &[], 0).unwrap().len();
    let r = after
        .repair(&[&voided], &[], &[], &fresh(3, n), &input(3), &items)
        .unwrap();
    let bodies = ktk::part::rekey_bodies(&r).unwrap();
    let want: &[(u8, u8)] = if on {
        &[(1, 0xFF), (1, 2), (7, 0xFF)]
    } else {
        &[(1, 0xFF), (1, 2)]
    };
    assert_eq!(
        bodies.iter().map(|b| (b.ptype, b.bucket)).collect::<Vec<_>>(),
        want
    );
    let list = ktk::part::leaf_list(&bodies);
    let tk = Keypair::from_seed(&TERM_SEED);
    let p = Prefix {
        etype: types::REKEY,
        flags: 0,
        cid: CID,
        pos: Pos::new(0, 1, 2),
        prev: r.prev,
        time: 1,
        epoch: [0; 32],
        period: 0,
        signer: tk.kid(),
    };
    let e = entry::build(p, r.header(1, [0; 32]).encode(), &tk, Trailer::default());
    DeepRepair {
        h: hist,
        base,
        r0,
        after,
        bodies,
        list,
        e,
    }
}

impl DeepRepair {
    /// part i as the keeper frames it
    fn part(&self, i: usize) -> Vec<u8> {
        framed(&self.bodies[i])
    }

    /// leaf j at the first keying applies the repair from these parts
    fn call(&self, j: u32, leaves: &[u8], parts: &[Vec<u8>]) -> Result<Vec<u8>, i32> {
        let m = MemberPath::from_first_keying(
            CID,
            self.h,
            &self.r0.reference(),
            j,
            &self.base.leaf_key(j).unwrap(),
            &self.r0.wraps,
        )
        .unwrap();
        let b = crate::tree::Member {
            path: m,
            epoch: [0; 32],
            at: Pos::new(0, 1, 1),
            kid: Keypair::from_seed(&TERM_SEED).kid(),
            start: None,
            seeds: None,
        }
        .encode()
        .to_vec();
        let mut w = Writer::default();
        w.bytes(&CID)
            .u32(u32::from(self.h == History::On))
            .bytes(&b)
            .bytes(&term_pub())
            .bytes(&self.e.encode())
            .bytes(leaves)
            .bytes(&list(parts));
        ffi(ktk_member_apply, &w.done())
    }

    /// the member opened to the keeper's path
    fn opens(&self, j: u32, out: Result<Vec<u8>, i32>) {
        let got = crate::tree::Member::parse(&CID, self.h, &out.unwrap()).unwrap();
        assert_eq!(got.path.keys(), &self.after.path_keys(j, 0).unwrap()[..]);
    }
}

fn framed(b: &ktk::part::Body) -> Vec<u8> {
    Writer::default()
        .u32(b.bucket.into())
        .u32(b.index.into())
        .u32(b.count.into())
        .bytes(&b.items)
        .done()
        .to_vec()
}

/// without its bucket the old version of node 66 still opens node 33, so leaf 4 would keep a stale 66
#[test]
fn a_repair_needs_the_member_s_whole_bucket() {
    let d = deep_repair(History::Off);
    let (top, b2) = (d.part(0), d.part(1));
    d.opens(4, d.call(4, &d.list, &[top.clone(), b2.clone()]));
    assert_eq!(
        d.call(4, &d.list, std::slice::from_ref(&top)),
        Err(KTK_ERR_NOT_HELD)
    );
    assert_eq!(
        d.call(4, &d.list, std::slice::from_ref(&b2)),
        Err(KTK_ERR_NOT_HELD)
    );
    assert_eq!(d.call(4, &d.list, &[]), Err(KTK_ERR_NOT_HELD));
    // leaf 0's bucket holds no part: the top part is all it needs
    d.opens(0, d.call(0, &d.list, std::slice::from_ref(&top)));
}

/// the parts in any order
#[test]
fn a_repair_takes_its_parts_in_any_order() {
    let d = deep_repair(History::Off);
    d.opens(4, d.call(4, &d.list, &[d.part(1), d.part(0)]));
}

/// parts outside the root are refused: a junk bucket, a junk wrap in the top part, the top part as
/// another bucket, no leaf list
#[test]
fn repair_parts_outside_the_root_are_refused() {
    let d = deep_repair(History::Off);
    let (top, b2) = (d.part(0), d.part(1));
    let junk = Writer::default()
        .u32(3)
        .u32(0)
        .u32(1)
        .bytes(&[0x55; 56])
        .done()
        .to_vec();
    assert_eq!(
        d.call(4, &d.list, &[top.clone(), b2.clone(), junk]),
        Err(KTK_ERR_VALUE)
    );
    let mut more = d.bodies[0].clone();
    more.items.extend_from_slice(&[0x55; 56]);
    assert_eq!(
        d.call(4, &d.list, &[framed(&more), b2.clone()]),
        Err(KTK_ERR_VALUE)
    );
    let mut moved = d.bodies[0].clone();
    moved.bucket = 2;
    moved.index = 1;
    assert_eq!(
        d.call(4, &d.list, &[top.clone(), b2.clone(), framed(&moved)]),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(d.call(4, &[], &[top, b2]), Err(KTK_ERR_VALUE));
}

/// the same with history on: the list names the type 7 part too; the member opens from the type 1 parts, and the
/// voided epoch links passed as wraps are refused
#[test]
fn a_repair_takes_type_1_parts_only() {
    let d = deep_repair(History::On);
    let (top, b2, links) = (d.part(0), d.part(1), d.part(2));
    d.opens(4, d.call(4, &d.list, &[top.clone(), b2.clone()]));
    d.opens(0, d.call(0, &d.list, std::slice::from_ref(&top)));
    assert_eq!(d.call(4, &d.list, &[links, b2]), Err(KTK_ERR_VALUE));
}

/// a member that applied a rekey the chain later voids takes the repair from the base
/// (FK-6), which opens a later term; a same-term sibling, or a member already past the repair, does not
#[test]
fn a_voided_branch_member_takes_the_repair() {
    let fresh = |tag: u8, n: usize| -> Vec<[u8; 32]> {
        (0..n).map(|i| h(&[&[tag], &(i as u32).to_be_bytes()])).collect()
    };
    let input = |n: u8| RekeyInput {
        salt: [n; 16],
        prev: [n; 32],
        period: 0,
        back: None,
    };
    let (base, r0) = KeeperTree::first_keying(
        CID,
        Mode::Private,
        History::Off,
        3,
        &[0, 1, 2, 3],
        &fresh(1, 15),
        &input(1),
    )
    .unwrap();
    let m0 = MemberPath::from_first_keying(
        CID,
        History::Off,
        &r0.reference(),
        0,
        &base.leaf_key(0).unwrap(),
        &r0.wraps,
    )
    .unwrap();
    let mut voided = base.clone();
    let nodes = voided.remove_nodes(&[3]).unwrap();
    let rv = voided.remove(&[3], &fresh(2, nodes.len()), &input(2)).unwrap();
    let mv = m0.apply(&rv.reference(), &rv.wraps).unwrap();
    let mut t = base.clone();
    let n = t.repair_nodes(&[&voided], &[3], &[], 0).unwrap().len();
    let r = t
        .repair(&[&voided], &[3], &[], &fresh(3, n), &input(3), &[])
        .unwrap();
    let items: Vec<u8> = r.repair_wraps.iter().flat_map(|x| x.encode()).collect();
    // the repair as the new term's keeper signs it, and the same bytes as a sibling in the voided term
    let signed = |seed: &[u8; 32], pos: Pos| {
        let tk = Keypair::from_seed(seed);
        let p = Prefix {
            etype: types::REKEY,
            flags: 0,
            cid: CID,
            pos,
            prev: r.prev,
            time: 1,
            epoch: [0x11; 32],
            period: 0,
            signer: tk.kid(),
        };
        entry::build(p, r.header(1, [0; 32]).encode(), &tk, Trailer::default())
    };
    let e = signed(&TERM2_SEED, Pos::new(0, 2, 1));
    let sibling = signed(&TERM_SEED, Pos::new(0, 1, 3));
    // the member's entry was signed by `by`, the repair by `seed`
    let call = |m: &MemberPath, epoch: [u8; 32], at: Pos, by: &[u8; 32], e: &Entry, seed: &[u8; 32]| {
        let b = crate::tree::Member {
            path: m.clone(),
            epoch,
            at,
            kid: Keypair::from_seed(by).kid(),
            start: None,
            seeds: None,
        }
        .encode()
        .to_vec();
        let mut w = Writer::default();
        w.bytes(&CID)
            .u32(0)
            .bytes(&b)
            .bytes(&Keypair::from_seed(seed).public())
            .bytes(&e.encode())
            .bytes(&[])
            .bytes(&list(&[part(&items)]));
        ffi(ktk_member_apply, &w.done())
    };
    let voided_at = Pos::new(0, 1, 2);
    // the base member, at the epoch the repair replaces
    assert!(call(&m0, [0x11; 32], Pos::new(0, 1, 1), &TERM_SEED, &e, &TERM2_SEED).is_ok());
    // the member on the voided branch
    let got = call(&mv, [0x22; 32], voided_at, &TERM_SEED, &e, &TERM2_SEED);
    assert!(got.is_ok(), "{got:?}");
    let k = keys_of(&got.unwrap(), &e.id());
    let want = ktk::epoch::EpochKeys::derive(
        &r.root,
        &CID,
        &ktk::types::Er {
            epoch: e.id(),
            period: 0,
        },
    );
    assert_eq!(k[0], *want.content);
    // a sibling in the member's own term is void with it (FK-1, FK-4)
    assert_eq!(
        call(&mv, [0x22; 32], voided_at, &TERM_SEED, &sibling, &TERM_SEED),
        Err(KTK_ERR_EPOCH)
    );
    // a member already at the repair, or further on in its term under its key, is not moved back to it
    assert_eq!(
        call(&mv, e.id(), Pos::new(0, 2, 1), &TERM2_SEED, &e, &TERM2_SEED),
        Err(KTK_ERR_EPOCH)
    );
    assert_eq!(
        call(&mv, [0x22; 32], Pos::new(0, 2, 3), &TERM2_SEED, &e, &TERM2_SEED),
        Err(KTK_ERR_EPOCH)
    );
    // at the same term under another key: an outranked quorum line the owner's keeper repairs (6.1, case 1)
    assert!(call(&mv, [0x22; 32], Pos::new(0, 2, 3), &[0x43; 32], &e, &TERM2_SEED).is_ok());
}

/// epoch keys come only for the epoch the path is at
#[test]
fn epoch_keys_only_for_the_blobs_epoch() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    let w = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&a)
        .bytes(&r2.epoch)
        .bytes(&[])
        .done();
    assert_eq!(ffi(ktk_epoch_keys, &w), Err(KTK_ERR_EPOCH));
    assert_eq!(keys_of(&a, &r1.epoch).len(), 4);
}

/// after a takeover the new term rebuilds on the base; a member on a voided rekey of
/// the old term takes it with its blob; an empty blob still takes only the first keying
#[test]
fn a_voided_branch_member_takes_the_rebuild() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    let a2 = apply(&a, &r2).unwrap();
    let r2b = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 2, 1), &r1.epoch, 3, &TERM2_SEED);
    let on_r1 = rebuilt_in(&r2b, 0, &a, &TERM2_SEED, 2).unwrap();
    let on_r2 = rebuilt_in(&r2b, 0, &a2, &TERM2_SEED, 2).unwrap();
    assert_eq!(keys_of(&on_r1, &r2b.epoch), keys_of(&on_r2, &r2b.epoch));
    assert_eq!(rebuilt_in(&r2b, 0, &[], &TERM2_SEED, 2), Err(KTK_ERR_EPOCH));
    // not twice, nor a path rekey of the voided branch after it
    assert_eq!(rebuilt_in(&r2b, 0, &on_r2, &TERM2_SEED, 2), Err(KTK_ERR_EPOCH));
    assert_eq!(apply(&on_r2, &r2), Err(KTK_ERR_EPOCH));
    // the member's chain position is in the blob
    let w = Writer::default().bytes(&CID).u32(0).bytes(&on_r2).done();
    let f = fields(&ffi(ktk_member_info, &w).unwrap());
    assert_eq!(f.len(), 6);
    assert_eq!(f[4], r2b.epoch);
    assert_eq!(f[5], Pos::new(0, 2, 1).bytes());
}

/// two rebuilds at one position of one term are both void: a member does not flip
#[test]
fn same_position_siblings_are_refused() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 3, &[], &[], 2, &r1.epoch, 3).unwrap();
    let r2b = rekey(&r1.keeper, 3, &[], &[], 2, &r1.epoch, 3).unwrap();
    let on_a = rebuilt_member(&r2, 0, false, &a).unwrap();
    assert_eq!(rebuilt_member(&r2b, 0, false, &on_a), Err(KTK_ERR_EPOCH));
}

/// the winning line removes leaf 5; a later rebuild of the other line in the same term
/// keeps leaf 5 and is void: the winning member does not take it
#[test]
fn a_later_same_term_sibling_is_refused() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let five = rebuilt_member(&r1, 5, true, &[]).unwrap();
    let rm = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    let a_rm = apply(&a, &rm).unwrap();
    let v2 = rekey(&r1.keeper, 3, &[], &[], 2, &r1.epoch, 3).unwrap();
    let five2 = rebuilt_member(&v2, 5, false, &five).unwrap();
    let v3 = rekey(&v2.keeper, 3, &[], &[], 3, &v2.epoch, 3).unwrap();
    assert!(rebuilt_member(&v3, 5, false, &five2).is_ok());
    assert_eq!(rebuilt_member(&v3, 0, false, &a_rm), Err(KTK_ERR_EPOCH));
}

/// I13, I14: a first keying replaces no epoch; seals carry only certificates of the rebuild's term
#[test]
fn keeper_first_keying_and_seal_terms() {
    let mut w = Writer::default();
    CTX(&mut w).u32(3).bytes(&leaves(&[0]));
    entry_fields(&mut w, 1, &[7; 32], &[9; 32], 3);
    assert_eq!(ffi(ktk_keeper_first_keying, &w.done()).err(), Some(KTK_ERR_EPOCH));
    let r1 = first_keying(3, &[0]);
    let mut c = ktk::certificate::Certificate::parse(&cert_for(0, &TERM_SEED).0).unwrap();
    c.term = 2;
    let c = c.sign(&Keypair::from_seed(&TERM_SEED));
    let page = Writer::default()
        .u32(0)
        .bytes(&ktk::xwing::public_key(&[1; 32]).unwrap())
        .bytes(&c.encode())
        .done()
        .to_vec();
    let mut w = Writer::default();
    CTX(&mut w).bytes(&r1.keeper).bytes(&list(&[page]));
    assert_eq!(
        ffi(ktk_keeper_rebuild_seals, &w.done()).err(),
        Some(KTK_ERR_VALUE)
    );
}

/// spec 6.1 rank case 1: an owner start outranks a quorum start of its term; the owner keeper's
/// rebuild at that term rescues the members who followed the quorum keeper. a same-key sibling stays void
#[test]
fn the_owner_keeper_rescues_an_outranked_quorum_line() {
    const Q: [u8; 32] = [0x47; 32];
    const O: [u8; 32] = [0x48; 32];
    let qpub = Keypair::from_seed(&Q).public();
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let b = rebuilt_member(&r1, 4, true, &[]).unwrap();
    // the quorum keeper's term 2: its rebuild, then two removals
    let q1 = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 2, 1), &r1.epoch, 3, &Q);
    let aq = rebuilt_in(&q1, 0, &a, &Q, 2).unwrap();
    let q2 = rekey_in(&q1.keeper, 1, &[5], Pos::new(0, 2, 2), &q1.epoch, 3, &Q);
    let aq = apply_under(&aq, &q2, &qpub).unwrap();
    let q3 = rekey_in(&q2.keeper, 1, &[6], Pos::new(0, 2, 3), &q2.epoch, 3, &Q);
    let aq = apply_under(&aq, &q3, &qpub).unwrap();
    // the owner keeper's rebuild at the same term, from seq 1
    let o1 = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 2, 1), &r1.epoch, 3, &O);
    let ao = rebuilt_in(&o1, 0, &aq, &O, 2).unwrap();
    let bo = rebuilt_in(&o1, 4, &b, &O, 2).unwrap();
    assert_eq!(keys_of(&ao, &o1.epoch), keys_of(&bo, &o1.epoch));
    // another rebuild by the quorum key at its own term is a sibling: void
    let q1b = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 2, 1), &r1.epoch, 3, &Q);
    assert_eq!(rebuilt_in(&q1b, 0, &aq, &Q, 2), Err(KTK_ERR_EPOCH));
}

/// a rescue rebuild of term 2 is not taken again once the member moved on in term 2, nor from
/// term 3
#[test]
fn cross_term_rescue_is_not_replayed() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[5], &[], 2, &r1.epoch, 3).unwrap();
    let a2 = apply(&a, &r2).unwrap();
    let r2b = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 2, 1), &r1.epoch, 3, &TERM2_SEED);
    let on = rebuilt_in(&r2b, 0, &a2, &TERM2_SEED, 2).unwrap();
    let t2 = Keypair::from_seed(&TERM2_SEED).public();
    let r3 = rekey_in(
        &r2b.keeper,
        1,
        &[6],
        Pos::new(0, 2, 2),
        &r2b.epoch,
        3,
        &TERM2_SEED,
    );
    let on3 = apply_under(&on, &r3, &t2).unwrap();
    assert_eq!(rebuilt_in(&r2b, 0, &on3, &TERM2_SEED, 2), Err(KTK_ERR_EPOCH));
    const T3: [u8; 32] = [0x43; 32];
    let r4 = rekey_in(&r3.keeper, 3, &[], Pos::new(0, 3, 1), &r3.epoch, 3, &T3);
    let on4 = rebuilt_in(&r4, 0, &on3, &T3, 3).unwrap();
    assert_eq!(rebuilt_in(&r2b, 0, &on4, &TERM2_SEED, 2), Err(KTK_ERR_EPOCH));
    // and the old term's genuine rekeys stay refused at any point
    assert_eq!(apply(&on4, &r2), Err(KTK_ERR_EPOCH));
    assert_eq!(apply_under(&on4, &r3, &t2), Err(KTK_ERR_EPOCH));
}

/// (rotations, term) order: a rescue at a higher rotation count with a lower term is taken; a
/// higher term at a lower count is not
#[test]
fn rotation_count_dominates_term() {
    let r1 = first_keying(3, &[0, 4, 5, 6]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    const T5: [u8; 32] = [0x45; 32];
    let v = rekey_in(&r1.keeper, 1, &[5], Pos::new(0, 5, 1), &r1.epoch, 3, &T5);
    let av = apply_under(&a, &v, &Keypair::from_seed(&T5).public()).unwrap();
    const R1: [u8; 32] = [0x51; 32];
    let up = rekey_in(&r1.keeper, 3, &[], Pos::new(1, 1, 1), &r1.epoch, 3, &R1);
    let on = rebuilt_in(&up, 0, &av, &R1, 1);
    assert!(on.is_ok(), "{on:?}");
    const T6: [u8; 32] = [0x46; 32];
    let low = rekey_in(&r1.keeper, 3, &[], Pos::new(0, 6, 1), &r1.epoch, 3, &T6);
    assert_eq!(rebuilt_in(&low, 0, &on.unwrap(), &T6, 6), Err(KTK_ERR_EPOCH));
}

/// insert through the abi, the new store blob back; every object must be new
pub(crate) fn insert_pub(cid: &[u8; 32], blob: &[u8], now: u64, wires: &[Vec<u8>]) -> Vec<u8> {
    let out = insert(cid, blob, now, wires, &[]);
    assert!(
        out[1].chunks(2).all(|s| s == [0, 0]),
        "every object new: {:?}",
        out[1]
    );
    out[0].clone()
}

/// the v2 term key 1 seed
pub(crate) fn term_seed_v2() -> [u8; 32] {
    let v = load("vectors-0.2.json");
    a32(&hx(&v["keys"]["value"]["term key 1 seed"]))
}
