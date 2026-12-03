//! abi 3 calls through the c abi: requests, rollovers, takeover objects

use ktk::request::{Action, Request};
use ktk::sig::Keypair;
use ktk::term::{LostReport, TermStart, Vote};
use ktk::types::Head;

use crate::tests::{CID, door_key, ffi, fields, load, v2};
use crate::wire::Writer;
use crate::*;

const NOW: u64 = 1_795_000_000 + 3_600;

fn a32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

fn hx(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// the v2 seeds: O_0, then the admin seeds K, A, B, C
fn seeds() -> ([u8; 32], Vec<[u8; 32]>) {
    let v = load("vectors-0.2.json");
    let k = &v["keys"]["value"];
    let adm = k["admin seeds K,A,B,C"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| a32(&hx(s)))
        .collect();
    (a32(&hx(&k["O_0 seed"])), adm)
}

fn head() -> Head {
    Head {
        pos: ktk::types::Pos::new(0, 1, 1),
        id: [0x22; 32],
    }
}

fn sign_request(seed: &[u8; 32], a: &Action) -> Result<Vec<Vec<u8>>, i32> {
    let h = head();
    let inp = Writer::default()
        .bytes(&CID)
        .bytes(seed)
        .bytes(&h.pos.bytes())
        .bytes(&h.id)
        .u64(1_790_000_000)
        .u32(u32::from(a.code()))
        .bytes(&a.encode())
        .done();
    ffi(ktk_request_sign, &inp).map(|o| fields(&o))
}

#[test]
fn a_signed_request_is_what_the_keeper_applies() {
    let seed = [0x51; 32];
    let k = Keypair::from_seed(&seed);
    let line = [0x77; 32];
    let ban = Action::Ban {
        delete_all: false,
        heads: vec![line],
    };
    let f = sign_request(&seed, &ban).unwrap();
    assert_eq!(f.len(), 2);
    let q = Request::parse(&f[0]).unwrap();
    q.verify(&k.public()).unwrap();
    assert_eq!(q.id[..], f[1][..]);
    assert_eq!(q.action, ban);
    assert_eq!(q.made_at, head());
    // the id is drawn here: two signings of one action differ
    assert_ne!(sign_request(&seed, &ban).unwrap()[1], f[1]);
    // the keeper takes it: the ban names the line
    let apply = |req: &[u8], rec: &[u8]| {
        let inp = Writer::default()
            .bytes(&CID)
            .u32(0)
            .bytes(rec)
            .bytes(req)
            .bytes(&k.public())
            .done();
        fields(&ffi(ktk_keeper_apply, &inp).unwrap())
    };
    let out = apply(&f[0], &[]);
    assert_eq!(out[1], line);
    // and the lift signed here clears it
    let lift = sign_request(&seed, &Action::LiftBan { heads: vec![line] }).unwrap();
    let out2 = apply(&lift[0], &out[0]);
    assert_ne!(out2[0], out[0], "the lift changes the record");
    // an action body its code does not parse is refused before signing; an unknown code too
    let h = head();
    let bad = |code: u32, body: &[u8]| {
        let inp = Writer::default()
            .bytes(&CID)
            .bytes(&seed)
            .bytes(&h.pos.bytes())
            .bytes(&h.id)
            .u64(1)
            .u32(code)
            .bytes(body)
            .done();
        ffi(ktk_request_sign, &inp)
    };
    assert!(matches!(bad(4, &[1, 2, 3]), Err(1..=35)));
    assert!(matches!(bad(99, &[]), Err(1..=35)));
    assert_eq!(bad(256, &[]), Err(KTK_ERR_FRAMING));
    assert_eq!(
        bad(9, &[]).map(|o| fields(&o).len()),
        Ok(2),
        "a leave has an empty body"
    );
}

#[test]
fn a_rollover_goes_through_the_door() {
    let inp = Writer::default()
        .bytes(&CID)
        .bytes(&[1; 32])
        .bytes(&[3; 32])
        .bytes(b"Aster")
        .bytes(&[5; 16])
        .u64(1_790_000_000)
        .bytes(b"")
        .done();
    let j = fields(&ffi(ktk_join_request, &inp).unwrap());
    let (old, rk) = (a32(&j[2]), a32(&j[3]));
    let h = head();
    let inp = Writer::default()
        .bytes(&CID)
        .bytes(&old)
        .bytes(&rk)
        .bytes(&[4; 32])
        .bytes(&h.pos.bytes())
        .bytes(&h.id)
        .u64(1_790_100_000)
        .done();
    let f = fields(&ffi(ktk_rollover_request, &inp).unwrap());
    assert_eq!(f.len(), 6);
    let q = ktk::door::Request::parse(&f[0]).unwrap();
    q.verify().unwrap();
    let ktk::door::Request::Rollover(x) = &q else {
        panic!("a rollover")
    };
    assert_eq!(x.old_mc, Keypair::from_seed(&old).public());
    assert_eq!(x.rk, Keypair::from_seed(&rk).public());
    assert_eq!(x.new_mc, Keypair::from_seed(&a32(&f[2])).public());
    assert_eq!(
        x.new_rollover_commitment,
        ktk::door::rollover_commitment(&Keypair::from_seed(&a32(&f[3])).public())
    );
    assert_eq!(x.xwing_public, ktk::xwing::public_key(&a32(&f[4])).unwrap());
    assert_eq!(x.last_head, h);
    // sealed at the door and opened by the keeper as a rollover under the new pseudonym
    let (dseed, dpub) = door_key(&CID);
    let c = crate::tests::door_seal(&CID, &dpub, &f[0]);
    let o = fields(
        &ffi(
            ktk_door_open,
            &Writer::default().bytes(&CID).bytes(&dseed).bytes(&c).done(),
        )
        .unwrap(),
    );
    assert_eq!(o[0], f[0]);
    assert_eq!(o[1], f[1]);
    assert_eq!(o[2], 2u32.to_le_bytes());
    assert_eq!(o[3], x.new_mc);
}

/// a store of the v2 chain: genesis, owner start (0, 1) with voters A, B, C, rekey E1
fn store() -> (crate::tests::V2, Vec<u8>) {
    let c = v2();
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let wires: Vec<Vec<u8>> = [&c.genesis, &c.start, &c.rekey]
        .iter()
        .map(|e| e.encode())
        .collect();
    let out = crate::tests::insert_pub(&c.cid, &blob, NOW, &wires);
    (c, out)
}

fn state(cid: &[u8; 32], blob: &[u8]) -> Vec<Vec<u8>> {
    let inp = Writer::default().bytes(cid).bytes(blob).u64(NOW).done();
    fields(&ffi(ktk_store_state, &inp).unwrap())
}

fn term_key() -> ([u8; 32], [u8; 32]) {
    let f = fields(&ffi(ktk_term_key_new, &[]).unwrap());
    assert_eq!(Keypair::from_seed(&a32(&f[0])).public()[..], f[1][..]);
    (a32(&f[0]), a32(&f[1]))
}

fn vote(
    cid: &[u8; 32],
    blob: &[u8],
    voter: &[u8; 32],
    cand: &[u8; 32],
    tk: &[u8; 32],
    why: u32,
) -> Result<Vec<u8>, i32> {
    let inp = Writer::default()
        .bytes(cid)
        .bytes(blob)
        .u64(NOW)
        .bytes(voter)
        .bytes(cand)
        .bytes(tk)
        .bytes(&state(cid, blob)[3])
        .u32(why)
        .done();
    ffi(ktk_vote_sign, &inp)
}

#[allow(clippy::too_many_arguments)]
fn quorum(
    cid: &[u8; 32],
    blob: &[u8],
    cand: &[u8; 32],
    tk: &[u8; 32],
    why: u32,
    votes: &[Vec<u8>],
    tkind: u32,
    tbytes: &[u8],
) -> Result<Vec<u8>, i32> {
    let inp = Writer::default()
        .bytes(cid)
        .bytes(blob)
        .u64(NOW)
        .bytes(cand)
        .bytes(tk)
        .bytes(&[0xE5; 32])
        .u32(why)
        .list(votes.iter().map(|v| v.as_slice()))
        .u32(tkind)
        .bytes(tbytes)
        .done();
    ffi(ktk_term_start_quorum, &inp)
}

#[test]
fn a_quorum_start_from_votes_moves_the_term() {
    let (c, blob) = store();
    let (_, adm) = seeds();
    let (tks, tkp) = term_key();
    let cand = Keypair::from_seed(&adm[1]).public();
    let va = vote(&c.cid, &blob, &adm[1], &cand, &tkp, 1).unwrap();
    let vb = vote(&c.cid, &blob, &adm[2], &cand, &tkp, 1).unwrap();
    assert_eq!(va.len(), ktk::term::VOTE_LEN);
    let v = Vote::parse(&vb).unwrap();
    assert_eq!(v.term(), 2);
    assert_eq!(&v.fields[102..134], &c.rekey.id()[..], "the base is the head");
    v.verify(&Keypair::from_seed(&adm[2]).public()).unwrap();
    // the keeper admin K is no voter; a candidate outside the set gets no vote
    assert_eq!(vote(&c.cid, &blob, &adm[0], &cand, &tkp, 1), Err(KTK_ERR_SIGNER));
    let k = Keypair::from_seed(&adm[0]).public();
    assert_eq!(vote(&c.cid, &blob, &adm[2], &k, &tkp, 1), Err(KTK_ERR_SIGNER));
    assert_eq!(vote(&c.cid, &blob, &adm[2], &cand, &tkp, 0), Err(KTK_ERR_VALUE));
    // one vote is no majority of three; a vote for another term key does not count
    assert_eq!(
        quorum(&c.cid, &blob, &adm[1], &tks, 1, std::slice::from_ref(&va), 0, &[]),
        Err(KTK_ERR_VOTES)
    );
    let (_, other) = term_key();
    let vo = vote(&c.cid, &blob, &adm[2], &cand, &other, 1).unwrap();
    assert_eq!(
        quorum(&c.cid, &blob, &adm[1], &tks, 1, &[va.clone(), vo], 0, &[]),
        Err(KTK_ERR_VOTES)
    );
    assert_eq!(
        quorum(&c.cid, &blob, &adm[1], &tks, 1, &[va.clone(), va.clone()], 0, &[]),
        Err(KTK_ERR_VOTES)
    );
    // votes for another reason do not count; a keeper lost reason needs its report
    assert_eq!(
        quorum(&c.cid, &blob, &adm[1], &tks, 3, &[va.clone(), vb.clone()], 0, &[]),
        Err(KTK_ERR_VOTES)
    );
    let lost: Vec<Vec<u8>> = [&adm[1], &adm[2]]
        .iter()
        .map(|s| vote(&c.cid, &blob, s, &cand, &tkp, 3).unwrap())
        .collect();
    assert_eq!(
        quorum(&c.cid, &blob, &adm[1], &tks, 3, &lost, 0, &[]),
        Err(KTK_ERR_TRIGGER)
    );
    // a vote is never spent on a base other than the voter's head
    let below = Writer::default()
        .bytes(&c.cid)
        .bytes(&blob)
        .u64(NOW)
        .bytes(&adm[2])
        .bytes(&cand)
        .bytes(&tkp)
        .bytes(&c.start.id())
        .u32(1)
        .done();
    assert_eq!(ffi(ktk_vote_sign, &below), Err(KTK_ERR_PREV));
    let start = quorum(&c.cid, &blob, &adm[1], &tks, 1, &[vb.clone(), va.clone()], 0, &[]).unwrap();
    let e = ktk::entry::Entry::parse(&start).unwrap();
    assert_eq!(e.pos(), ktk::types::Pos::new(0, 2, 0));
    let ts = TermStart::parse(&e.body).unwrap();
    assert_eq!(ts.term_key, tkp);
    assert_eq!(ts.keeper_admin, cand);
    // the store takes it: the term key in force is the new one
    let after = crate::tests::insert_pub(&c.cid, &blob, NOW, &[start]);
    let st = state(&c.cid, &after);
    assert_eq!(st[3], e.id(), "head");
    assert_eq!(st[5], tkp, "term key");
    assert_eq!(st[6], cand, "keeper admin");
}

#[test]
fn hand_off_and_lost_report_are_triggers() {
    let (c, blob) = store();
    let (_, adm) = seeds();
    let tk1 = &c.tk1;
    let (tks, tkp) = term_key();
    let cand = Keypair::from_seed(&adm[2]).public();
    // the hand-off is signed by the term key in force only
    let ho = |seed: &[u8; 32]| {
        let inp = Writer::default()
            .bytes(&c.cid)
            .bytes(&blob)
            .u64(NOW)
            .bytes(seed)
            .bytes(&cand)
            .bytes(&tkp)
            .bytes(&c.rekey.id())
            .done();
        ffi(ktk_hand_off_sign, &inp)
    };
    assert_eq!(ho(&[0x42; 32]), Err(KTK_ERR_SIGNER));
    let tk1_seed = crate::tests::term_seed_v2();
    assert_eq!(Keypair::from_seed(&tk1_seed).public(), tk1.public());
    let sig = ho(&tk1_seed).unwrap();
    assert_eq!(sig.len(), 64);
    let vs: Vec<Vec<u8>> = [&adm[2], &adm[3]]
        .iter()
        .map(|s| vote(&c.cid, &blob, s, &cand, &tkp, 4).unwrap())
        .collect();
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(quorum(&c.cid, &blob, &adm[2], &tks, 4, &vs, 1, &bad).is_err());
    let s = quorum(&c.cid, &blob, &adm[2], &tks, 4, &vs, 1, &sig).unwrap();
    let after = crate::tests::insert_pub(&c.cid, &blob, NOW, &[s]);
    assert_eq!(state(&c.cid, &after)[5], tkp);
    // a lost report by the keeper admin K, or by the owner key; nobody else
    let lr = |seed: &[u8; 32]| {
        let inp = Writer::default()
            .bytes(&c.cid)
            .bytes(&blob)
            .u64(NOW)
            .bytes(seed)
            .u64(NOW - 60)
            .done();
        ffi(ktk_lost_report_sign, &inp)
    };
    assert_eq!(lr(&adm[1]), Err(KTK_ERR_SIGNER));
    let (o0, _) = seeds();
    let by_owner = LostReport::parse(&lr(&o0).unwrap()).unwrap();
    assert_eq!((by_owner.rotations, by_owner.term), (0, 1));
    let rep = lr(&adm[0]).unwrap();
    assert_eq!(rep.len(), ktk::term::LOST_REPORT_LEN);
    let (tks3, tkp3) = term_key();
    let vs3: Vec<Vec<u8>> = [&adm[1], &adm[3]]
        .iter()
        .map(|s| vote(&c.cid, &blob, s, &Keypair::from_seed(&adm[3]).public(), &tkp3, 3).unwrap())
        .collect();
    let s3 = quorum(&c.cid, &blob, &adm[3], &tks3, 3, &vs3, 2, &rep).unwrap();
    let after3 = crate::tests::insert_pub(&c.cid, &blob, NOW, &[s3]);
    assert_eq!(state(&c.cid, &after3)[5], tkp3);
}

#[test]
fn an_owner_start_takes_the_next_term() {
    let (c, blob) = store();
    let (o0, adm) = seeds();
    let (_, tkp) = term_key();
    let keeper = Keypair::from_seed(&adm[1]).public();
    let voters: Vec<u8> = [&adm[0], &adm[2]]
        .iter()
        .flat_map(|s| Keypair::from_seed(s).public())
        .collect();
    let start = |seed: &[u8; 32], pinned: &[u8], silence: u32| {
        let inp = Writer::default()
            .bytes(&c.cid)
            .bytes(&blob)
            .u64(NOW)
            .bytes(seed)
            .bytes(&keeper)
            .bytes(&tkp)
            .bytes(&[0xE6; 32])
            .bytes(pinned)
            .u32(silence)
            .u32(20)
            .u32(120)
            .bytes(&voters)
            .done();
        ffi(ktk_term_start_owner, &inp)
    };
    assert_eq!(start(&adm[0], &[], 360), Err(KTK_ERR_SIGNER), "not the owner key");
    assert_eq!(
        start(&o0, &[0x99; 32], 360),
        Err(KTK_ERR_NOT_HELD),
        "no such step"
    );
    assert_eq!(start(&o0, &[], 59), Err(KTK_ERR_VALUE), "timeout out of range");
    let w = start(&o0, &c.genesis.id(), 360).unwrap();
    assert_eq!(start(&o0, &[], 360).unwrap().len(), w.len());
    let e = ktk::entry::Entry::parse(&w).unwrap();
    assert_eq!(e.pos(), ktk::types::Pos::new(0, 2, 0));
    let after = crate::tests::insert_pub(&c.cid, &blob, NOW, &[w]);
    let st = state(&c.cid, &after);
    assert_eq!(st[5], tkp);
    assert_eq!(st[6], keeper);
    assert_eq!(st[7], voters, "the new voter set");
}

/// the V23a descriptor comes out of the store byte for byte: V5 genesis, V6 owner start, three door keys with
/// the V18 public key, term key 1
#[test]
fn a_descriptor_from_the_store_is_v23a() {
    let (c, blob) = store();
    let v = load("vectors-0.4.json");
    let want = hx(&v["V23a_descriptor"]["value"]["descriptor"]);
    let parsed = ktk::descriptor::Descriptor::parse(&want).unwrap();
    let day = parsed.door_keys[1].day;
    let pk = parsed.door_keys[0].public.clone();
    let items: Vec<Vec<u8>> = [day - 1, day, day + 1]
        .iter()
        .map(|d| {
            let mut v = Vec::new();
            ktk::descriptor::DoorKey::sign(&c.tk1, &c.cid, *d, pk.clone()).encode(&mut v);
            v
        })
        .collect();
    let mut ra = [0u8; 64];
    for i in 0..32 {
        ra[i] = 0x31 + i as u8;
        ra[32 + i] = 0x51 + i as u8;
    }
    let sign = |seed: &[u8; 32], seq: u64, items: &[Vec<u8>]| {
        let inp = Writer::default()
            .bytes(&c.cid)
            .bytes(&blob)
            .u64(NOW)
            .bytes(seed)
            .u64(seq)
            .list(items.iter().map(|x| x.as_slice()))
            .bytes(&ra)
            .u32(231)
            .u32(20)
            .u32(8)
            .u32(60)
            .u32(1)
            .bytes(&[])
            .done();
        ffi(ktk_descriptor_sign, &inp)
    };
    let tk = crate::tests::term_seed_v2();
    let d1 = sign(&tk, 1, &items).unwrap();
    assert_eq!(d1, want, "231 rounds to 230 and the rest is the vector");
    assert_eq!(sign(&[0x42; 32], 1, &items), Err(KTK_ERR_SIGNER));
    assert_eq!(sign(&tk, 1, &items[..2]), Err(KTK_ERR_FRAMING));
    // days that do not follow each other are refused by the reader's own check
    let swapped = [items[1].clone(), items[0].clone(), items[2].clone()];
    assert!(matches!(sign(&tk, 1, &swapped), Err(1..=35)));
    // the check gives the fields
    let f = fields(
        &ffi(
            ktk_descriptor_check,
            &Writer::default().bytes(&c.cid).bytes(&d1).done(),
        )
        .unwrap(),
    );
    assert_eq!(f[0], 1u64.to_le_bytes());
    assert_eq!(f[1], c.genesis.id());
    assert_eq!(f[8], c.tk1.public());
    assert_eq!(fields(&f[10]).len(), 3);
    assert_eq!(f[11], ra);
    assert_eq!(f[12], 230u32.to_le_bytes());
    let other = Writer::default().bytes(&[9; 32]).bytes(&d1).done();
    assert_eq!(ffi(ktk_descriptor_check, &other), Err(KTK_ERR_CID));
    // a higher sequence is newer, not the other way round; nothing held takes anything
    let d2 = sign(&tk, 2, &items).unwrap();
    let newer = |a: &[u8], b: &[u8]| {
        let inp = Writer::default().bytes(&c.cid).bytes(a).bytes(b).done();
        fields(&ffi(ktk_descriptor_newer, &inp).unwrap())
    };
    assert_eq!(newer(&d2, &d1), vec![1u32.to_le_bytes().to_vec(), vec![]]);
    assert_eq!(newer(&d1, &d2), vec![0u32.to_le_bytes().to_vec(), vec![]]);
    assert_eq!(newer(&d1, &d1)[0], 0u32.to_le_bytes());
    assert_eq!(newer(&d1, &[])[0], 1u32.to_le_bytes());
}

/// a public community, history off, P 900: genesis and owner start with the term key TERM_SEED
struct Public {
    cid: [u8; 32],
    store: Vec<u8>,
    descriptor: Vec<u8>,
    keeper: Vec<u8>,
    epoch: Vec<u8>,
}

const P: u32 = 900;

fn public(history_on: bool) -> Public {
    use ktk::owner::Genesis;
    use ktk::term::{OwnerFields, Reason, StartHeader};
    let o = Keypair::from_seed(&[0x61; 32]);
    let tk = Keypair::from_seed(&crate::tests::TERM_SEED);
    let g = Genesis {
        owner_key: o.public(),
        chain_head: [0x62; 32],
        salt: [0x63; 16],
        community_type: ktk::owner::CommunityType::Public,
        history_on,
        period: if history_on { 0 } else { P as u16 },
    };
    let genesis = ktk::owner::build_genesis(&g, &o);
    let cid = g.cid();
    let ts = TermStart {
        reason: Reason::Owner,
        keeper_admin: Keypair::from_seed(&[0x64; 32]).public(),
        term_key: tk.public(),
        relay_write_key: [0xE0; 32],
        owner: Some(OwnerFields {
            pinned_rotation: genesis.id(),
            silence_minutes: 360,
            step_minutes: 20,
            vote_wait_seconds: 120,
            voters: vec![],
        }),
    };
    let sh = StartHeader {
        cid,
        rotations: 0,
        term: 1,
        base: genesis.id(),
        time: 1_795_000_000,
        epoch: [0; 32],
        // with history off a start's period is that of its time (4.1)
        period: if history_on { 0 } else { 1_795_000_000 / P },
    };
    let start = ktk::term::build_owner_start(&sh, &ts, &o);
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&cid).done()).unwrap();
    let store = crate::tests::insert_pub(&cid, &blob, NOW, &[genesis.encode(), start.encode()]);
    let pk = ktk::xwing::public_key(&[0x65; 32]).unwrap().to_vec();
    let items: Vec<Vec<u8>> = [20_000, 20_001, 20_002]
        .iter()
        .map(|d| {
            let mut v = Vec::new();
            ktk::descriptor::DoorKey::sign(&tk, &cid, *d, pk.clone()).encode(&mut v);
            v
        })
        .collect();
    let inp = Writer::default()
        .bytes(&cid)
        .bytes(&store)
        .u64(NOW)
        .bytes(&crate::tests::TERM_SEED)
        .u64(1)
        .list(items.iter().map(|x| x.as_slice()))
        .bytes(&[0x66; 64])
        .u32(3)
        .u32(20)
        .u32(8)
        .u32(60)
        .u32(1)
        .bytes(&[])
        .done();
    let descriptor = ffi(ktk_descriptor_sign, &inp).unwrap_or_else(|c| panic!("descriptor_sign {c}"));
    // the first keying of a public tree with one member, at period 3
    let mut w = Writer::default();
    w.bytes(&cid)
        .u32(2)
        .u32(u32::from(history_on))
        .u32(3)
        .bytes(&crate::tests::leaves(&[1]));
    let period = if history_on { 0 } else { 3 };
    w.bytes(&crate::tests::TERM_SEED)
        .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
        .bytes(&start.id())
        .u64(1_790_000_001)
        .bytes(&[0; 32])
        .u32(period)
        .u32(1)
        .bytes(&[5; 32])
        .u32(period);
    let r1 = crate::tests::rk(&ffi(ktk_keeper_first_keying, &w.done()).unwrap());
    Public {
        cid,
        store,
        descriptor,
        keeper: r1.keeper,
        epoch: r1.epoch,
    }
}

fn own_issuer() -> Vec<u8> {
    let mut v = 0u16.to_be_bytes().to_vec();
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&Keypair::from_seed(&crate::tests::TERM_SEED).public());
    v
}

fn room(slot: u8) -> Vec<u8> {
    let mut v = vec![slot];
    v.extend_from_slice(&[0x70 + slot; 16]);
    v.extend_from_slice(&[3, 0, 1, 0xFF, 0, 1, 0, 0, 0, 0]);
    let mut name = [0u8; 64];
    name[..4].copy_from_slice(b"News");
    v.extend_from_slice(&name);
    v
}

#[allow(clippy::too_many_arguments)]
fn seal(
    x: &Public,
    history_on: bool,
    l: &[u8; 32],
    time: u64,
    seq: u32,
    issuers: &[Vec<u8>],
    rooms: &[Vec<u8>],
    posts: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, i32> {
    let inp = Writer::default()
        .bytes(&x.cid)
        .u32(2)
        .u32(u32::from(history_on))
        .bytes(&x.keeper)
        .bytes(&crate::tests::TERM_SEED)
        .bytes(l)
        .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
        .bytes(&[0x67; 32])
        .u64(time)
        .u32(if history_on { 0 } else { P })
        .u32(seq)
        .bytes("Café".as_bytes())
        .bytes(b"About us")
        .bytes(&[])
        .list(rooms.iter().map(|v| v.as_slice()))
        .list(issuers.iter().map(|v| v.as_slice()))
        .list(posts.iter().map(|v| v.as_slice()))
        .done();
    ffi(ktk_capsule_seal, &inp).map(|o| fields(&o))
}

fn open(x: &Public, l: &[u8; 32], capsule: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let inp = Writer::default()
        .bytes(&x.cid)
        .bytes(&x.descriptor)
        .bytes(l)
        .bytes(capsule)
        .done();
    ffi(ktk_capsule_open, &inp).map(|o| fields(&o))
}

#[test]
fn a_reader_opens_what_a_joiner_would_see() {
    let x = public(false);
    let l = [0x68; 32];
    let t = u64::from(P) * 4 + 5;
    let post = {
        let mut v = vec![1u8];
        v.extend_from_slice(&[0x69; 16]);
        v.extend_from_slice(&[0x6A; 32]);
        v
    };
    let s = seal(
        &x,
        false,
        &l,
        t,
        1,
        &[own_issuer()],
        &[room(1)],
        std::slice::from_ref(&post),
    )
    .unwrap();
    assert_eq!(s[0].len(), ktk::capsule::LEN);
    assert_eq!(s[1], x.epoch, "the keeper's newest epoch");
    assert_eq!(s[2], 4u32.to_le_bytes(), "floor(time / P)");
    let o = open(&x, &l, &s[0]).unwrap();
    assert_eq!(o[2], x.epoch);
    assert_eq!(o[3], 4u32.to_le_bytes());
    assert_eq!(o[4], 1u32.to_le_bytes());
    assert_eq!(o[8], [0u8; 32], "no history secret with history off");
    assert_eq!(&o[9][..5], "Café".as_bytes());
    assert_eq!(fields(&o[12]), vec![room(1)]);
    assert_eq!(fields(&o[13]), vec![own_issuer()]);
    assert_eq!(fields(&o[14]), vec![post.clone()]);
    // the content key is the one a member who joins in that period derives
    let j = fields(
        &ffi(
            ktk_join_request,
            &Writer::default()
                .bytes(&x.cid)
                .bytes(&[1; 32])
                .bytes(&[3; 32])
                .bytes(b"Aster")
                .bytes(&[5; 16])
                .u64(1_790_000_000)
                .bytes(b"")
                .done(),
        )
        .unwrap(),
    );
    let jp = Writer::default()
        .bytes(&x.cid)
        .u32(2)
        .u32(0)
        .bytes(&x.keeper)
        .bytes(&crate::tests::TERM_SEED)
        .u32(1)
        .u32(5)
        .bytes(&j[0])
        .u32(4)
        .u32(1)
        .u32(1)
        .u32(1)
        .u64(1)
        .bytes(b"")
        .bytes(&[0; 16])
        .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
        .bytes(&x.epoch)
        .bytes(&[0; 32])
        .bytes(&crate::tests::list(&[]))
        .bytes(&crate::tests::list(&[]))
        .done();
    let p = fields(&ffi(ktk_keeper_join_packet, &jp).unwrap());
    let m = fields(
        &ffi(
            ktk_join_packet_open,
            &Writer::default()
                .bytes(&x.cid)
                .u32(0)
                .bytes(&j[4])
                .bytes(&j[0])
                .bytes(&p[1])
                .bytes(&p[2])
                .bytes(&Keypair::from_seed(&crate::tests::TERM_SEED).public())
                .done(),
        )
        .unwrap(),
    );
    let ek = fields(
        &ffi(
            ktk_epoch_keys,
            &Writer::default()
                .bytes(&x.cid)
                .u32(0)
                .bytes(&m[0])
                .bytes(&x.epoch)
                .bytes(&[])
                .done(),
        )
        .unwrap(),
    );
    assert_eq!(o[6], ek[0], "CK at ER");
    assert_eq!(o[7], m[9], "read-auth seed of the rekey");
    // two seals at one sequence draw two salts
    let s2 = seal(
        &x,
        false,
        &l,
        t,
        1,
        &[own_issuer()],
        &[room(1)],
        std::slice::from_ref(&post),
    )
    .unwrap();
    assert_ne!(s2[0], s[0]);
    // another L opens nothing; a flipped byte fails the signature; another cid is refused
    assert_eq!(open(&x, &[0x6B; 32], &s[0]), Err(KTK_ERR_AEAD));
    let mut bad = s[0].clone();
    bad[200] ^= 1;
    assert_eq!(open(&x, &l, &bad), Err(KTK_ERR_SIGNATURE));
    let mut short = s[0].clone();
    short.pop();
    assert!(matches!(open(&x, &l, &short), Err(1..=35)));
    // a clear byte (the sequence) changed: the signature fails before anything is opened
    let mut seqb = s[0].clone();
    seqb[118] ^= 1;
    assert_eq!(open(&x, &l, &seqb), Err(KTK_ERR_SIGNATURE));
    // signed by a key that is not the descriptor's term key at the head's term: 16
    let c0 = ktk::capsule::Capsule::parse(&s[0]).unwrap();
    let other = Keypair::from_seed(&[0x6D; 32]);
    let contents = ktk::capsule::Contents {
        content_key: zeroize::Zeroizing::new([1; 32]),
        read_auth_seed: zeroize::Zeroizing::new([2; 32]),
        history_secret: zeroize::Zeroizing::new([0; 32]),
        name: [0; 64],
        about: [0; 512],
        avatar: [0; 64],
        rooms: vec![],
        issuers: vec![ktk::capsule::Issuer {
            rotations: 0,
            term: 1,
            key: other.public(),
        }],
        post_keys: vec![],
    };
    let forged = ktk::capsule::Capsule::seal(
        &ktk::capsule::Seal {
            cid: x.cid,
            head: c0.head,
            er: c0.er,
            seq: 2,
            time: c0.time,
            history: ktk::tree::History::Off,
            period_seconds: P as u16,
            salt: [3; 16],
            l: &l,
            contents: &contents,
        },
        &other,
    )
    .unwrap();
    assert_eq!(open(&x, &l, &forged.encode()), Err(KTK_ERR_SIGNER));
}

#[test]
fn capsules_refuse_what_10_8_refuses() {
    let x = public(false);
    let l = [0x68; 32];
    let t = u64::from(P) * 4 + 5;
    let iss = own_issuer();
    // sequence 0, no own term among the issuers, issuers out of order, too many rooms or posts
    assert_eq!(
        seal(&x, false, &l, t, 0, std::slice::from_ref(&iss), &[], &[]),
        Err(KTK_ERR_VALUE)
    );
    let mut later = iss.clone();
    later[5] = 2;
    let mut other = later.clone();
    other[6..].copy_from_slice(&Keypair::from_seed(&[0x6C; 32]).public());
    assert_eq!(
        seal(&x, false, &l, t, 1, std::slice::from_ref(&other), &[], &[]),
        Err(KTK_ERR_VALUE)
    );
    assert_eq!(
        seal(&x, false, &l, t, 1, &[other.clone(), iss.clone()], &[], &[]),
        Err(KTK_ERR_ORDER)
    );
    assert!(seal(&x, false, &l, t, 1, &[iss.clone(), other], &[], &[]).is_ok());
    let nine: Vec<Vec<u8>> = (0..9).map(room).collect();
    assert_eq!(
        seal(&x, false, &l, t, 1, std::slice::from_ref(&iss), &nine, &[]),
        Err(KTK_ERR_CAP)
    );
    let posts: Vec<Vec<u8>> = (0..51).map(|i| vec![i as u8; 49]).collect();
    assert_eq!(
        seal(&x, false, &l, t, 1, std::slice::from_ref(&iss), &[], &posts),
        Err(KTK_ERR_CAP)
    );
    assert!(seal(&x, false, &l, t, 1, std::slice::from_ref(&iss), &[], &posts[..50]).is_ok());
    // a period before the keeper's tree cannot be keyed
    assert_eq!(
        seal(
            &x,
            false,
            &l,
            u64::from(P) * 2,
            1,
            std::slice::from_ref(&iss),
            &[],
            &[]
        ),
        Err(KTK_ERR_PERIOD)
    );
    // a room name that is no text
    let mut r = room(1);
    r[30] = 0xFF;
    assert_eq!(
        seal(&x, false, &l, t, 1, std::slice::from_ref(&iss), &[r], &[]),
        Err(KTK_ERR_TEXT)
    );
    // a members-only or archived room is not listed
    for f in [1u8, 2] {
        let mut r = room(1);
        r[18] = f;
        assert_eq!(
            seal(&x, false, &l, t, 1, std::slice::from_ref(&iss), &[r], &[]),
            Err(KTK_ERR_VALUE)
        );
    }
    // a private tree has no capsule
    let private = Writer::default()
        .bytes(&x.cid)
        .u32(1)
        .u32(0)
        .bytes(&x.keeper)
        .bytes(&crate::tests::TERM_SEED)
        .bytes(&l)
        .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
        .bytes(&[0x67; 32])
        .u64(t)
        .u32(P)
        .u32(1)
        .bytes(b"")
        .bytes(b"")
        .bytes(&[])
        .list([])
        .list([iss.as_slice()])
        .list([])
        .done();
    assert_eq!(ffi(ktk_capsule_seal, &private), Err(KTK_ERR_VALUE));
}

#[test]
fn history_on_capsules_carry_the_history_secret_and_no_post_keys() {
    let x = public(true);
    let l = [0x68; 32];
    let iss = own_issuer();
    let s = seal(
        &x,
        true,
        &l,
        1_795_000_100,
        1,
        std::slice::from_ref(&iss),
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(s[2], 0u32.to_le_bytes(), "period 0 with history on");
    let o = open(&x, &l, &s[0]).unwrap();
    assert_ne!(o[8], [0u8; 32], "the history secret");
    assert!(fields(&o[14]).is_empty());
    let post = vec![1u8; 49];
    assert_eq!(
        seal(&x, true, &l, 1, 1, std::slice::from_ref(&iss), &[], &[post]),
        Err(KTK_ERR_VALUE)
    );
    // after a rekey the capsule's history secret opens that rekey's history link to the epoch before
    let mut w = Writer::default();
    w.bytes(&x.cid)
        .u32(2)
        .u32(1)
        .bytes(&x.keeper)
        .u32(1)
        .bytes(&crate::tests::leaves(&[]))
        .bytes(&crate::tests::leaves(&[2]));
    crate::tests::entry_fields(&mut w, 2, &x.epoch, &x.epoch, 0);
    let r2 = crate::tests::rk(&ffi(ktk_keeper_rekey, &w.done()).unwrap());
    let x2 = Public {
        keeper: r2.keeper.clone(),
        epoch: r2.epoch.clone(),
        ..x
    };
    let s2 = seal(
        &x2,
        true,
        &l,
        1_795_000_200,
        2,
        std::slice::from_ref(&iss),
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(s2[1], r2.epoch);
    let o2 = open(&x2, &l, &s2[0]).unwrap();
    let e = ktk::entry::Entry::parse(&r2.wire).unwrap();
    let hd = ktk::rekey::RekeyHeader::parse(&e.body).unwrap();
    let (ck, hs) = ktk::epoch::open_history_link(
        &a32(&o2[8]),
        &x2.cid,
        &e.header.prefix.prev,
        &hd.history_link.unwrap(),
    )
    .unwrap();
    assert_eq!(&ck[..], &o[6][..], "the CK of the epoch before");
    assert_eq!(&hs[..], &o[8][..], "and its history secret");
}

#[test]
fn a_digest_header_is_checked_under_its_term_key() {
    let tk = Keypair::from_seed(&[0x71; 32]);
    let d = digest(&tk);
    let b = d.encode();
    let check = |cid: &[u8; 32], b: &[u8], k: &[u8; 32]| {
        ffi(
            ktk_digest_check,
            &Writer::default().bytes(cid).bytes(b).bytes(k).done(),
        )
        .map(|o| fields(&o))
    };
    let f = check(&CID, &b, &tk.public()).unwrap();
    assert_eq!(f.len(), 16);
    assert_eq!(f[0], 1u32.to_le_bytes());
    assert_eq!(f[6], 12u32.to_le_bytes());
    assert_eq!(f[10], [3; 32]);
    assert_eq!(f[15], d.id());
    assert_eq!(check(&[9; 32], &b, &tk.public()), Err(KTK_ERR_CID));
    assert_eq!(
        check(&CID, &b, &Keypair::from_seed(&[0x72; 32]).public()),
        Err(KTK_ERR_SIGNER)
    );
    let mut bad = b.clone();
    bad[60] ^= 1;
    assert!(matches!(check(&CID, &bad, &tk.public()), Err(1..=35)));
}

/// a valid input for every abi 3 call, for the boundary fuzz
pub(crate) fn corpus() -> Vec<(&'static str, crate::tests::Ext, Vec<u8>)> {
    let (c, blob) = store();
    let (o0, adm) = seeds();
    let h = head();
    let ban = Action::Ban {
        delete_all: false,
        heads: vec![[0x77; 32]],
    };
    let (tks, tkp) = term_key();
    let cand = Keypair::from_seed(&adm[1]).public();
    let va = vote(&c.cid, &blob, &adm[1], &cand, &tkp, 1).unwrap();
    let vb = vote(&c.cid, &blob, &adm[2], &cand, &tkp, 1).unwrap();
    let x = public(false);
    let l = [0x68; 32];
    let t = u64::from(P) * 4 + 5;
    let capsule = seal(&x, false, &l, t, 1, &[own_issuer()], &[room(1)], &[]).unwrap()[0].clone();
    let w = |f: &dyn Fn(&mut Writer)| {
        let mut w = Writer::default();
        f(&mut w);
        w.done().to_vec()
    };
    vec![
        (
            "request_sign",
            ktk_request_sign as crate::tests::Ext,
            w(&|w| {
                w.bytes(&CID)
                    .bytes(&[0x51; 32])
                    .bytes(&h.pos.bytes())
                    .bytes(&h.id)
                    .u64(1)
                    .u32(4)
                    .bytes(&ban.encode());
            }),
        ),
        (
            "rollover_request",
            ktk_rollover_request,
            w(&|w| {
                w.bytes(&CID)
                    .bytes(&[1; 32])
                    .bytes(&[2; 32])
                    .bytes(&[4; 32])
                    .bytes(&h.pos.bytes())
                    .bytes(&h.id)
                    .u64(1);
            }),
        ),
        ("term_key_new", ktk_term_key_new, Vec::new()),
        (
            "vote_sign",
            ktk_vote_sign,
            w(&|w| {
                w.bytes(&c.cid)
                    .bytes(&blob)
                    .u64(NOW)
                    .bytes(&adm[2])
                    .bytes(&cand)
                    .bytes(&tkp)
                    .bytes(&c.rekey.id())
                    .u32(1);
            }),
        ),
        (
            "hand_off_sign",
            ktk_hand_off_sign,
            w(&|w| {
                w.bytes(&c.cid)
                    .bytes(&blob)
                    .u64(NOW)
                    .bytes(&crate::tests::term_seed_v2())
                    .bytes(&cand)
                    .bytes(&tkp)
                    .bytes(&c.rekey.id());
            }),
        ),
        (
            "lost_report_sign",
            ktk_lost_report_sign,
            w(&|w| {
                w.bytes(&c.cid).bytes(&blob).u64(NOW).bytes(&adm[0]).u64(NOW);
            }),
        ),
        (
            "term_start_owner",
            ktk_term_start_owner,
            w(&|w| {
                w.bytes(&c.cid)
                    .bytes(&blob)
                    .u64(NOW)
                    .bytes(&o0)
                    .bytes(&cand)
                    .bytes(&tkp)
                    .bytes(&[0xE6; 32])
                    .bytes(&[])
                    .u32(360)
                    .u32(20)
                    .u32(120)
                    .bytes(&[]);
            }),
        ),
        (
            "term_start_quorum",
            ktk_term_start_quorum,
            w(&|w| {
                w.bytes(&c.cid)
                    .bytes(&blob)
                    .u64(NOW)
                    .bytes(&adm[1])
                    .bytes(&tks)
                    .bytes(&[0xE5; 32])
                    .u32(1)
                    .list([va.as_slice(), vb.as_slice()])
                    .u32(0)
                    .bytes(&[]);
            }),
        ),
        (
            "descriptor_check",
            ktk_descriptor_check,
            w(&|w| {
                w.bytes(&x.cid).bytes(&x.descriptor);
            }),
        ),
        (
            "descriptor_newer",
            ktk_descriptor_newer,
            w(&|w| {
                w.bytes(&x.cid).bytes(&x.descriptor).bytes(&[]);
            }),
        ),
        (
            "descriptor_sign",
            ktk_descriptor_sign,
            w(&|w| {
                let pk = ktk::xwing::public_key(&[0x65; 32]).unwrap().to_vec();
                let tk = Keypair::from_seed(&crate::tests::TERM_SEED);
                let items: Vec<Vec<u8>> = [1u32, 2, 3]
                    .iter()
                    .map(|d| {
                        let mut v = Vec::new();
                        ktk::descriptor::DoorKey::sign(&tk, &x.cid, *d, pk.clone()).encode(&mut v);
                        v
                    })
                    .collect();
                w.bytes(&x.cid)
                    .bytes(&x.store)
                    .u64(NOW)
                    .bytes(&crate::tests::TERM_SEED)
                    .u64(2)
                    .list(items.iter().map(|v| v.as_slice()))
                    .bytes(&[0x66; 64])
                    .u32(3)
                    .u32(20)
                    .u32(8)
                    .u32(60)
                    .u32(1)
                    .bytes(&[]);
            }),
        ),
        (
            "capsule_seal",
            ktk_capsule_seal,
            w(&|w| {
                w.bytes(&x.cid)
                    .u32(2)
                    .u32(0)
                    .bytes(&x.keeper)
                    .bytes(&crate::tests::TERM_SEED)
                    .bytes(&l)
                    .bytes(&ktk::types::Pos::new(0, 1, 1).bytes())
                    .bytes(&[0x67; 32])
                    .u64(t)
                    .u32(P)
                    .u32(1)
                    .bytes(b"a")
                    .bytes(b"b")
                    .bytes(&[])
                    .list([room(1).as_slice()])
                    .list([own_issuer().as_slice()])
                    .list([]);
            }),
        ),
        (
            "post_seal",
            ktk_post_seal,
            w(&|w| {
                w.bytes(&CK)
                    .bytes(&CID)
                    .bytes(&STREAM)
                    .bytes(&[8; 32])
                    .u32(5)
                    .bytes(&[0x90; 32])
                    .bytes(&post_cert())
                    .u32(1)
                    .bytes(&mention_pub())
                    .u64(3)
                    .bytes(&[0x44; 16])
                    .u64(1)
                    .bytes(b"hi")
                    .bytes(&[]);
            }),
        ),
        (
            "post_open",
            ktk_post_open,
            w(&|w| {
                let s = post_seal(0, true, b"hello", &[]).unwrap();
                w.u32(1)
                    .bytes(&CK)
                    .bytes(&CID)
                    .bytes(&STREAM)
                    .bytes(&s[0])
                    .bytes(&post_cert())
                    .list([own_issuer().as_slice()])
                    .bytes(&[]);
            }),
        ),
        (
            "digest_check",
            ktk_digest_check,
            w(&|w| {
                let tk = Keypair::from_seed(&[0x71; 32]);
                w.bytes(&CID).bytes(&digest_header(&tk)).bytes(&tk.public());
            }),
        ),
        (
            "capsule_open",
            ktk_capsule_open,
            w(&|w| {
                w.bytes(&x.cid).bytes(&x.descriptor).bytes(&l).bytes(&capsule);
            }),
        ),
    ]
}

/// a daily digest header signed by tk
fn digest(tk: &Keypair) -> ktk::digest::DigestHeader {
    use ktk::digest::DigestHeader;
    use ktk::types::Er;
    let day = 20_000u64 * 86_400;
    DigestHeader {
        dtype: 1,
        cid: CID,
        rotations: 0,
        term: 1,
        start_er: Er {
            epoch: [1; 32],
            period: 10,
        },
        end_er: Er {
            epoch: [2; 32],
            period: 12,
        },
        start_time: day,
        end_time: day + 86_400,
        end_head: Head {
            pos: ktk::types::Pos::new(0, 1, 9),
            id: [3; 32],
        },
        salt: [4; 16],
        parts_root: [5; 32],
        kcv: [6; 16],
        extras: [7; 112],
        list: false,
        depth: 8,
        list_len: 0,
        signer: [0; 8],
        sig: [0; 64],
    }
    .sign(tk, &mut 0)
    .unwrap()
}

fn digest_header(tk: &Keypair) -> Vec<u8> {
    digest(tk).encode()
}

/// a link reset's rekey: kind 1 with nothing removed or joined renews only the root, and every member takes
/// it without a new leaf or certificate
#[test]
fn a_reset_rekey_renews_only_the_root() {
    use crate::tests::{apply, first_keying, keys_of, rebuilt_member, rekey};
    let r1 = first_keying(4, &[0, 9]);
    let a = rebuilt_member(&r1, 0, true, &[]).unwrap();
    let b = rebuilt_member(&r1, 9, true, &[]).unwrap();
    let r2 = rekey(&r1.keeper, 1, &[], &[], 2, &r1.epoch, 4).unwrap();
    let e = ktk::entry::Entry::parse(&r2.wire).unwrap();
    let hd = ktk::rekey::RekeyHeader::parse(&e.body).unwrap();
    assert_eq!(hd.kind, 1);
    assert_eq!(hd.wrap_count, 2, "node 1 under nodes 2 and 3");
    let a2 = apply(&a, &r2).unwrap();
    let b2 = apply(&b, &r2).unwrap();
    let k2 = keys_of(&a2, &r2.epoch);
    assert_eq!(k2, keys_of(&b2, &r2.epoch));
    assert_ne!(k2[0], keys_of(&a, &r1.epoch)[0], "a new content key");
    // a reset on a tree with one member only: one wrap; a further rekey still works
    let r3 = rekey(&r2.keeper, 1, &[9], &[], 3, &r2.epoch, 4).unwrap();
    assert!(apply(&a2, &r3).is_ok());
    assert!(apply(&b2, &r3).is_err(), "the removed member opens nothing");
    let r4 = rekey(&r3.keeper, 1, &[], &[], 4, &r3.epoch, 4).unwrap();
    let h4 = ktk::rekey::RekeyHeader::parse(&ktk::entry::Entry::parse(&r4.wire).unwrap().body).unwrap();
    assert_eq!(h4.wrap_count, 1);
    assert!(apply(&apply(&a2, &r3).unwrap(), &r4).is_ok());
}

const STREAM: [u8; 16] = [7; 16];
const CK: [u8; 32] = [9; 32];

fn mention_pub() -> Vec<u8> {
    ktk::xwing::public_key(&[0x33; 32]).unwrap().to_vec()
}

/// a certificate for the pseudonym [0x90; 32], issued in term 1 by TERM_SEED, naming the mention key
fn post_cert() -> Vec<u8> {
    let term = Keypair::from_seed(&crate::tests::TERM_SEED);
    ktk::certificate::Certificate {
        cid: CID,
        mc: Keypair::from_seed(&[0x90; 32]).public(),
        mention_commitment: ktk::label::hl("mention key", &[&mention_pub()]),
        rollover_commitment: [2; 32],
        role: 1,
        term: 1,
        issued: 1,
        issuer: term.kid(),
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(&term)
    .encode()
}

fn post_seal(full: u32, mention: bool, body: &[u8], notice: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    let mk = if mention { mention_pub() } else { Vec::new() };
    let inp = Writer::default()
        .bytes(&CK)
        .bytes(&CID)
        .bytes(&STREAM)
        .bytes(&[8; 32])
        .u32(5)
        .bytes(&[0x90; 32])
        .bytes(&post_cert())
        .u32(full)
        .bytes(&mk)
        .u64(3)
        .bytes(&[0x44; 16])
        .u64(1_795_000_000)
        .bytes(body)
        .bytes(notice)
        .done();
    ffi(ktk_post_seal, &inp).map(|o| fields(&o))
}

fn post_open(
    kind: u32,
    key: &[u8],
    stream: &[u8; 16],
    post: &[u8],
    cert: &[u8],
    issuers: &[Vec<u8>],
    notice: &[u8],
) -> Result<Vec<Vec<u8>>, i32> {
    let inp = Writer::default()
        .u32(kind)
        .bytes(key)
        .bytes(&CID)
        .bytes(stream)
        .bytes(post)
        .bytes(cert)
        .list(issuers.iter().map(|v| v.as_slice()))
        .bytes(notice)
        .done();
    ffi(ktk_post_open, &inp).map(|o| fields(&o))
}

#[test]
fn a_post_seals_in_its_class_and_opens_with_either_key() {
    let iss = vec![own_issuer()];
    let s = post_seal(0, true, b"hello", &[]).unwrap();
    assert_eq!(s.len(), 4);
    assert_eq!(
        s[0].len(),
        1_536,
        "85 + flags, hash, mention key, fields, body, signature, tag in 256 B steps"
    );
    assert_eq!(s[3], ktk::post::commitment(&a32(&s[2])));
    let cert = post_cert();
    let o = post_open(1, &CK, &STREAM, &s[0], &cert, &iss, &[]).unwrap();
    assert_eq!(o[0], 2u32.to_le_bytes(), "hash only, mention key");
    assert_eq!(o[1], s[1]);
    assert_eq!(o[3], 5u32.to_le_bytes());
    assert_eq!(o[4], cert);
    assert_eq!(o[5], mention_pub());
    assert_eq!(o[6], 3u64.to_le_bytes());
    assert_eq!(o[9], b"hello");
    assert_eq!(o[10], 0u32.to_le_bytes());
    // the post key alone opens it, as a mention wrap gives it
    assert_eq!(post_open(2, &s[2], &STREAM, &s[0], &cert, &iss, &[]).unwrap(), o);
    // the post id is drawn per seal
    assert_ne!(post_seal(0, true, b"hello", &[]).unwrap()[1], s[1]);
    // a hash-only post needs the certificate it names
    assert_eq!(
        post_open(1, &CK, &STREAM, &s[0], &[], &iss, &[]),
        Err(KTK_ERR_NOT_HELD)
    );
    let (other, _) = crate::tests::cert_for(1, &crate::tests::TERM_SEED);
    assert_eq!(
        post_open(1, &CK, &STREAM, &s[0], &other, &iss, &[]),
        Err(KTK_ERR_NOT_HELD)
    );
    // another CK or stream: the commitment or the AEAD fails; a flipped byte too
    assert_eq!(
        post_open(1, &[1; 32], &STREAM, &s[0], &cert, &iss, &[]),
        Err(KTK_ERR_AEAD)
    );
    assert_eq!(
        post_open(1, &CK, &[6; 16], &s[0], &cert, &iss, &[]),
        Err(KTK_ERR_AEAD)
    );
    assert_eq!(
        post_open(2, &s[2], &[6; 16], &s[0], &cert, &iss, &[]),
        Err(KTK_ERR_AEAD)
    );
    let mut bad = s[0].clone();
    bad[300] ^= 1;
    assert_eq!(
        post_open(1, &CK, &STREAM, &bad, &cert, &iss, &[]),
        Err(KTK_ERR_AEAD)
    );
    // not one size class
    let mut long = s[0].clone();
    long.push(0);
    assert_eq!(
        post_open(1, &CK, &STREAM, &long, &cert, &iss, &[]),
        Err(KTK_ERR_PADDING)
    );
    // the certificate's issuer must be listed, by term and kid
    let mut wrong_term = own_issuer();
    wrong_term[5] = 2;
    assert_eq!(
        post_open(1, &CK, &STREAM, &s[0], &cert, &[wrong_term], &[]),
        Err(KTK_ERR_SIGNER)
    );
    assert_eq!(
        post_open(1, &CK, &STREAM, &s[0], &cert, &[], &[]),
        Err(KTK_ERR_SIGNER)
    );
}

#[test]
fn post_seal_and_open_refuse_what_8_6_refuses() {
    let iss = vec![own_issuer()];
    // a full certificate opens without one given
    let f = post_seal(1, false, b"x", &[]).unwrap();
    let o = post_open(1, &CK, &STREAM, &f[0], &[], &iss, &[]).unwrap();
    assert_eq!(o[0], 1u32.to_le_bytes());
    assert!(o[5].is_empty());
    // the pseudonym must be the certificate's
    let inp = Writer::default()
        .bytes(&CK)
        .bytes(&CID)
        .bytes(&STREAM)
        .bytes(&[8; 32])
        .u32(5)
        .bytes(&[0x91; 32])
        .bytes(&post_cert())
        .u32(0)
        .bytes(&[])
        .u64(3)
        .bytes(&[0x44; 16])
        .u64(1)
        .bytes(b"x")
        .bytes(&[])
        .done();
    assert_eq!(ffi(ktk_post_seal, &inp), Err(KTK_ERR_SIGNER));
    // the largest class holds 65,536 B; a body that does not fit is refused
    let big = vec![b'a'; 65_000];
    assert_eq!(post_seal(0, false, &big, &[]).unwrap()[0].len(), 65_536);
    let over = vec![b'a'; 65_535];
    assert_eq!(post_seal(0, false, &over, &[]), Err(KTK_ERR_CAP));
    // the notice signature comes last; checked when a notice key is given
    let nk = Keypair::from_seed(&[0x55; 32]);
    let n = post_seal(1, false, b"official", &[0x55; 32]).unwrap();
    let o = post_open(1, &CK, &STREAM, &n[0], &[], &iss, &nk.public()).unwrap();
    assert_eq!(o[0], 5u32.to_le_bytes());
    assert_eq!(o[10], 1u32.to_le_bytes());
    assert_eq!(
        post_open(1, &CK, &STREAM, &n[0], &[], &iss, &[]).unwrap()[10],
        2u32.to_le_bytes()
    );
    let other = Keypair::from_seed(&[0x56; 32]).public();
    assert_eq!(
        post_open(1, &CK, &STREAM, &n[0], &[], &iss, &other),
        Err(KTK_ERR_SIGNATURE)
    );
    // a mention key the certificate does not commit to
    let inp = Writer::default()
        .bytes(&CK)
        .bytes(&CID)
        .bytes(&STREAM)
        .bytes(&[8; 32])
        .u32(5)
        .bytes(&[0x90; 32])
        .bytes(&post_cert())
        .u32(0)
        .bytes(&ktk::xwing::public_key(&[0x34; 32]).unwrap())
        .u64(3)
        .bytes(&[0x44; 16])
        .u64(1)
        .bytes(b"x")
        .bytes(&[])
        .done();
    assert_eq!(ffi(ktk_post_seal, &inp), Err(KTK_ERR_VALUE));
}
