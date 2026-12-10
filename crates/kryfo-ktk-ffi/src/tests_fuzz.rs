//! a time boxed fuzz of the boundary: valid inputs of every call, bent in their lengths, counts and bytes,
//! and plain garbage. a call answers with a code or an output, never a panic. KTK_FUZZ_SECS=<n> runs each
//! call that long; without it a few hundred rounds run with the suite. KTK_FUZZ_ONE=<n> plays one round

use std::time::{Duration, Instant};

use crate::tests::*;
use crate::wire::Writer;
use crate::*;

const SEED: u64 = 0x6b74_6b5f_6675_7a7a;

struct Rng(u64);

impl Rng {
    fn of(n: u64) -> Rng {
        let mut z = SEED.wrapping_add(n.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// bends a valid input: bytes, a length prefix set to an edge, a cut, a tail, a piece of another input
fn hurt(rng: &mut Rng, b: &[u8], other: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    for _ in 0..1 + rng.below(3) {
        match rng.below(7) {
            0 | 1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            2 if v.len() >= 4 => {
                let i = rng.below(v.len() - 3);
                let edge: [u8; 4] = match rng.below(5) {
                    0 => [0; 4],
                    1 => [0xff; 4],
                    2 => 1u32.to_le_bytes(),
                    3 => 0x7fff_ffffu32.to_le_bytes(),
                    _ => (v.len() as u32).to_le_bytes(),
                };
                v[i..i + 4].copy_from_slice(&edge);
            }
            3 => v.truncate(rng.below(v.len() + 1)),
            4 => v.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
            5 if !other.is_empty() => {
                let i = rng.below(other.len());
                let n = rng.below(other.len() - i + 1).min(4096);
                let at = rng.below(v.len() + 1);
                v.splice(at..at, other[i..i + n].iter().copied());
            }
            _ => {
                v = (0..rng.below(256)).map(|_| rng.next() as u8).collect();
            }
        }
    }
    v
}

/// one valid input of each call, made through the abi itself
fn corpus() -> Vec<(&'static str, Ext, Vec<u8>)> {
    let c = v2();
    let blob = ffi(ktk_store_new, &Writer::default().bytes(&c.cid).done()).unwrap();
    let wires = [c.genesis.encode(), c.start.encode(), c.rekey.encode()];
    let ins = Writer::default()
        .bytes(&c.cid)
        .bytes(&blob)
        .u64(1_795_003_600)
        .bytes(&list(&wires))
        .bytes(&list(&[]))
        .done()
        .to_vec();
    let held = fields(&ffi(ktk_store_insert, &ins).unwrap())[0].clone();
    let j = join_request(&CID);
    let (dseed, dpub) = door_key(&CID);
    let content = door_seal(&CID, &dpub, &j.request);
    let r1 = first_keying(3, &[0, 5]);
    let leaf = 2u32;
    let r2 = rekey(&r1.keeper, 1, &[], &[leaf], 2, &r1.epoch, 3).unwrap();
    let mut jp = Writer::default();
    CTX(&mut jp)
        .bytes(&r2.keeper)
        .bytes(&TERM_SEED)
        .u32(0)
        .u32(leaf)
        .bytes(&j.request)
        .u32(3)
        .u32(2)
        .u32(1)
        .u32(1)
        .u64(1)
        .bytes(b"Aster")
        .bytes(&[5; 16])
        .bytes(&ktk::types::Pos::new(0, 1, 2).bytes())
        .bytes(&r2.epoch)
        .bytes(&[0xAA; 32])
        .bytes(&list(&[]))
        .bytes(&list(&[]));
    let jp = jp.done().to_vec();
    let packet = fields(&ffi(ktk_keeper_join_packet, &jp).unwrap());
    let tpub = term_pub();
    let jo = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&j.xw)
        .bytes(&j.request)
        .bytes(&packet[1])
        .bytes(&packet[2])
        .bytes(&tpub)
        .done()
        .to_vec();
    let member = fields(&ffi(ktk_join_packet_open, &jo).unwrap())[0].clone();
    let r3 = rekey(&r2.keeper, 1, &[5], &[], 3, &r2.epoch, 3).unwrap();
    let ma = Writer::default()
        .bytes(&CID)
        .u32(0)
        .bytes(&member)
        .bytes(&term_pub())
        .bytes(&r3.wire)
        .bytes(&r3.list)
        .bytes(&list(&r3.parts))
        .done()
        .to_vec();
    let mut rk = Writer::default();
    CTX(&mut rk)
        .bytes(&r3.keeper)
        .u32(1)
        .bytes(&leaves(&[0]))
        .bytes(&leaves(&[]));
    entry_fields(&mut rk, 4, &r3.epoch, &r3.epoch, 3);
    let mut fk = Writer::default();
    CTX(&mut fk).u32(3).bytes(&leaves(&[1, 2]));
    entry_fields(&mut fk, 1, &[7; 32], &[0; 32], 3);
    let seal_page = Writer::default()
        .u32(0)
        .bytes(&ktk::xwing::public_key(&[1; 32]).unwrap())
        .bytes(&cert_for(0, &TERM_SEED).0)
        .done()
        .to_vec();
    let mut seals = Writer::default();
    CTX(&mut seals).bytes(&r1.keeper).bytes(&list(&[seal_page]));
    let pq = vec![0x42u8; 64 * 32];
    vec![
        ("version", ktk_version as Ext, Vec::new()),
        (
            "store_new",
            ktk_store_new,
            Writer::default().bytes(&c.cid).done().to_vec(),
        ),
        ("store_insert", ktk_store_insert, ins),
        (
            "store_state",
            ktk_store_state,
            Writer::default()
                .bytes(&c.cid)
                .bytes(&held)
                .u64(1_795_003_600)
                .done()
                .to_vec(),
        ),
        (
            "store_on_chain",
            ktk_store_on_chain,
            Writer::default()
                .bytes(&c.cid)
                .bytes(&held)
                .u64(1_795_003_600)
                .list(
                    [&c.rekey.pos().bytes()[..], &c.rekey.id()[..]]
                        .concat()
                        .chunks(46),
                )
                .done()
                .to_vec(),
        ),
        (
            "door_again",
            ktk_door_again,
            Writer::default()
                .bytes(&c.cid)
                .bytes(&held)
                .u64(1_795_003_600)
                .bytes(&[&c.rekey.pos().bytes()[..], &c.rekey.id()[..]].concat())
                .done()
                .to_vec(),
        ),
        (
            "entry_open",
            ktk_entry_open,
            Writer::default()
                .bytes(&[0; 32])
                .bytes(&c.tk1.public())
                .bytes(&c.rekey.encode())
                .done()
                .to_vec(),
        ),
        (
            "door_key",
            ktk_door_key,
            Writer::default()
                .bytes(&CID)
                .u32(1)
                .bytes(&TERM_SEED)
                .done()
                .to_vec(),
        ),
        (
            "join_request",
            ktk_join_request,
            Writer::default()
                .bytes(&CID)
                .bytes(&[1; 32])
                .bytes(&[3; 32])
                .bytes(b"Aster")
                .bytes(&[5; 16])
                .u64(1)
                .bytes(b"hi")
                .done()
                .to_vec(),
        ),
        (
            "door_seal",
            ktk_door_seal,
            Writer::default()
                .bytes(&CID)
                .bytes(&dpub)
                .u32(20_000)
                .u32(1)
                .bytes(&[0; 17])
                .bytes(&j.request)
                .done()
                .to_vec(),
        ),
        (
            "door_open",
            ktk_door_open,
            Writer::default()
                .bytes(&CID)
                .bytes(&dseed)
                .bytes(&content)
                .done()
                .to_vec(),
        ),
        ("join_packet_open", ktk_join_packet_open, jo),
        (
            "member_info",
            ktk_member_info,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .bytes(&member)
                .done()
                .to_vec(),
        ),
        ("member_apply", ktk_member_apply, ma),
        (
            "member_advance",
            ktk_member_advance,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .bytes(&member)
                .u32(4)
                .done()
                .to_vec(),
        ),
        (
            "member_rebuilt",
            ktk_member_rebuilt,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .u32(1)
                .bytes(&term_pub())
                .bytes(&cert_for(0, &TERM_SEED).1)
                .bytes(&[])
                .bytes(&r1.wire)
                .u32(0)
                .bytes(&[1; 32])
                .bytes(&[0; ktk::xwing::REBUILD_ITEM])
                .bytes(&r1.list)
                .bytes(&list(&r1.parts))
                .done()
                .to_vec(),
        ),
        (
            "epoch_keys",
            ktk_epoch_keys,
            Writer::default()
                .bytes(&CID)
                .u32(0)
                .bytes(&member)
                .bytes(&r2.epoch)
                .bytes(&[0; 32])
                .done()
                .to_vec(),
        ),
        (
            "post_key",
            ktk_post_key,
            Writer::default()
                .bytes(&[1; 32])
                .bytes(&CID)
                .bytes(&[2; 16])
                .bytes(&[3; 32])
                .u32(1)
                .bytes(&[4; 16])
                .done()
                .to_vec(),
        ),
        (
            "keeper_info",
            ktk_keeper_info,
            Writer::default()
                .bytes(&CID)
                .u32(1)
                .u32(0)
                .bytes(&r3.keeper)
                .done()
                .to_vec(),
        ),
        ("keeper_first_keying", ktk_keeper_first_keying, fk.done().to_vec()),
        ("keeper_rekey", ktk_keeper_rekey, rk.done().to_vec()),
        (
            "keeper_rebuild_seals",
            ktk_keeper_rebuild_seals,
            seals.done().to_vec(),
        ),
        ("keeper_join_packet", ktk_keeper_join_packet, jp),
        (
            "owner_key",
            ktk_owner_key,
            Writer::default()
                .bytes(&[1; 32])
                .bytes(&[2; 16])
                .bytes(&[3; 32])
                .u32(5)
                .done()
                .to_vec(),
        ),
        (
            "owner_chain",
            ktk_owner_chain,
            Writer::default()
                .bytes(&[1; 32])
                .bytes(&[2; 16])
                .bytes(&[3; 32])
                .bytes(&pq)
                .done()
                .to_vec(),
        ),
        (
            "transfer_check_file",
            ktk_transfer_check_file,
            Writer::default()
                .bytes(&[1; 32])
                .bytes(&pq)
                .bytes(&[0; 254])
                .done()
                .to_vec(),
        ),
        (
            "transfer_prepare",
            ktk_transfer_prepare,
            Writer::default()
                .bytes(&c.cid)
                .u32(1)
                .u64(1)
                .bytes(&ktk::sig::Keypair::from_seed(&[1; 32]).public())
                .bytes(&[2; 32])
                .bytes(&[3; 32])
                .bytes(&c.rekey.pos().bytes())
                .bytes(&c.rekey.id())
                .bytes(&c.genesis.id())
                .bytes(&ktk::sig::Keypair::from_seed(&[4; 32]).public())
                .bytes(&[5; 32])
                .bytes(&[6; 16])
                .done()
                .to_vec(),
        ),
        (
            "transfer_pin",
            ktk_transfer_pin,
            Writer::default()
                .bytes(&c.cid)
                .u32(1)
                .u64(1)
                .bytes(&[0; 254])
                .bytes(&[4; 32])
                .u32(2)
                .u64(2)
                .bytes(&c.rekey.id())
                .u32(0)
                .bytes(&[7; 32])
                .bytes(&[8; 32])
                .bytes(&[9; 32])
                .u32(360)
                .u32(20)
                .u32(120)
                .bytes(&[])
                .done()
                .to_vec(),
        ),
        (
            "transfer_sign",
            ktk_transfer_sign,
            Writer::default()
                .bytes(&c.cid)
                .u32(1)
                .u64(1)
                .bytes(&[0; 254])
                .bytes(&[1; 32])
                .bytes(&c.start.encode())
                .done()
                .to_vec(),
        ),
    ]
    .into_iter()
    .chain(crate::tests_keeper::corpus())
    .chain(crate::tests_abi3::corpus())
    .chain(crate::tests_catchup::corpus())
    .chain(crate::tests_parts::corpus())
    .chain(crate::tests_partopen::corpus())
    .chain(crate::tests_card::corpus())
    .chain(crate::tests_modroute::corpus())
    .chain(crate::tests_entries::corpus())
    .chain(crate::tests_repair2::corpus())
    .chain(crate::tests_certissue::corpus())
    .chain(crate::tests_create::corpus())
    .chain(crate::tests_crates::corpus())
    .chain(crate::tests_readauth2::corpus())
    .chain(crate::tests_newest::corpus())
    .chain(crate::tests_adminlog::corpus())
    .chain(crate::tests_latelist::corpus())
    .chain(crate::tests_replytag::corpus())
    .chain(crate::tests_outside::corpus())
    .collect()
}

fn sound(rc: Result<Vec<u8>, i32>) -> bool {
    match rc {
        Ok(_) => true,
        Err(c) => {
            (1..=35).contains(&c)
                || [
                    KTK_ERR_FRAMING,
                    KTK_ERR_OUTPUT_CAP,
                    KTK_ERR_UNSAVED,
                    KTK_ERR_JOINS_ONLY,
                    KTK_ERR_SIGNED,
                    KTK_ERR_LIVE_ROOT,
                ]
                .contains(&c)
        }
    }
}

#[test]
fn fuzz_every_call() {
    let env = |k: &str| std::env::var(k).ok().and_then(|s| s.parse::<u64>().ok());
    let secs = env("KTK_FUZZ_SECS");
    let one = env("KTK_FUZZ_ONE");
    let all = corpus();
    for (i, (name, f, input)) in all.iter().enumerate() {
        // every corpus input is valid as it stands, except the ones made to be refused
        let other = &all[(i + 1) % all.len()].2;
        let until = secs.map(|s| Instant::now() + Duration::from_secs(s));
        let mut n = 0u64;
        loop {
            let round = one.unwrap_or(n);
            match (one, until) {
                (Some(_), _) if n == 1 => break,
                (None, Some(t)) if Instant::now() >= t => break,
                (None, None) if n >= 120 => break,
                _ => {}
            }
            let mut rng = Rng::of(round ^ ((i as u64) << 40));
            let bent = hurt(&mut rng, input, other);
            assert!(sound(ffi(*f, &bent)), "{name} round {round}");
            n += 1;
        }
    }
}

#[test]
fn the_corpus_is_valid() {
    for (name, f, input) in corpus() {
        let rc = ffi(f, &input);
        let refused = [
            "member_rebuilt",
            "transfer_check_file",
            "transfer_sign",
            "transfer_pin",
        ];
        assert!(rc.is_ok() || refused.contains(&name), "{name} {:?}", rc.err());
        assert!(sound(rc));
    }
}

/// the corpus as seeds for the cargo-fuzz targets (fuzz/seeds.py makes the corpora from them): every input and
/// output under ffi/, and the seeds of the targets that seal a plaintext themselves, opened here with the keys
/// their calls were given (post/, capsule/, door/). KTK_FUZZ_SEEDS names the directory
#[test]
#[ignore]
fn write_fuzz_seeds() {
    use std::fs::{create_dir_all, write};
    let Ok(dir) = std::env::var("KTK_FUZZ_SEEDS") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    for d in ["ffi", "post", "capsule", "door"] {
        create_dir_all(dir.join(d)).unwrap();
    }
    let a32 = |b: &[u8]| -> [u8; 32] { b.try_into().unwrap() };
    for (i, (name, f, input)) in corpus().into_iter().enumerate() {
        write(dir.join(format!("ffi/{i:03}-{name}.in")), &input).unwrap();
        if let Ok(out) = ffi(f, &input) {
            write(dir.join(format!("ffi/{i:03}-{name}.out")), &out).unwrap();
        }
        let x = fields(&input);
        match name {
            // kind, key, cid, stream, post, certificate, issuers, notice key
            "post_open" => {
                let (key, cid, stream, b, cert) = (a32(&x[1]), a32(&x[2]), &x[3], &x[4], &x[5]);
                let h = ktk::post::Header::parse(b).unwrap();
                let k = match u32::from_le_bytes(x[0][..4].try_into().unwrap()) {
                    1 => *ktk::post::post_key(&key, &cid, stream[..].try_into().unwrap(), &h.er, &h.post_id),
                    _ => key,
                };
                let is = fields(&x[6]);
                let mut head = Vec::new();
                head.extend_from_slice(&cid);
                head.extend_from_slice(stream);
                match is.first() {
                    Some(i) => {
                        head.extend_from_slice(&u16::from_be_bytes([i[0], i[1]]).to_le_bytes());
                        head.extend_from_slice(
                            &u32::from_be_bytes(i[2..6].try_into().unwrap()).to_le_bytes(),
                        );
                        head.extend_from_slice(&i[6..]);
                    }
                    None => head.extend_from_slice(&[0; 38]),
                }
                head.extend_from_slice(&(cert.len() as u16).to_le_bytes());
                head.extend_from_slice(cert);
                let n = ktk::post::HEADER_LEN;
                let mut aad = b[..n].to_vec();
                aad.extend_from_slice(stream);
                let pt = ktk::entry::aead_open(&k, &b[n..], &aad).unwrap();
                let raw = [&[0u8][..], &x[1], &head, b].concat();
                let sealed = [&[1u8][..], &k, &head, &b[..n], &pt].concat();
                write(dir.join(format!("post/{i:03}-raw")), raw).unwrap();
                write(dir.join(format!("post/{i:03}-sealed")), sealed).unwrap();
            }
            // cid, descriptor, L, capsule
            "capsule_open" => {
                let d = ktk::descriptor::Descriptor::parse(&x[1]).unwrap();
                let g = ktk::owner::Genesis::parse(&d.genesis.body).unwrap();
                let hist = if g.history_on { 2u8 } else { 0 };
                let c = ktk::capsule::Capsule::parse(&x[3]).unwrap();
                let mut er = Vec::new();
                c.er.put(&mut er);
                let kr = ktk::label::hkdf(&x[2], &c.salt, "reader", &[&c.cid, &er, &c.seq.to_be_bytes()]);
                let clear = &x[3][..ktk::capsule::LEN - 64 - c.sealed.len()];
                let pt = ktk::entry::aead_open(&kr, &c.sealed, clear).unwrap();
                let p = g.period.to_le_bytes();
                let raw = [&[hist][..], &p, &x[2], &x[3]].concat();
                let sealed = [&[1 | hist][..], &p, &x[2], &x[3], &pt].concat();
                write(dir.join(format!("capsule/{i:03}-raw")), raw).unwrap();
                write(dir.join(format!("capsule/{i:03}-sealed")), sealed).unwrap();
            }
            // cid, community, x-wing seed, request, enc, ciphertext, term key
            "join_packet_open" => {
                let q = ktk::door::Request::parse(&x[3]).unwrap();
                let info = ktk::xwing::join_packet_info(q.cid(), &q.hash());
                let enc = x[4][..].try_into().unwrap();
                let pt = ktk::xwing::open(&a32(&x[2]), enc, &info, &x[5]).unwrap();
                let n = pt.len() - pt.iter().rev().take_while(|&&b| b == 0).count();
                write(
                    dir.join(format!("door/{i:03}-sealed")),
                    [&[4u8][..], &pt].concat(),
                )
                .unwrap();
                write(
                    dir.join(format!("door/{i:03}-clear")),
                    [&[3u8][..], &pt[..n]].concat(),
                )
                .unwrap();
            }
            _ => {}
        }
    }
}
