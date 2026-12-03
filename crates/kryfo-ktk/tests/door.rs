//! door content, join request, rollover and join packet (10.1 to 10.5): sizes, signatures, seals end to
//! end with a private tree's join rekey, refusals by code. layouts only: no vector exists yet (V21b).

use kryfo_ktk::Error;
use kryfo_ktk::certificate::Certificate;
use kryfo_ktk::door::{
    self, CONTENT_LEN, DoorContent, Gate, JoinPacket, JoinRequest, PacketInput, PostKey, Request, Rollover,
};
use kryfo_ktk::label::h;
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::{Back, History, KeeperTree, MemberPath, Mode, RekeyInput};
use kryfo_ktk::types::{Er, Head, Pos};
use kryfo_ktk::xwing::{self, RAND_LEN};
use zeroize::Zeroizing;

const CID: [u8; 32] = [0x31; 32];

fn kp(tag: &[u8]) -> Keypair {
    Keypair::from_seed(&h(&[b"door test", tag]))
}

fn text<const N: usize>(s: &str) -> [u8; N] {
    let mut b = [0u8; N];
    b[..s.len()].copy_from_slice(s.as_bytes());
    b
}

fn join_request(note: &[u8]) -> (JoinRequest, [u8; 32]) {
    let seed = h(&[b"joiner x-wing"]);
    let q = JoinRequest {
        cid: CID,
        invite_token: [1; 32],
        mc: [0; 32],
        rollover_commitment: door::rollover_commitment(&kp(b"rk").public()),
        mention_commitment: [3; 32],
        xwing_public: xwing::public_key(&seed).unwrap(),
        reply_secret: Zeroizing::new([4; 32]),
        name: text("Aster"),
        avatar_seed: [5; 16],
        time: 1_790_000_000,
        nonce: [6; 16],
        note: note.to_vec(),
        sig: [0; 64],
    }
    .sign(&kp(b"mc"))
    .unwrap();
    (q, seed)
}

fn rollover() -> Rollover {
    Rollover {
        cid: CID,
        old_mc: [0; 32],
        rk: [0; 32],
        new_mc: [0; 32],
        new_rollover_commitment: [7; 32],
        new_mention_commitment: [8; 32],
        xwing_public: xwing::public_key(&[9; 32]).unwrap(),
        reply_secret: Zeroizing::new([10; 32]),
        last_head: Head {
            pos: Pos::new(0, 2, 40),
            id: [11; 32],
        },
        time: 1_790_000_100,
        nonce: [12; 16],
        sigs: [[0; 64]; 3],
    }
    .sign(&kp(b"mc"), &kp(b"rk"), &kp(b"mc2"))
}

fn flips(b: &[u8], mut f: impl FnMut(&[u8])) {
    for n in 0..b.len() {
        f(&b[..n]);
    }
    let mut c = b.to_vec();
    for i in 0..c.len() {
        c[i] ^= 0x01;
        f(&c);
        c[i] ^= 0x01;
    }
    let mut longer = b.to_vec();
    longer.push(0);
    f(&longer);
}

#[test]
fn request_sizes_and_signatures() {
    let (q, _) = join_request(b"");
    assert_eq!(q.encode().len(), 1_580);
    let (q256, _) = join_request(&[b'a'; 256]);
    assert_eq!(q256.encode().len(), 1_580 + 256);
    let r = rollover();
    assert_eq!(r.encode().len(), 1_704);
    for x in [
        Request::Join(q.clone()),
        Request::Join(q256),
        Request::Rollover(r.clone()),
    ] {
        let b = x.encode();
        let back = Request::parse(&b).unwrap();
        assert_eq!(&back.encode()[..], &x.encode()[..]);
        back.verify().unwrap();
        assert_eq!(x.hash(), door::request_hash(&b));
    }
    // each of the three rollover keys signs; a swapped order fails
    let mut s = r.clone();
    s.sigs.swap(0, 2);
    assert_eq!(s.verify().err(), Some(Error::Signature));
    let mut j = q.clone();
    j.time += 1;
    assert_eq!(j.verify().err(), Some(Error::Signature));
    // a long note or a zero inside one is refused at sign
    let mut long = q.clone();
    long.note = vec![b'a'; 257];
    assert_eq!(long.sign(&kp(b"mc")).err(), Some(Error::Cap));
    let mut zero = q;
    zero.note = b"a\0b".to_vec();
    assert_eq!(zero.sign(&kp(b"mc")).err(), Some(Error::Text));
}

#[test]
fn request_hostile_bytes() {
    let (q, _) = join_request(b"hello");
    let b = q.encode();
    let mut ok = 0;
    flips(&b, |x| {
        if let Ok(p) = Request::parse(x) {
            // a flip the parser takes must fail the signature
            if p.verify().is_ok() {
                assert_eq!(x, &b[..]);
                ok += 1;
            }
        }
    });
    assert_eq!(ok, 0);
    let mut x = b.clone();
    x[1] = 3;
    assert_eq!(Request::parse(&x).err(), Some(Error::RefusedType));
    x[0] = 2;
    assert_eq!(Request::parse(&x).err(), Some(Error::Version));
    // a zero inside the note
    let mut x = b.clone();
    x[1_516 + 2] = 0;
    assert_eq!(Request::parse(&x).err(), Some(Error::Text));
    // note length over the cap
    let mut x = b.clone();
    x[1_514..1_516].copy_from_slice(&257u16.to_be_bytes());
    assert_eq!(Request::parse(&x).err(), Some(Error::Cap));
    // padding: zeros are fine, anything else is not
    let mut x = b.clone();
    x.extend_from_slice(&[0; 100]);
    assert_eq!(Request::parse_padded(&x).unwrap().1, b.len());
    assert_eq!(Request::parse(&x).err(), Some(Error::Trailing));
    *x.last_mut().unwrap() = 1;
    assert_eq!(Request::parse_padded(&x).err(), Some(Error::Padding));
    let r = rollover().encode();
    flips(&r, |x| {
        if let Ok(p) = Request::parse(x) {
            assert!(p.verify().is_err() || x == &r[..]);
        }
    });
}

#[test]
fn door_content_seal_and_open() {
    let door_seed = [0x44u8; 32];
    let door_pk = xwing::public_key(&door_seed).unwrap();
    let kid = kryfo_ktk::label::kid(&door_pk);
    let (q, _) = join_request(&[b'n'; 256]);
    let token = Gate::Token(Box::new([0x55; door::TOKEN_LEN]));
    let work = Gate::Work {
        nonce: [0x66; 16],
        difficulty: 20,
    };
    for (gate, req) in [
        (token.clone(), Request::Join(q.clone())),
        (work.clone(), Request::Join(q.clone())),
        (token.clone(), Request::Rollover(rollover())),
        (work, Request::Rollover(rollover())),
    ] {
        let c = DoorContent::seal(&door_pk, &CID, kid, 20_420, gate, &req, &[0x77; RAND_LEN]).unwrap();
        let b = c.encode();
        assert_eq!(b.len(), CONTENT_LEN);
        let back = DoorContent::parse(&b).unwrap();
        assert_eq!(back, c);
        assert_eq!(
            &back.open(&door_seed, &CID).unwrap().encode()[..],
            &req.encode()[..]
        );
        // another day, cid or seed does not open
        let mut d = back.clone();
        d.day += 1;
        assert!(d.open(&door_seed, &CID).is_err());
        assert!(back.open(&door_seed, &[0x32; 32]).is_err());
        assert!(back.open(&[0x45; 32], &CID).is_err());
    }
    assert_eq!(
        DoorContent::parse(&[1; CONTENT_LEN - 1]).err(),
        Some(Error::Truncated)
    );
    assert_eq!(
        DoorContent::parse(&[1; CONTENT_LEN + 1]).err(),
        Some(Error::Trailing)
    );
    let c = DoorContent::seal(
        &door_pk,
        &CID,
        kid,
        1,
        token,
        &Request::Join(q.clone()),
        &[1; RAND_LEN],
    )
    .unwrap();
    let mut b = c.encode();
    b[13] = 3;
    assert_eq!(DoorContent::parse(&b).err(), Some(Error::RefusedType));
    b[13] = 2;
    b[0] = 0;
    assert_eq!(DoorContent::parse(&b).err(), Some(Error::Version));
    // a request for another community is not sealed
    let mut other = q;
    other.cid = [0x32; 32];
    assert_eq!(
        DoorContent::seal(
            &door_pk,
            &CID,
            kid,
            1,
            Gate::Token(Box::new([0; 354])),
            &Request::Join(other),
            &[1; RAND_LEN]
        )
        .err(),
        Some(Error::Cid)
    );
}

/// the door refuses a request whose keys did not sign it, for a join and for each rollover key
#[test]
fn door_refuses_a_bad_request_signature() {
    let door_seed = [0x44u8; 32];
    let door_pk = xwing::public_key(&door_seed).unwrap();
    let kid = kryfo_ktk::label::kid(&door_pk);
    let (mut q, _) = join_request(b"hi");
    q.sig[17] ^= 1;
    let mut bad = vec![Request::Join(q)];
    for i in 0..3 {
        let mut r = rollover();
        r.sigs[i][40] ^= 1;
        bad.push(Request::Rollover(r));
    }
    for req in bad {
        let c = DoorContent::seal(
            &door_pk,
            &CID,
            kid,
            7,
            Gate::Token(Box::new([0x55; 354])),
            &req,
            &[3; RAND_LEN],
        )
        .unwrap();
        assert_eq!(c.open(&door_seed, &CID).err(), Some(Error::Signature));
    }
}

/// a request whose X-Wing key has a low-order X25519 half is refused at parse, before any seal to it
#[test]
fn request_refuses_a_low_order_xwing_key() {
    let mut low = xwing::public_key(&h(&[b"joiner x-wing"])).unwrap();
    low[1184..].copy_from_slice(&[0; 32]);
    let (q, _) = join_request(b"");
    let mut q = q;
    q.xwing_public = low;
    let q = q.sign(&kp(b"mc")).unwrap();
    assert_eq!(Request::parse(&q.encode()).err(), Some(Error::KeyAtIssue));
    let mut r = rollover();
    r.xwing_public = low;
    let r = r.sign(&kp(b"mc"), &kp(b"rk"), &kp(b"mc2"));
    assert_eq!(Request::parse(&r.encode()).err(), Some(Error::KeyAtIssue));
}

/// secrets stay out of Debug output
#[test]
fn debug_hides_secrets() {
    let (mut q, _) = join_request(b"");
    q.reply_secret = Zeroizing::new([0xD3; 32]);
    let mut r = rollover();
    r.reply_secret = Zeroizing::new([0xD3; 32]);
    let pk = PostKey {
        room: 1,
        post_id: [2; 16],
        key: Zeroizing::new([0xD3; 32]),
    };
    for s in [format!("{q:?}"), format!("{r:?}"), format!("{pk:?}")] {
        assert!(!s.contains("211, 211, 211"), "{s}");
    }
}

fn certificate(q: &JoinRequest, term: &Keypair) -> Certificate {
    Certificate {
        cid: CID,
        mc: q.mc,
        mention_commitment: q.mention_commitment,
        rollover_commitment: q.rollover_commitment,
        role: 1,
        term: 2,
        issued: 1_790_000_050,
        issuer: [0; 8],
        name: q.name,
        avatar_seed: q.avatar_seed,
        sig: [0; 64],
    }
    .sign(term)
}

/// a private tree's join: the keeper's path rekey, the packet sealed to the request, the joiner opens it
/// and holds the keeper's path for the join epoch
#[test]
fn join_packet_end_to_end() {
    let term = kp(b"term");
    let (q, seed) = join_request(b"hi");
    let req = Request::Join(q.clone());
    let input = |n: u8| RekeyInput {
        salt: [n; 16],
        prev: [n + 1; 32],
        period: 3,
        back: None,
    };
    let fresh: Vec<[u8; 32]> = (0..31u8).map(|i| h(&[b"f", &[i]])).collect();
    let (mut k, r0) =
        KeeperTree::first_keying(CID, Mode::Private, History::Off, 4, &[0, 9], &fresh, &input(1)).unwrap();
    let leaf = k.free_leaf(7).unwrap();
    let nodes = k.path_nodes(&[], &[leaf]).unwrap();
    let f: Vec<[u8; 32]> = nodes.iter().map(|v| h(&[b"g", &v.to_be_bytes()])).collect();
    let r = k
        .path_rekey(&[], &[(leaf, h(&[b"leaf"]))], &f, &input(4))
        .unwrap();
    let keys = k.path_keys(leaf, 3).unwrap();
    let p = JoinPacket {
        cid: CID,
        leaf,
        er: Er {
            epoch: [0x88; 32],
            period: 3,
        },
        display_epoch: 2,
        depth: 4,
        path: Zeroizing::new(keys.to_vec()),
        certificate: certificate(&q, &term),
        head: Head {
            pos: Pos::new(0, 2, 7),
            id: [0x99; 32],
        },
        read_auth_seed: Zeroizing::new(*r.read_auth_seed),
        mention_seed: Zeroizing::new([0xaa; 32]),
        request_hash: req.hash(),
        state: vec![vec![1, 2, 3], vec![]],
        post_keys: vec![],
        sig: [0; 64],
    }
    .sign(&term)
    .unwrap();
    let b = p.encode().unwrap();
    // fixed part 584 B plus the path and the state
    assert_eq!(b.len(), 584 + 32 * 5 + (2 + 2 + 3 + 2));
    let (enc, ct) = p.seal(&req, &[0x12; RAND_LEN]).unwrap();
    let got = JoinPacket::open(&seed, &req, &enc, &ct, &term.public(), History::Off).unwrap();
    assert_eq!(got.encode().unwrap(), p.encode().unwrap());
    let m = MemberPath::from_join(CID, History::Off, got.depth, got.leaf, 3, &got.path).unwrap();
    assert_eq!(m.root(), &*r.root);
    assert_ne!(m.root(), &*r0.root);
    // another request, another term key, a certificate for another pseudonym
    let (q2, seed2) = join_request(b"other");
    let req2 = Request::Join(q2);
    assert_eq!(p.seal(&req2, &[1; RAND_LEN]).err(), Some(Error::Value));
    assert!(JoinPacket::open(&seed2, &req2, &enc, &ct, &term.public(), History::Off).is_err());
    assert_eq!(
        JoinPacket::open(&seed, &req, &enc, &ct, &kp(b"other term").public(), History::Off).err(),
        Some(Error::Signature)
    );
    let mut wrong = p.clone();
    wrong.certificate = {
        let mut c = certificate(&q, &term);
        c.mention_commitment = [0; 32];
        c.sign(&term)
    };
    let wrong = wrong.sign(&term).unwrap();
    let (e2, c2) = wrong.seal(&req, &[2; RAND_LEN]).unwrap();
    assert_eq!(
        JoinPacket::open(&seed, &req, &e2, &c2, &term.public(), History::Off).err(),
        Some(Error::Value)
    );
}

#[test]
fn join_packet_hostile() {
    let term = kp(b"term");
    let (q, _) = join_request(b"");
    let base = JoinPacket {
        cid: CID,
        leaf: 3,
        er: Er::default(),
        display_epoch: 1,
        depth: 2,
        path: Zeroizing::new(vec![[1; 32]; 3]),
        certificate: certificate(&q, &term),
        head: Head::default(),
        read_auth_seed: Zeroizing::new([2; 32]),
        mention_seed: Zeroizing::new([3; 32]),
        request_hash: [4; 32],
        state: vec![vec![5; 10]],
        post_keys: (0..50)
            .map(|i| PostKey {
                room: i as u8,
                post_id: [i as u8; 16],
                key: Zeroizing::new([6; 32]),
            })
            .collect(),
        sig: [0; 64],
    }
    .sign(&term)
    .unwrap();
    let b = base.encode().unwrap();
    let back = JoinPacket::parse(&b).unwrap();
    assert_eq!(back.encode().unwrap(), base.encode().unwrap());
    back.verify(&term.public()).unwrap();
    flips(&b, |x| {
        if let Ok(p) = JoinPacket::parse(x) {
            assert!(p.verify(&term.public()).is_err() || x == &b[..]);
        }
    });
    // caps and shapes refused at sign
    let mut p = base.clone();
    p.post_keys.push(p.post_keys[0].clone());
    assert_eq!(p.sign(&term).err(), Some(Error::Cap));
    let mut p = base.clone();
    p.state = vec![vec![0; 8_000], vec![0; 200]];
    assert_eq!(p.sign(&term).err(), Some(Error::Cap));
    let mut p = base.clone();
    p.leaf = 4;
    assert_eq!(p.sign(&term).err(), Some(Error::Value));
    let mut p = base.clone();
    p.depth = 3;
    assert_eq!(p.sign(&term).err(), Some(Error::Value));
    let mut p = base.clone();
    p.depth = 0;
    p.path = Zeroizing::new(vec![[0; 32]]);
    p.leaf = 0;
    assert_eq!(p.sign(&term).err(), Some(Error::Value));
    assert_eq!(JoinPacket::parse(&[0; 16_385]).err(), Some(Error::Cap));
}

fn post_keys(n: usize) -> Vec<PostKey> {
    (0..n)
        .map(|i| PostKey {
            room: i as u8,
            post_id: [i as u8; 16],
            key: Zeroizing::new(h(&[b"post", &[i as u8]])),
        })
        .collect()
}

/// the keeper builds the packet from the tree: the joiner's path at the packet's period, the rekey's
/// read-auth seed, the request's hash, and post keys only with history off
#[test]
fn join_packet_builder_pins_its_contents() {
    use kryfo_ktk::epoch::tick_n;
    let term = kp(b"term");
    let (q, seed) = join_request(b"");
    let req = Request::Join(q.clone());
    for history in [History::Off, History::On] {
        let on = history == History::On;
        let (p0, p1) = if on { (0, 0) } else { (3, 5) };
        let ck = h(&[b"ck"]);
        let input = |n: u8, period: u32| RekeyInput {
            salt: [n; 16],
            prev: [n + 1; 32],
            period,
            back: if on && n > 1 {
                Some(Back { ck: &ck, hs: &ck })
            } else {
                None
            },
        };
        let fresh: Vec<[u8; 32]> = (0..31u8).map(|i| h(&[b"f", &[i]])).collect();
        let (mut k, r0) =
            KeeperTree::first_keying(CID, Mode::Private, history, 4, &[0, 9], &fresh, &input(1, p0)).unwrap();
        let leaf = k.free_leaf(7).unwrap();
        let nodes = k.path_nodes(&[], &[leaf]).unwrap();
        let f: Vec<[u8; 32]> = nodes.iter().map(|v| h(&[b"g", &v.to_be_bytes()])).collect();
        let r = k
            .path_rekey(&[], &[(leaf, h(&[b"leaf"]))], &f, &input(4, p0))
            .unwrap();
        let x = |n: usize| PacketInput {
            er: Er {
                epoch: [0x88; 32],
                period: p1,
            },
            display_epoch: 2,
            certificate: certificate(&q, &term),
            head: Head {
                pos: Pos::new(0, 2, 7),
                id: [0x99; 32],
            },
            mention_seed: &[0xaa; 32],
            state: vec![vec![1, 2, 3]],
            post_keys: post_keys(n),
        };
        let n = if on { 0 } else { 50 };
        let p = JoinPacket::build(&k, &r, leaf, &req, x(n)).unwrap();
        assert_eq!((p.cid, p.leaf, p.depth, p.er.period), (CID, leaf, 4, p1));
        assert_eq!(&p.path[..], &k.path_keys(leaf, p1).unwrap()[..]);
        assert_eq!(p.path[4], *tick_n(&CID, &r.root, p1 - p0).unwrap());
        assert_eq!(*p.read_auth_seed, *r.read_auth_seed);
        assert_eq!(*p.mention_seed, [0xaa; 32]);
        assert_eq!(p.request_hash, req.hash());
        assert_eq!(p.post_keys.len(), n);
        assert_eq!(p.state, vec![vec![1, 2, 3]]);
        assert_eq!(p.sig, [0; 64]);
        let p = p.sign(&term).unwrap();
        let (enc, ct) = p.seal(&req, &[0x12; RAND_LEN]).unwrap();
        let got = JoinPacket::open(&seed, &req, &enc, &ct, &term.public(), history).unwrap();
        assert_eq!(got.encode().unwrap(), p.encode().unwrap());
        // post keys: none with history on, at most 50 with it off
        if on {
            assert_eq!(
                JoinPacket::build(&k, &r, leaf, &req, x(1)).err(),
                Some(Error::Value)
            );
        } else {
            assert_eq!(
                JoinPacket::build(&k, &r, leaf, &req, x(51)).err(),
                Some(Error::Cap)
            );
            // a history-on joiner refuses a packet with post keys
            assert_eq!(
                JoinPacket::open(&seed, &req, &enc, &ct, &term.public(), History::On).err(),
                Some(Error::Value)
            );
        }
        // a leaf that is not a member, an older rekey, another community or pseudonym
        let free = k.free_leaf(0).unwrap();
        assert_eq!(
            JoinPacket::build(&k, &r, free, &req, x(0)).err(),
            Some(Error::NotHeld)
        );
        assert_eq!(
            JoinPacket::build(&k, &r0, leaf, &req, x(0)).err(),
            Some(Error::Value)
        );
        let mut other = x(0);
        other.certificate.cid = [0x32; 32];
        assert_eq!(
            JoinPacket::build(&k, &r, leaf, &req, other).err(),
            Some(Error::Cid)
        );
        let mut other = x(0);
        other.certificate = {
            let mut c = certificate(&q, &term);
            c.mc = [0x41; 32];
            c.sign(&term)
        };
        assert_eq!(
            JoinPacket::build(&k, &r, leaf, &req, other).err(),
            Some(Error::Value)
        );
        if !on {
            let mut early = x(0);
            early.er.period = p0 - 1;
            assert!(JoinPacket::build(&k, &r, leaf, &req, early).is_err());
        }
    }
}

fn signed_packet(
    q: &JoinRequest,
    req: &Request,
    term: &Keypair,
    state: Vec<Vec<u8>>,
    post: usize,
) -> JoinPacket {
    JoinPacket {
        cid: CID,
        leaf: 3,
        er: Er {
            epoch: [0x88; 32],
            period: 3,
        },
        display_epoch: 2,
        depth: 4,
        path: Zeroizing::new((0..5u8).map(|i| h(&[b"path", &[i]])).collect()),
        certificate: certificate(q, term),
        head: Head {
            pos: Pos::new(0, 2, 7),
            id: [0x99; 32],
        },
        read_auth_seed: Zeroizing::new([0x77; 32]),
        mention_seed: Zeroizing::new([0xaa; 32]),
        request_hash: req.hash(),
        state,
        post_keys: post_keys(post),
        sig: [0; 64],
    }
    .sign(term)
    .unwrap()
}

/// the join packet on the wire (10.5): enc, then the ciphertext, one size class in all, so the relay sees
/// the class and not the size of the state. the padding inside the seal is zero, and the joiner refuses
/// a seal that is not one class or whose padding is not zero
#[test]
fn join_packet_sealed_to_one_class() {
    use kryfo_ktk::codec::size_class;
    let term = kp(b"term");
    let (q, seed) = join_request(b"hi");
    let req = Request::Join(q.clone());
    let open = |enc: &[u8; xwing::ENC_LEN], ct: &[u8]| {
        JoinPacket::open(&seed, &req, enc, ct, &term.public(), History::Off)
    };
    for (state, post) in [
        (vec![], 0),
        (vec![vec![7u8; 100]], 0),
        (vec![vec![7u8; 3_000], vec![8u8; 2_000]], 50),
    ] {
        let p = signed_packet(&q, &req, &term, state, post);
        let (enc, ct) = p.seal(&req, &[0x12; RAND_LEN]).unwrap();
        let n = enc.len() + ct.len();
        assert_eq!(size_class(n), Some(n));
        assert!(n > xwing::ENC_LEN + p.encode().unwrap().len() + xwing::TAG_LEN);
        assert_eq!(open(&enc, &ct).unwrap().encode().unwrap(), p.encode().unwrap());
    }
    // two states of different sizes in one class seal to one length
    let a = signed_packet(&q, &req, &term, vec![vec![1u8; 10]], 0);
    let b = signed_packet(&q, &req, &term, vec![vec![1u8; 150]], 0);
    assert_ne!(a.encode().unwrap().len(), b.encode().unwrap().len());
    assert_eq!(
        a.seal(&req, &[1; RAND_LEN]).unwrap().1.len(),
        b.seal(&req, &[1; RAND_LEN]).unwrap().1.len()
    );
    // sealed by hand: without padding, with a padding byte that is not zero, and with zero padding
    let pt = a.encode().unwrap().to_vec();
    let info = xwing::join_packet_info(&CID, &req.hash());
    let (e, c) = xwing::seal(req.xwing_public(), &info, &pt, &[3; RAND_LEN]).unwrap();
    assert_eq!(open(&e, &c).err(), Some(Error::Padding));
    let full = size_class(xwing::ENC_LEN + pt.len() + xwing::TAG_LEN).unwrap();
    let mut padded = pt.clone();
    padded.resize(full - xwing::ENC_LEN - xwing::TAG_LEN, 0);
    let (e, c) = xwing::seal(req.xwing_public(), &info, &padded, &[4; RAND_LEN]).unwrap();
    assert_eq!(open(&e, &c).unwrap().encode().unwrap(), a.encode().unwrap());
    *padded.last_mut().unwrap() = 1;
    let (e, c) = xwing::seal(req.xwing_public(), &info, &padded, &[5; RAND_LEN]).unwrap();
    assert_eq!(open(&e, &c).err(), Some(Error::Padding));
    // one class more than needed is not the packet's class either
    let mut wide = pt.clone();
    wide.resize(full + 256 - xwing::ENC_LEN - xwing::TAG_LEN, 0);
    let (e, c) = xwing::seal(req.xwing_public(), &info, &wide, &[6; RAND_LEN]).unwrap();
    assert_eq!(open(&e, &c).err(), Some(Error::Padding));
    // the packet's own parse still refuses anything after the signature
    let mut tail = pt;
    tail.push(0);
    assert_eq!(JoinPacket::parse(&tail).err(), Some(Error::Trailing));
}
