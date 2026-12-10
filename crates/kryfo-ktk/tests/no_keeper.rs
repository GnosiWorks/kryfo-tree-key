//! posting with no keeper (section 6): once the keeper is gone, members still tick their own paths at each
//! clock boundary, derive the same content key and seal, open and react to posts; nothing here needs the
//! keeper's tree, term key or any new chain entry

use kryfo_ktk::certificate::Certificate;
use kryfo_ktk::label::h;
use kryfo_ktk::post::{self, Issuer, KeyIn, Open, Seal};
use kryfo_ktk::sig::Keypair;
use kryfo_ktk::tree::{History, KeeperTree, MemberPath, Mode, RekeyInput};

const CID: [u8; 32] = [7u8; 32];
const STREAM: [u8; 16] = [3u8; 16];
const EPOCH: [u8; 32] = [0x44; 32];

fn kp(name: &str) -> Keypair {
    Keypair::from_seed(&h(&[b"no keeper key", name.as_bytes()]))
}

fn cert(term_key: &Keypair, pseudonym: &Keypair, term: u32) -> Vec<u8> {
    Certificate {
        cid: CID,
        mc: pseudonym.public(),
        mention_commitment: [0; 32],
        rollover_commitment: [0; 32],
        role: 1,
        term,
        issued: 0,
        issuer: [0; 8],
        name: [0; 64],
        avatar_seed: [0; 16],
        sig: [0; 64],
    }
    .sign(term_key)
    .encode()
}

#[test]
fn members_post_and_react_with_the_keeper_gone() {
    let fresh: Vec<[u8; 32]> = (0..7u8).map(|i| h(&[b"no keeper fresh", &[i]])).collect();
    let input = RekeyInput {
        salt: [1; 16],
        prev: [2; 32],
        period: 10,
        back: None,
    };
    let (k, r0) =
        KeeperTree::first_keying(CID, Mode::Private, History::Off, 2, &[0, 3], &fresh, &input).unwrap();
    let a = MemberPath::from_first_keying(
        CID,
        History::Off,
        &r0.reference(),
        0,
        &k.leaf_key(0).unwrap(),
        &r0.wraps,
    )
    .unwrap();
    let b = MemberPath::from_first_keying(
        CID,
        History::Off,
        &r0.reference(),
        3,
        &k.leaf_key(3).unwrap(),
        &r0.wraps,
    )
    .unwrap();
    let term = kp("term");
    let issuers = [Issuer {
        rotations: 0,
        term: 1,
        key: term.public(),
    }];
    let (pa, pb) = (kp("a"), kp("b"));
    let (ca, cb) = (cert(&term, &pa, 1), cert(&term, &pb, 1));
    // the keeper goes: its tree and term key are dropped, and no entry, rekey or heartbeat comes after this
    drop(k);
    drop(term);

    // from period 10 at P = 900 s: 15 minutes, 6 hours (the default T), a day and about two days on
    for p in [11u32, 34, 106, 200] {
        let (a, b) = (a.advance(p).unwrap(), b.advance(p).unwrap());
        assert_eq!(a.root(), b.root());
        let (ka, kb) = (a.epoch_keys(EPOCH), b.epoch_keys(EPOCH));
        assert_eq!(*ka.content, *kb.content);
        let er = kryfo_ktk::types::Er {
            epoch: EPOCH,
            period: p,
        };
        let text = format!("{{\"t\":\"period {p}\"}}");
        let mut body = vec![0x02];
        body.extend_from_slice(text.as_bytes());
        let s = post::seal(
            &Seal {
                cid: CID,
                stream: STREAM,
                er,
                post_id: [p as u8; 16],
                certificate: &ca,
                full_certificate: true,
                mention_key: None,
                counter: u64::from(p),
                head_prefix: [0; 16],
                time: u64::from(p) * 900,
                body: &body,
            },
            &ka.content,
            &pa,
            None,
        )
        .unwrap();
        let o = Open {
            cid: CID,
            stream: STREAM,
            certificate: None,
            issuers: &issuers,
            notice_key: None,
        };
        let got = post::open(&s.post, KeyIn::Content(&kb.content), &o).unwrap();
        assert_eq!(got.body, body);

        // b reacts to a's post, a reads it
        let react = format!("{{\"r\":{{\"p\":\"{}\",\"e\":\"+\"}}}}", hex32(&[p as u8; 16]));
        let mut rbody = vec![0x02];
        rbody.extend_from_slice(react.as_bytes());
        let r = post::seal(
            &Seal {
                cid: CID,
                stream: STREAM,
                er,
                post_id: [p as u8 ^ 0xff; 16],
                certificate: &cb,
                full_certificate: true,
                mention_key: None,
                counter: u64::from(p),
                head_prefix: [0; 16],
                time: u64::from(p) * 900 + 1,
                body: &rbody,
            },
            &kb.content,
            &pb,
            None,
        )
        .unwrap();
        assert_eq!(
            post::open(&r.post, KeyIn::Content(&ka.content), &o).unwrap().body,
            rbody
        );
    }
}

fn hex32(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
