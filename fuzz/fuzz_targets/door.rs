//! the door: door content, a request, a join packet, raw and sealed. first byte mod 6:
//! 0 door content as it came, opened with the V21b door seed;
//! 1 the rest is the request plaintext, sealed to the V21b door key here, then opened (reaches the
//!   request parser behind the seal);
//! 2 a request alone, padded or not; 3 a join packet in the clear;
//! 4 and 5 the rest is a join packet plaintext sealed to the V21b joiner here (5 pads it to its class
//!   first), then opened against the V21b request
#![no_main]

use ktk::codec::size_class;
use ktk::door::{DoorContent, Gate, JoinPacket, Request};
use ktk::entry::TAG_LEN;
use ktk::tree::History;
use ktk::xwing::{self, ENC_LEN, RAND_LEN};
use ktk_fuzz::{In, fix};
use libfuzzer_sys::fuzz_target;

const RAND: [u8; RAND_LEN] = [0x5a; RAND_LEN];

fuzz_target!(|data: &[u8]| {
    let f = fix();
    let mut i = In(data);
    let sel = i.u8();
    let b = i.rest();
    match sel % 6 {
        0 => {
            let Ok(c) = DoorContent::parse(b) else { return };
            assert_eq!(c.encode(), b, "door content writes back the same");
            let _ = c.open(&f.door_seed, &f.door_cid);
        }
        1 => {
            let info = xwing::door_info(&f.door_cid, &f.door_kid, f.door_day);
            let Ok((enc, ct)) = xwing::seal(&f.door_public, &info, b, &RAND) else {
                return;
            };
            let c = DoorContent {
                door_kid: f.door_kid,
                day: f.door_day,
                gate: Gate::Work {
                    nonce: [0; 16],
                    difficulty: 0,
                },
                enc,
                ct,
            };
            let _ = c.open(&f.door_seed, &f.door_cid);
        }
        2 => {
            if let Ok((q, n)) = Request::parse_padded(b) {
                assert!(n <= b.len());
                let _ = q.verify();
                let _ = q.hash();
                assert_eq!(*q.encode(), b[..n], "a request writes back the same");
            }
            let _ = Request::parse(b);
        }
        3 => {
            let Ok(p) = JoinPacket::parse(b) else { return };
            let _ = p.verify(&f.tk1);
            if let Ok(e) = p.encode() {
                assert_eq!(*e, *b, "a join packet writes back the same");
            }
        }
        k => {
            let Ok(q) = Request::parse(&f.request) else { return };
            let mut pt = b.to_vec();
            if k == 5 {
                let Some(n) = size_class(ENC_LEN + pt.len() + TAG_LEN) else {
                    return;
                };
                pt.resize(n - ENC_LEN - TAG_LEN, 0);
            }
            let info = xwing::join_packet_info(q.cid(), &q.hash());
            let Ok((enc, ct)) = xwing::seal(&f.joiner_public, &info, &pt, &RAND) else {
                return;
            };
            let _ = JoinPacket::open(&f.joiner_seed, &q, &enc, &ct, &f.tk1, History::Off);
            let _ = JoinPacket::open(&f.joiner_seed, &q, &enc, &ct, &f.tk1, History::On);
        }
    }
});
