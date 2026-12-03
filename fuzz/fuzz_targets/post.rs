//! posts (8.6, 8.7). first byte: bit 0 what, bit 1 pad. 0 a post as it came, opened under a content key and
//! an issuer from the input; 1 the input gives the post key, cid, stream, one issuer, a held certificate,
//! the clear header, then the plaintext (bit 1: padded to the next size class), sealed here under the post
//! key with the header's commitment set to it, then opened (reaches the plaintext rules behind the aead)
#![no_main]

use ktk::codec::size_class;
use ktk::entry::{TAG_LEN, aead_seal};
use ktk::post::{self, HEADER_LEN, Issuer, KeyIn, Open, commitment};
use ktk_fuzz::In;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let sel = i.u8();
    let k: [u8; 32] = i.arr();
    let cid: [u8; 32] = i.arr();
    let stream: [u8; 16] = i.arr();
    let issuer = Issuer {
        rotations: i.u16(),
        term: i.u32(),
        key: i.arr(),
    };
    let n = usize::from(i.u16());
    let cert = i.bytes(n);
    let o = Open {
        cid,
        stream,
        certificate: (!cert.is_empty()).then_some(cert),
        issuers: core::slice::from_ref(&issuer),
        notice_key: None,
    };
    if sel & 1 == 0 {
        let b = i.rest();
        if let Ok(h) = post::Header::parse(b) {
            let _ = h;
        }
        let _ = post::open(b, KeyIn::Content(&k), &o);
        return;
    }
    let mut head = i.bytes(HEADER_LEN).to_vec();
    if head.len() != HEADER_LEN {
        return;
    }
    head[HEADER_LEN - 32..].copy_from_slice(&commitment(&k));
    let mut pt = i.rest().to_vec();
    if sel & 2 != 0 {
        let Some(c) = size_class(HEADER_LEN + pt.len() + TAG_LEN) else {
            return;
        };
        pt.resize(c - HEADER_LEN - TAG_LEN, 0);
    }
    let mut aad = head.clone();
    aad.extend_from_slice(&stream);
    let mut b = head;
    b.extend_from_slice(&aead_seal(&k, &pt, &aad));
    let _ = post::open(&b, KeyIn::Post(&k), &o);
});
