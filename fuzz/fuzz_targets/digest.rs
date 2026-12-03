//! the digest header (9.1). first byte: bit 0 what. 0 a header that parses writes back to the same bytes,
//! is checked under term key 1 and its extras opened under the V22a end root; 1 the rest is a header and
//! 96 extras bytes: sealed under a root from the input, they open to the same three fields
#![no_main]

use ktk::digest::{DigestHeader, Extras};
use ktk_fuzz::{In, fix};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let f = fix();
    let mut i = In(data);
    let sel = i.u8();
    if sel & 1 == 0 {
        let b = i.rest();
        let Ok(h) = DigestHeader::parse(b) else { return };
        assert_eq!(h.encode(), b, "a digest header writes back the same");
        let _ = h.verify(&f.tk1);
        let _ = h.id();
        let _ = h.open_extras(&f.end_root);
    } else {
        let root: [u8; 32] = i.arr();
        let x = Extras {
            read_auth_seed: Zeroizing::new(i.arr()),
            mention_seed: Zeroizing::new(i.arr()),
            checkpoint: i.arr(),
        };
        let Ok(mut h) = DigestHeader::parse(i.rest()) else {
            return;
        };
        h.seal_extras(&root, &x);
        let y = h.open_extras(&root).expect("sealed extras open");
        assert!(y == x, "extras come back the same");
        let h2 = DigestHeader::parse(&h.encode()).expect("a sealed header parses");
        assert!(h2.open_extras(&root).expect("again") == x);
    }
});
