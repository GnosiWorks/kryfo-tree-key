//! the reader capsule (10.8). first byte: bit 0 what, bit 1 history on, bit 2 pad. 0 a capsule as it came:
//! writes back the same, checked under term key 1, opened under L from the input; 1 the input gives the
//! period P, L, a capsule for its clear fields, then the plaintext (bit 2: padded or cut to the sealed
//! size), sealed here under KR from L, then opened (reaches the contents parser behind the aead)
#![no_main]

use ktk::capsule::Capsule;
use ktk::entry::{TAG_LEN, aead_seal};
use ktk::label::hkdf;
use ktk::tree::History;
use ktk_fuzz::{In, fix};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let f = fix();
    let mut i = In(data);
    let sel = i.u8();
    let h = if sel & 2 != 0 { History::On } else { History::Off };
    let p = i.u16();
    let l: [u8; 32] = i.arr();
    if sel & 1 == 0 {
        let b = i.rest();
        let Ok(c) = Capsule::parse(b) else { return };
        assert_eq!(c.encode(), b, "a capsule writes back the same");
        let _ = c.verify(&f.tk1);
        let _ = c.open(&l, h, p);
        return;
    }
    let Ok(mut c) = Capsule::parse(i.bytes(ktk::capsule::LEN)) else {
        return;
    };
    let mut pt = i.rest().to_vec();
    if sel & 4 != 0 {
        pt.resize(c.sealed.len() - TAG_LEN, 0);
    }
    let mut er = Vec::new();
    c.er.put(&mut er);
    let kr = hkdf(&l, &c.salt, "reader", &[&c.cid, &er, &c.seq.to_be_bytes()]);
    let clear = c.encode()[..ktk::capsule::LEN - 64 - c.sealed.len()].to_vec();
    c.sealed = aead_seal(&kr, &pt, &clear);
    let _ = c.open(&l, h, p);
});
