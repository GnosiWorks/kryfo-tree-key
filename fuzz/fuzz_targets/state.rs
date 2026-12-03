//! the chain store and ban list blobs a device keeps. first byte: bit 0 what (0 store, 1 bans). the cid is
//! taken from the blob itself; a blob that parses writes back to bytes that parse to the same bytes
#![no_main]

use ktk::bans::Bans;
use ktk::fork::Store;
use ktk_fuzz::In;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let sel = i.u8();
    let b = i.rest();
    let mut cid = [0u8; 32];
    if b.len() >= 33 {
        cid.copy_from_slice(&b[1..33]);
    }
    if sel & 1 == 0 {
        let Ok(s) = Store::from_bytes(b, &cid) else { return };
        let y = s.to_bytes();
        let s2 = Store::from_bytes(&y, &cid).expect("a written store parses");
        assert_eq!(s2.to_bytes(), y, "store writes back the same");
    } else {
        let Ok(x) = Bans::from_bytes(&cid, b) else { return };
        let y = x.to_bytes(&cid);
        let x2 = Bans::from_bytes(&cid, &y).expect("a written ban list parses");
        assert_eq!(x2.to_bytes(&cid), y, "ban list writes back the same");
    }
});
