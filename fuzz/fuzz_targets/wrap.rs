//! wrap part items and the rekey header. first byte: bit 0 what (0 items at the depth the second byte
//! gives, 1 rekey header). items that parse split into parts holding every item once; a header that parses
//! writes back to the same bytes
#![no_main]

use ktk::rekey::RekeyHeader;
use ktk::wrap::{WRAP_LEN, bucket, parse_items, parts_root, split};
use ktk_fuzz::In;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let sel = i.u8();
    if sel & 1 == 0 {
        let depth = i.u8();
        let b = i.rest();
        let Ok(ws) = parse_items(b, depth) else { return };
        for w in &ws {
            let _ = bucket(w.child);
        }
        let parts = split(&ws);
        let n: usize = parts.iter().map(|p| p.items.len()).sum();
        assert_eq!(n, ws.len() * WRAP_LEN, "split keeps every item once");
        let _ = parts_root(&parts);
    } else {
        let b = i.rest();
        let Ok(h) = RekeyHeader::parse(b) else { return };
        assert_eq!(h.encode(), b, "a rekey header writes back the same");
    }
});
