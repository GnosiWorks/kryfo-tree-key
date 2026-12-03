//! wrap parts as a member or relay checks them (8.4), the input of ktk_part_open's checks. first byte mod 4:
//! 0 the envelope alone, its signature under term key 1 and its items at each item size;
//! 1 part::check against the parts.json chain, bits 2-3 choosing the top part 0 given (none, E2, the 03:00
//!   digest's); 2 a leaf list against the root its own hashes make, so the order rules are reached;
//! 3 a leaf list against the E1 and E2 parts roots
#![no_main]

use ktk::part::{self, LEAF_ITEM, Part, parse_leaf_list, tree_of};
use ktk_fuzz::{Held, In, fix};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let f = fix();
    let mut i = In(data);
    let sel = i.u8();
    let b = i.rest();
    match sel % 4 {
        0 => {
            let Ok(p) = Part::parse(b) else { return };
            assert_eq!(p.raw, b);
            let _ = p.is_top0();
            let _ = p.verify(&f.tk1);
            for kind in [1u8, 4] {
                if let Ok(n) = p.item_size(kind, u32::from(sel >> 2) * 300) {
                    let _ = p.items(n);
                }
            }
        }
        1 => {
            let top = match (sel >> 2) % 3 {
                0 => None,
                1 => Some(f.top_e2.as_slice()),
                _ => Some(f.top_d3.as_slice()),
            };
            if let Ok(c) = part::check(b, top, &f.parts_cid, &Held) {
                let _ = c.is_pending();
                let _ = c.full();
            }
        }
        2 => {
            let hs: Vec<[u8; 32]> = b
                .chunks_exact(LEAF_ITEM)
                .map(|x| x[3..].try_into().unwrap())
                .collect();
            let want = usize::from(sel >> 2);
            let _ = parse_leaf_list(b, &tree_of(&hs), want);
        }
        _ => {
            let _ = parse_leaf_list(b, &f.root_e1, 0);
            let _ = parse_leaf_list(b, &f.root_e2, 0);
        }
    }
});
