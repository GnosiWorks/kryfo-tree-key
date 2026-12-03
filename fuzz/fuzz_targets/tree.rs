//! the tree state blobs (keeper tree, member path, digest window) and a member path taking a rekey's wraps.
//! first byte: bits 0-1 what (0 keeper, 1 member, 2 window, 3 member applies wraps), bit 2 history on,
//! bit 3 public mode. a blob that parses must write back to bytes that parse to the same bytes
#![no_main]

use ktk::tree::{History, KeeperTree, MemberPath, Mode, RekeyRef};
use ktk::window::Window;
use ktk::wrap::{REPAIR_WRAP_LEN, RepairWrap, parse_items};
use ktk_fuzz::In;
use libfuzzer_sys::fuzz_target;

fn cid_of(b: &[u8]) -> [u8; 32] {
    let mut c = [0u8; 32];
    if b.len() >= 33 {
        c.copy_from_slice(&b[1..33]);
    }
    c
}

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let sel = i.u8();
    let h = if sel & 4 != 0 { History::On } else { History::Off };
    let mode = if sel & 8 != 0 { Mode::Public } else { Mode::Private };
    match sel & 3 {
        0 => {
            let b = i.rest();
            let cid = cid_of(b);
            let Ok(t) = KeeperTree::from_bytes(&cid, mode, h, b) else {
                return;
            };
            let y = t.to_bytes();
            let t2 = KeeperTree::from_bytes(&cid, mode, h, &y).expect("a written keeper tree parses");
            assert_eq!(*t2.to_bytes(), *y, "keeper tree writes back the same");
            let p = t.period();
            let _ = t.free_leaf(u64::from(sel));
            // a key is ticked once per period from where it was stored (one hash each, by design), so a
            // blob from far back is slow, not wrong: keys are read only from blobs of a small period
            let mut n = if p <= 1 << 12 { 0 } else { 4 };
            for leaf in 0..t.capacity() {
                if n == 4 {
                    break;
                }
                if t.is_member(leaf) {
                    n += 1;
                    let _ = t.leaf_key(leaf);
                    let _ = t.path_keys(leaf, p);
                }
            }
            let _ = t.members_under(1);
        }
        1 => {
            let b = i.rest();
            let cid = cid_of(b);
            let Ok(m) = MemberPath::from_bytes(&cid, h, b) else {
                return;
            };
            let y = m.to_bytes();
            let m2 = MemberPath::from_bytes(&cid, h, &y).expect("a written member path parses");
            assert_eq!(*m2.to_bytes(), *y, "member path writes back the same");
            let _ = m.nodes();
            let _ = m.bucket();
            let _ = m.advance(m.period().saturating_add(u32::from(sel >> 4)));
        }
        2 => {
            let b = i.rest();
            let Ok(w) = Window::from_bytes(h, b) else { return };
            let y = w.to_bytes();
            let w2 = Window::from_bytes(h, &y).expect("a written window parses");
            assert_eq!(*w2.to_bytes(), *y, "window writes back the same");
            let _ = w.cover();
            let _ = w.fresh();
            let _ = w.joined();
        }
        _ => {
            // a rekey reference, the member blob's length, the blob, then the wraps
            let r = RekeyRef {
                kind: i.u8(),
                depth: i.u8(),
                salt: i.arr(),
                prev: i.arr(),
                period: i.u32(),
                kcv: i.arr(),
                link: i.u8() & 1 != 0,
                wrap_count: i.u32(),
            };
            let n = usize::from(i.u16());
            let b = i.bytes(n);
            let cid = cid_of(b);
            let Ok(m) = MemberPath::from_bytes(&cid, h, b) else {
                return;
            };
            let rest = i.rest();
            if r.kind == 4 {
                let ws: Vec<RepairWrap> = rest
                    .chunks_exact(REPAIR_WRAP_LEN)
                    .map(|c| RepairWrap {
                        child: u32::from_be_bytes(c[..4].try_into().unwrap()),
                        hint: c[4..8].try_into().unwrap(),
                        ct: c[8..].try_into().unwrap(),
                    })
                    .collect();
                let _ = m.apply_repair(&r, &ws);
            } else if let Ok(ws) = parse_items(rest, r.depth) {
                let _ = m.apply(&r, &ws);
                let _ = m.apply_digest(r.depth, r.period, &r.salt, &r.prev, &r.kcv, &ws);
            }
        }
    }
});
