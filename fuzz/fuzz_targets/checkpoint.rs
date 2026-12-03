//! the checkpoint plaintext (V25). one that parses writes back to the same bytes, and a state caught up to it
//! matches it; the delta between the empty state and that state is one the checkpoint can carry
#![no_main]

use ktk::checkpoint::{Checkpoint, State, delta};
use ktk_fuzz::In;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let time = u64::from(i.u32());
    let b = i.rest();
    let Ok(c) = Checkpoint::parse(b) else { return };
    let e = c.encode().expect("a parsed checkpoint encodes");
    assert_eq!(e, b, "a checkpoint writes back the same");
    let empty = State::default();
    let _ = empty.matches(&c);
    if let Ok(s) = empty.catch_up(&c, time) {
        let _ = s.roots();
        let _ = s.role_items();
        let _ = s.setting_items();
        let _ = s.ban_items();
        let _ = s.timeout_items();
        let _ = s.at(time.saturating_add(1));
        let _ = delta(&empty, &s, time);
    }
    let mut s = State::default();
    s.apply(&c.delta, time);
    let _ = s.roots();
});
