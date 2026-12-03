//! the c abi calls of the door family (families.txt): first byte picks the call, the rest is its input
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ktk_fuzz::run_family("door", data));
