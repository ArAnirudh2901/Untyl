// Any byte string as a capsule: parse, start solving, checkpoint and resume. Must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tlh_core::capsule::{open, parse, Solver};
fuzz_target!(|data: &[u8]| {
    for test in [true, false] {
        if let Ok(cap) = parse(data, test) {
            let _ = open(&cap, &[0u8; 32], Some("x"));
            if let Ok(mut s) = Solver::new(cap) {
                let _ = s.work_c(20_000);
                let _ = s.work_r(64);
                let ck = s.checkpoint();
                let _ = s.resume(&ck);
            }
        }
    }
});
