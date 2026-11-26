// Any byte string as a checkpoint for a fixed capsule: resume and keep solving. Must never panic,
// and if both lanes finish the key must be the right one.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use untyl::capsule::{parse, solve, Capsule, Solver};
static CAP: OnceLock<(Capsule, [u8; 32])> = OnceLock::new();
fuzz_target!(|data: &[u8]| {
    let (cap, key) = CAP.get_or_init(|| {
        let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/seeds/resume-fixture.untyl")).expect("run `untyl mkseeds fuzz/seeds` first");
        let cap = parse(&b, true).unwrap();
        let (_, k) = solve(cap.clone(), u64::MAX, u64::MAX).unwrap();
        (cap, k)
    });
    let mut s = Solver::new(cap.clone()).unwrap();
    if s.resume(data).is_ok() {
        for _ in 0..200 {
            let c = s.work_c(1000);
            let r = s.work_r(100);
            if c.is_err() || r.is_err() {
                return;
            }
            if let Some(k) = s.k_time() {
                assert_eq!(&k, key, "a resumed solve produced a WRONG key");
                return;
            }
        }
    }
});
