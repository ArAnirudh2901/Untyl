// Any JSON as planner input: never panic; every accepted plan must be lockable under real rules.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tlh_core::calib::{plan, PlanInput};
use tlh_core::capsule::{LockJob, LockOpts};
fuzz_target!(|data: &[u8]| {
    if let Ok(i) = serde_json::from_slice::<PlanInput>(data) {
        if let Ok(o) = plan(&i) {
            assert!(o.predicted.receiver.total[0].is_finite() && o.predicted.receiver.total[0] > 0.0, "bad prediction");
            if o.plan.p <= 512 {
                LockJob::new(o.plan.clone(), LockOpts::default()).expect("planner produced an unlockable plan");
            }
        }
    }
});
