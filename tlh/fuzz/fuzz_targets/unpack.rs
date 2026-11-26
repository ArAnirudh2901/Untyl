// Any byte string as an archive: extraction must never panic and never write outside the target.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};
use tlh_core::archive::{unpack, Limits};
static N: AtomicU64 = AtomicU64::new(0);
fuzz_target!(|data: &[u8]| {
    let base = std::env::temp_dir().join(format!("tlh-fuzz-unpack-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&base);
    let dest = base.join(format!("o{}", N.fetch_add(1, Ordering::Relaxed)));
    let lim = Limits { max_entries: 500, max_bytes: 1 << 22, ..Default::default() };
    let _ = unpack(data, &dest, &lim);
    for e in std::fs::read_dir(&base).unwrap() {
        assert_eq!(e.unwrap().file_name(), dest.file_name().unwrap(), "extraction escaped the target folder");
    }
    fn no_links(p: &std::path::Path) {
        for e in std::fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            let t = e.file_type().unwrap();
            assert!(!t.is_symlink(), "extraction created a symbolic link");
            if t.is_dir() {
                no_links(&e.path());
            }
        }
    }
    if dest.exists() {
        no_links(&dest);
        let _ = std::process::Command::new("chmod").args(["-R", "u+rwx"]).arg(&dest).status();
        std::fs::remove_dir_all(&dest).unwrap();
    }
});
