// Any byte string as a CBOR header: decode and validate. Must never panic or blow up memory.
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(h) = tlh_core::header::decode(data) {
        let _ = tlh_core::header::validate(&h, false);
        let _ = tlh_core::header::validate(&h, true);
        assert_eq!(tlh_core::header::encode(&h), data, "decode accepted a non-canonical header");
    }
});
