//! Enrollment record decoder (sealed records under `sys/enroll/`): never
//! panics, and anything it accepts re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd::agents::Enrollment;

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = Enrollment::decode(data) {
        assert_eq!(e.encode().ok().as_deref(), Some(data), "decode/encode not canonical");
    }
});
