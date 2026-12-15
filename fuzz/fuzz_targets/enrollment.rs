//! Enrollment record decoder (sealed records under `sys/enroll/`): never
//! panics, and anything it accepts re-encodes to the same bytes. Version 1
//! records (from before M3's review nonce and TPM fields) are read on
//! purpose and written back as version 2: for those, the upgraded record
//! must be stable (it decodes and re-encodes to itself).
#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd::agents::Enrollment;

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = Enrollment::decode(data) {
        let out = e.encode().expect("a decoded record encodes");
        if data.first() == Some(&1) {
            assert_eq!(out.first(), Some(&2), "a version 1 record not upgraded");
            let again = Enrollment::decode(&out).expect("the upgraded record decodes");
            assert_eq!(again.encode().ok(), Some(out), "upgraded record not stable");
        } else {
            assert_eq!(out.as_slice(), data, "decode/encode not canonical");
        }
    }
});
