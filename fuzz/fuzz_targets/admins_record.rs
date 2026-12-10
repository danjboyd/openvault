//! The admin allowlist record (`sys/admins`): never panics, and anything
//! accepted re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(
        vaultd::fuzzing::admins_record(data),
        "decode/encode not canonical"
    );
});
