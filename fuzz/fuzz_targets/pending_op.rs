//! Pending two-person operation records (`sys/pending/`): never panics,
//! and anything accepted re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(
        vaultd::fuzzing::pending_record(data),
        "decode/encode not canonical"
    );
});
