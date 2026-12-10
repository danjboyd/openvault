//! The attest process's request handler (TPM evidence, EK chains):
//! arbitrary requests never panic. The first byte picks the op.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((op, body)) = data.split_first() {
        vaultd::fuzzing::attest_request(*op, body);
    }
});
