//! Backup bundle decoder (reads a file that may come back from off-box):
//! never panics, and anything it accepts re-encodes to the same bytes.
//! The fuzzer's bytes get their trailing SHA-256 appended, so it reaches
//! the parser behind the hash check.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd::backup::Bundle;

fuzz_target!(|data: &[u8]| {
    let mut bytes = data.to_vec();
    bytes.extend_from_slice(&crypto::hash::sha256(data));
    if let Ok(b) = Bundle::decode(&bytes) {
        assert_eq!(b.encode().unwrap(), bytes, "decode/encode not canonical");
    }
});
