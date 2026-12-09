//! Store record decoder (reads untrusted disk bytes): never panics, and
//! anything it accepts re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vaultd::store::record::Record;

fuzz_target!(|data: &[u8]| {
    if let Ok(rec) = Record::decode(data) {
        assert_eq!(rec.encode(), data, "decode/encode not canonical");
    }
});
