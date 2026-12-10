//! What the keeper reads from the frontend (the network-facing process):
//! a principal, and the push lists that travel back. Never panics, and
//! anything accepted whole re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::Reader;
use vaultd::session::{Principal, encode_pushes, read_pushes};

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    if let Ok(p) = Principal::read(&mut r)
        && r.finish().is_ok()
    {
        let mut out = Vec::new();
        p.encode(&mut out).expect("re-encode principal");
        assert_eq!(out, data, "principal not canonical");
    }
    let mut r = Reader::new(data);
    if let Ok(pushes) = read_pushes(&mut r)
        && r.finish().is_ok()
    {
        let mut out = Vec::new();
        encode_pushes(&mut out, &pushes).expect("re-encode pushes");
        assert_eq!(out, data, "pushes not canonical");
    }
});
