//! The admin signature check (`adminsig::verify`, and `cert_key`) with an
//! attacker's certificate or signature bytes: never panics, and accepts
//! nothing but the one genuine admin certificate.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(
        vaultd::fuzzing::admin_signature(data),
        "an admin signature check accepted a forgery"
    );
});
