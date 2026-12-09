//! Secret name validator against an independent oracle of the pattern
//! `^[a-z0-9][a-z0-9._/-]{0,254}$`, plus the wire reader.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto::{Reader, SecretName};

fn oracle(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_lowercase() || first.is_ascii_digit();
    let rest_ok = chars.all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '/' | '-')
    });
    first_ok && rest_ok && s.chars().count() <= 255
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        assert_eq!(SecretName::new(s).is_ok(), oracle(s), "disagreement on {s:?}");
    }
    let mut r = Reader::new(data);
    if let Ok(n) = SecretName::read(&mut r) {
        let mut out = Vec::new();
        n.write(&mut out).expect("valid name must encode");
        assert_eq!(&out[..], &data[..out.len()]);
    }
});
