//! Key check values (spec § Integrity: "keeper verifies the MK's key check
//! value" before every write and after unseal).
//!
//! `KCV(key) = HKDF-SHA-512(salt = "openvault/kcv/v1", ikm = key, info = label)`
//! truncated to 32 bytes. HKDF is a PRF keyed by `key`, so the KCV reveals
//! nothing useful about the key, and the label lets different keys (MK, RK,
//! signing seeds) have unrelated check values.

use crate::{Result, ct_eq, kdf};

/// KCV length.
pub const KCV_LEN: usize = 32;

const SALT: &[u8] = b"openvault/kcv/v1";

/// Compute the key check value of `key` under `label`.
///
/// # Errors
/// Propagates [`crate::Error::Memory`] / [`crate::Error::InvalidInput`] from HKDF.
pub fn compute(key: &[u8], label: &[u8]) -> Result<[u8; KCV_LEN]> {
    let mut out = [0u8; KCV_LEN];
    kdf::hkdf_sha512_into(SALT, key, &[label], &mut out)?;
    Ok(out)
}

/// True if `expected` is the KCV of `key` under `label` (constant time).
///
/// # Errors
/// As for [`compute`].
pub fn verify(key: &[u8], label: &[u8], expected: &[u8]) -> Result<bool> {
    let got = compute(key, label)?;
    Ok(ct_eq(&got, expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector produced by `tests/vectors/gen_independent.py` (Python hmac).
    #[test]
    fn independent_known_answer() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/independent_vectors.json"))
                .unwrap();
        let v = &all["kcv"];
        let h = |k: &str| {
            let s = v[k].as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        assert_eq!(compute(&h("key"), &h("label")).unwrap().to_vec(), h("kcv"));
    }

    #[test]
    fn verifies_and_detects_flips() {
        let key = [3u8; 32];
        let kcv = compute(&key, b"mk").unwrap();
        assert!(verify(&key, b"mk", &kcv).unwrap());
        assert!(!verify(&key, b"rk", &kcv).unwrap());
        for i in 0..256 {
            let mut k2 = key;
            k2[i / 8] ^= 1 << (i % 8);
            assert!(!verify(&k2, b"mk", &kcv).unwrap());
        }
    }
}
