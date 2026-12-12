//! The YubiHSM 2 "Wrap Data" format, in software (M8, docs/m8-plan.md;
//! DECISIONS N58): `nonce(13) || AES-256-CCM(plaintext) || tag(16)`, no
//! associated data. A vault with an HSM wraps every DEK this way under
//! MK, so the HSM (in `hsm-pin` mode) and this code (quorum recovery, a
//! standby without an HSM) read the same records.
//!
//! Known-answer vectors come from OpenSSL's AES-256-CCM
//! (`tools/m8-hsm/ccm-vector.c`); the byte-for-byte check against a real
//! YubiHSM 2 waits for the device.

use crate::{Error, Result};
use aes::Aes256;
use ccm::aead::inout::InOutBuf;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U13, U16};
use memlock::LockedBuf;

/// Nonce length (the YubiHSM's wrap nonce).
pub const NONCE_LEN: usize = 13;
/// CCM tag length.
pub const TAG_LEN: usize = 16;

type Cipher = ccm::Ccm<Aes256, U16, U13>;

fn cipher(key: &[u8]) -> Result<Cipher> {
    Cipher::new_from_slice(key).map_err(|_| Error::InvalidKey)
}

/// Wrap `plaintext` under `key` (32 bytes) with `nonce`.
///
/// # Errors
/// [`Error::InvalidKey`] for a key that isn't 32 bytes; [`Error::Library`]
/// for an input too long for the mode.
pub fn wrap_with(key: &[u8], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    let c = cipher(key)?;
    let mut out = Vec::with_capacity(plaintext.len().saturating_add(NONCE_LEN + TAG_LEN));
    out.extend_from_slice(nonce);
    out.extend_from_slice(plaintext);
    let body = out.get_mut(NONCE_LEN..).ok_or(Error::Library)?;
    let tag = c
        .encrypt_inout_detached(nonce.into(), &[], InOutBuf::from(body))
        .map_err(|_| Error::Library)?;
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

/// Wrap `plaintext` under `key` with a fresh random nonce.
///
/// # Errors
/// As [`wrap_with`] (the RNG never fails: [`crate::rng`] aborts).
pub fn wrap(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; NONCE_LEN] = crate::rng::array();
    wrap_with(key, &nonce, plaintext)
}

/// Unwrap `nonce || ciphertext || tag` into locked memory.
///
/// # Errors
/// [`Error::Decrypt`] for a wrong key, a changed byte or a short input;
/// [`Error::InvalidInput`] for an empty plaintext; [`Error::Memory`].
pub fn unwrap(key: &[u8], wrapped: &[u8]) -> Result<LockedBuf> {
    let c = cipher(key)?;
    let (nonce, rest) = wrapped.split_at_checked(NONCE_LEN).ok_or(Error::Decrypt)?;
    let body_len = rest.len().checked_sub(TAG_LEN).ok_or(Error::Decrypt)?;
    let (body, tag) = rest.split_at(body_len);
    if body.is_empty() {
        return Err(Error::InvalidInput);
    }
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let tag = ccm::aead::Tag::<Cipher>::try_from(tag).map_err(|_| Error::Decrypt)?;
    let mut buf = LockedBuf::from_slice(body)?;
    c.decrypt_inout_detached(nonce.into(), &[], InOutBuf::from(buf.as_mut_slice()), &tag)
        .map_err(|_| Error::Decrypt)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key() -> Vec<u8> {
        (0u8..32).collect()
    }

    const NONCE: [u8; NONCE_LEN] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
    ];

    /// From OpenSSL (`tools/m8-hsm/ccm-vector.c`).
    #[test]
    fn matches_openssl() {
        for (pt_len, want) in [
            (
                32u8,
                "404142434445464748494a4b4c0ce0643e25fc6b571099c8d116d780bb51fb7e7e2af74599cd\
                 70b5455898b9aa66dad35e539fdef4f2996e3548813d09",
            ),
            (
                5,
                "404142434445464748494a4b4c0ce0643e2598695bb02af8384d90be8ec13c3bd037",
            ),
        ] {
            let pt: Vec<u8> = (0x20..0x20 + pt_len).collect();
            let got = wrap_with(&key(), &NONCE, &pt).unwrap();
            assert_eq!(got, unhex(want), "{pt_len}-byte plaintext");
            assert_eq!(unwrap(&key(), &got).unwrap().as_slice(), pt.as_slice());
        }
    }

    #[test]
    fn refuses_changed_bytes_wrong_keys_and_short_input() {
        let w = wrap(&key(), b"a DEK of some bytes").unwrap();
        assert_eq!(w.len(), NONCE_LEN + 19 + TAG_LEN);
        for i in 0..w.len() {
            let mut bad = w.clone();
            bad[i] ^= 1;
            assert!(unwrap(&key(), &bad).is_err(), "byte {i}");
        }
        let mut other = key();
        other[0] ^= 1;
        assert!(unwrap(&other, &w).is_err());
        assert!(unwrap(&key(), &w[..NONCE_LEN + TAG_LEN - 1]).is_err());
        assert_eq!(
            unwrap(&key(), &w[..NONCE_LEN + TAG_LEN]).err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(wrap(&key()[..16], b"x").err(), Some(Error::InvalidKey));
        // Fresh nonces.
        assert_ne!(wrap(&key(), b"x").unwrap(), wrap(&key(), b"x").unwrap());
    }
}
