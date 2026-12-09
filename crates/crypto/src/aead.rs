//! XChaCha20-Poly1305 (spec § Algorithms: secret at rest, DEK wrapping, E2E).
//!
//! Wire layout of a sealed message: `ciphertext || tag(16)`. The 24-byte nonce
//! is carried separately by the caller's record format.

use crate::{Error, Result};
use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use memlock::LockedBuf;
use zeroize::Zeroizing;

/// Nonce length (`XChaCha20`).
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKey)
}

fn nonce(n: &[u8; NONCE_LEN]) -> XNonce {
    XNonce::from(*n)
}

/// Encrypt `plaintext`, returning `ciphertext || tag`.
///
/// # Errors
/// [`Error::InvalidKey`] if `key` is not 32 bytes; [`Error::Library`] if the
/// input is too long for the cipher.
pub fn seal(key: &[u8], n: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let c = cipher(key)?;
    let mut out = Vec::with_capacity(plaintext.len().saturating_add(TAG_LEN));
    out.extend_from_slice(plaintext);
    let tag = c
        .encrypt_inout_detached(&nonce(n), aad, InOutBuf::from(out.as_mut_slice()))
        .map_err(|_| Error::Library)?;
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

fn split_tag(sealed: &[u8]) -> Result<(&[u8], Tag)> {
    let body_len = sealed.len().checked_sub(TAG_LEN).ok_or(Error::Decrypt)?;
    let (body, tag) = sealed.split_at(body_len);
    let tag = Tag::try_from(tag).map_err(|_| Error::Decrypt)?;
    Ok((body, tag))
}

/// Decrypt `ciphertext || tag` straight into locked memory.
///
/// Empty plaintexts are refused: every secret and key this crate protects is
/// non-empty, so an empty result can only mean misuse.
///
/// # Errors
/// [`Error::Decrypt`] if the tag does not verify or the input is malformed;
/// [`Error::InvalidInput`] for an empty plaintext; [`Error::Memory`] if locked
/// memory is unavailable.
pub fn open_locked(
    key: &[u8],
    n: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<LockedBuf> {
    let c = cipher(key)?;
    let (body, tag) = split_tag(sealed)?;
    if body.is_empty() {
        return Err(Error::InvalidInput);
    }
    let mut buf = LockedBuf::from_slice(body)?;
    c.decrypt_inout_detached(&nonce(n), aad, InOutBuf::from(buf.as_mut_slice()), &tag)
        .map_err(|_| Error::Decrypt)?;
    Ok(buf)
}

/// Decrypt into ordinary (zeroize-on-drop, unlocked) heap memory.
///
/// For known-answer tests and non-secret payloads only; secrets use
/// [`open_locked`].
///
/// # Errors
/// [`Error::Decrypt`] if the tag does not verify or the input is malformed.
pub fn open_vec(
    key: &[u8],
    n: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let c = cipher(key)?;
    let (body, tag) = split_tag(sealed)?;
    let mut buf = Zeroizing::new(body.to_vec());
    c.decrypt_inout_detached(&nonce(n), aad, InOutBuf::from(buf.as_mut_slice()), &tag)
        .map_err(|_| Error::Decrypt)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [7u8; 32];
    const N: [u8; NONCE_LEN] = [9u8; NONCE_LEN];

    #[test]
    fn round_trip_locked() {
        let ct = seal(&K, &N, b"aad", b"plaintext").unwrap();
        assert_eq!(ct.len(), 9 + TAG_LEN);
        let pt = open_locked(&K, &N, b"aad", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"plaintext");
    }

    #[test]
    fn wrong_aad_fails() {
        let ct = seal(&K, &N, b"aad", b"plaintext").unwrap();
        assert_eq!(
            open_locked(&K, &N, b"aae", &ct).unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn every_single_bit_flip_is_detected() {
        let ct = seal(&K, &N, b"aad", b"plaintext").unwrap();
        for i in 0..ct.len() * 8 {
            let mut bad = ct.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(open_vec(&K, &N, b"aad", &bad).unwrap_err(), Error::Decrypt);
        }
    }

    #[test]
    fn short_input_fails() {
        assert_eq!(
            open_vec(&K, &N, b"", &[0u8; 15]).unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn empty_plaintext_refused_when_locked() {
        let ct = seal(&K, &N, b"", b"").unwrap();
        assert_eq!(
            open_locked(&K, &N, b"", &ct).unwrap_err(),
            Error::InvalidInput
        );
        assert!(open_vec(&K, &N, b"", &ct).unwrap().is_empty());
    }

    #[test]
    fn bad_key_length() {
        assert_eq!(
            seal(&[0u8; 16], &N, b"", b"x").unwrap_err(),
            Error::InvalidKey
        );
    }
}
