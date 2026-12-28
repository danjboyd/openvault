//! HKDF-SHA-512 (RFC 5869), from the provider.

use crate::{Error, Result};
#[cfg(feature = "provider-aws-lc")]
use aws_lc_rs::hkdf;
use memlock::LockedBuf;

#[cfg(feature = "provider-aws-lc")]
struct Len(usize);

#[cfg(feature = "provider-aws-lc")]
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Largest output HKDF-SHA-512 permits (255 × 64).
pub const MAX_OUTPUT: usize = 255 * 64;

/// HKDF-SHA-512 extract-then-expand into `out`.
///
/// # Errors
/// [`Error::InvalidInput`] if `out` is empty or longer than [`MAX_OUTPUT`].
pub fn hkdf_sha512_into(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    if out.is_empty() || out.len() > MAX_OUTPUT {
        return Err(Error::InvalidInput);
    }
    fill(salt, ikm, info, out)
}

#[cfg(not(feature = "provider-aws-lc"))]
use crate::client::hkdf_sha512 as fill;

#[cfg(feature = "provider-aws-lc")]
fn fill(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA512, salt).extract(ikm);
    let okm = prk
        .expand(info, Len(out.len()))
        .map_err(|_| Error::InvalidInput)?;
    okm.fill(out).map_err(|_| Error::Library)
}

/// HKDF-SHA-512 producing a fresh locked buffer of `len` bytes.
///
/// # Errors
/// As for [`hkdf_sha512_into`], plus [`Error::Memory`].
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[&[u8]], len: usize) -> Result<LockedBuf> {
    if len == 0 || len > MAX_OUTPUT {
        return Err(Error::InvalidInput);
    }
    let mut out = LockedBuf::new(len)?;
    hkdf_sha512_into(salt, ikm, info, out.as_mut_slice())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        assert_eq!(
            hkdf_sha512(b"", b"k", &[], 0).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            hkdf_sha512(b"", b"k", &[], MAX_OUTPUT + 1).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            hkdf_sha512(b"", b"k", &[], MAX_OUTPUT).unwrap().len(),
            MAX_OUTPUT
        );
    }

    #[test]
    fn info_parts_concatenate() {
        let a = hkdf_sha512(b"s", b"k", &[b"ab", b"cd"], 32).unwrap();
        let b = hkdf_sha512(b"s", b"k", &[b"abcd"], 32).unwrap();
        assert_eq!(a.as_slice(), b.as_slice());
    }
}
