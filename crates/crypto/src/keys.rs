//! 256-bit symmetric keys held in locked, wipe-on-drop memory.

use crate::{Error, Result, rng};
use core::fmt;
use memlock::LockedBuf;

/// Length of every symmetric key in this crate (MK, DEK, RK, derived keys).
pub const KEY_LEN: usize = 32;

/// A 256-bit key in locked memory. Not `Clone`; `Debug` is redacted.
pub struct Key32(LockedBuf);

impl Key32 {
    /// A fresh random key from the OS CSPRNG, generated directly into locked
    /// memory.
    ///
    /// # Errors
    /// [`Error::Memory`] if locked memory is unavailable.
    pub fn generate() -> Result<Self> {
        let mut buf = LockedBuf::new(KEY_LEN)?;
        rng::fill(buf.as_mut_slice());
        Ok(Self(buf))
    }

    /// Copy key bytes into locked memory. The caller must wipe `bytes`.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if `bytes` is not 32 bytes long;
    /// [`Error::Memory`] if locked memory is unavailable.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_LEN {
            return Err(Error::InvalidKey);
        }
        Ok(Self(LockedBuf::from_slice(bytes)?))
    }

    /// Borrow the key bytes. Keep the borrow short.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_length_is_rejected() {
        assert_eq!(
            Key32::from_slice(&[0u8; 31]).unwrap_err(),
            Error::InvalidKey
        );
        assert_eq!(
            Key32::from_slice(&[0u8; 33]).unwrap_err(),
            Error::InvalidKey
        );
    }

    #[test]
    fn generated_keys_differ() {
        let a = Key32::generate().unwrap();
        let b = Key32::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_eq!(a.expose().len(), KEY_LEN);
    }

    #[test]
    fn debug_redacted() {
        let k = Key32::from_slice(&[0x41u8; 32]).unwrap();
        assert_eq!(format!("{k:?}"), "Key32(<redacted>)");
    }
}
