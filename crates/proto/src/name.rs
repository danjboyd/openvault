//! Validated secret names: `^[a-z0-9][a-z0-9._/-]{0,254}$`.

use core::fmt;

use crate::ProtoError;
use crate::codec::{Reader, put_string};

/// Longest secret name in bytes.
pub const MAX_NAME_LEN: usize = 255;

/// A secret name that matches `^[a-z0-9][a-z0-9._/-]{0,254}$`.
///
/// Names are not secret, so `Debug` and `Display` show them.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName(String);

fn is_first(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn is_rest(b: u8) -> bool {
    is_first(b) || matches!(b, b'.' | b'_' | b'/' | b'-')
}

impl SecretName {
    /// Validates `s` as a secret name.
    ///
    /// # Errors
    ///
    /// [`ProtoError::BadName`] if `s` does not match the pattern.
    pub fn new(s: &str) -> Result<Self, ProtoError> {
        let bytes = s.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return Err(ProtoError::BadName);
        };
        if bytes.len() > MAX_NAME_LEN || !is_first(first) || !rest.iter().all(|&b| is_rest(b)) {
            return Err(ProtoError::BadName);
        }
        Ok(Self(s.to_owned()))
    }

    /// The name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reads a `u16`-length-prefixed name and validates it.
    ///
    /// # Errors
    ///
    /// As [`Reader::string`], plus [`ProtoError::BadName`].
    pub fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Self::new(&r.string()?)
    }

    /// Appends the name as a `u16`-length-prefixed string.
    ///
    /// # Errors
    ///
    /// None in practice: a valid name always fits.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        put_string(out, &self.0)
    }
}

impl fmt::Debug for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretName({:?})", self.0)
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_names() {
        for ok in [
            "a",
            "0",
            "db/prod/password",
            "api/stripe/key",
            "a.b_c-d/e",
            "9z",
        ] {
            assert!(SecretName::new(ok).is_ok(), "{ok}");
        }
        assert!(SecretName::new(&"a".repeat(255)).is_ok());
    }

    #[test]
    fn rejects_invalid_names() {
        for bad in [
            "", "A", "/a", ".a", "_a", "-a", "a b", "a\n", "aB", "é", "a\u{0}", "a:b",
        ] {
            assert_eq!(SecretName::new(bad), Err(ProtoError::BadName), "{bad:?}");
        }
        assert_eq!(SecretName::new(&"a".repeat(256)), Err(ProtoError::BadName));
    }

    #[test]
    fn reads_and_validates_on_the_wire() {
        let mut out = Vec::new();
        put_string(&mut out, "Bad").unwrap();
        assert_eq!(
            SecretName::read(&mut Reader::new(&out)),
            Err(ProtoError::BadName)
        );
    }
}
