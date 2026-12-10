//! Primitive readers and writers shared by every message.

use core::fmt;

use zeroize::Zeroizing;

use crate::{MAX_PAYLOAD, ProtoError};

/// A cursor over an input buffer that never reads past its end.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl fmt::Debug for Reader<'_> {
    // The buffer may hold secret bytes, so only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("remaining", &self.buf.len())
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// Starts reading at the beginning of `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Takes the next `n` bytes.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] if fewer than `n` bytes remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or(ProtoError::Truncated)?;
        self.buf = tail;
        Ok(head)
    }

    /// Reads a fixed-size array.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] if fewer than `N` bytes remain.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let bytes = self.take(N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| ProtoError::Truncated)
    }

    /// Reads one byte.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] at end of input.
    pub fn u8(&mut self) -> Result<u8, ProtoError> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    /// Reads a big-endian `u16`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] if fewer than 2 bytes remain.
    pub fn u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] if fewer than 4 bytes remain.
    pub fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads a big-endian `u64`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] if fewer than 8 bytes remain.
    pub fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads a boolean encoded as `0` or `1`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::BadValue`] for any other byte.
    pub fn bool(&mut self) -> Result<bool, ProtoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::BadValue),
        }
    }

    /// Reads an option tag: `0` absent, `1` present.
    ///
    /// # Errors
    ///
    /// [`ProtoError::BadValue`] for any other byte.
    pub fn option_tag(&mut self) -> Result<bool, ProtoError> {
        self.bool()
    }

    /// Reads an optional big-endian `u64`.
    ///
    /// # Errors
    ///
    /// As [`Reader::option_tag`] and [`Reader::u64`].
    pub fn opt_u64(&mut self) -> Result<Option<u64>, ProtoError> {
        if self.option_tag()? {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }

    /// Reads a `u16`-length-prefixed UTF-8 string.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`] or [`ProtoError::BadUtf8`].
    pub fn string(&mut self) -> Result<String, ProtoError> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| ProtoError::BadUtf8)?;
        Ok(s.to_owned())
    }

    /// Reads a `u32`-length-prefixed byte field of at most `max` bytes.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if the length exceeds `max`, or
    /// [`ProtoError::Truncated`].
    pub fn blob(&mut self, max: usize) -> Result<&'a [u8], ProtoError> {
        let len = usize::try_from(self.u32()?).map_err(|_| ProtoError::TooLarge)?;
        if len > max {
            return Err(ProtoError::TooLarge);
        }
        self.take(len)
    }

    /// Reads a blob of at most [`MAX_PAYLOAD`] bytes into an owned vector.
    ///
    /// # Errors
    ///
    /// As [`Reader::blob`].
    pub fn blob_vec(&mut self) -> Result<Vec<u8>, ProtoError> {
        Ok(self.blob(MAX_PAYLOAD)?.to_vec())
    }

    /// Reads a blob of at most `max` bytes into a [`SecretBytes`].
    ///
    /// # Errors
    ///
    /// As [`Reader::blob`].
    pub fn secret(&mut self, max: usize) -> Result<SecretBytes, ProtoError> {
        let bytes = self.blob(max)?;
        Ok(SecretBytes::from_slice(bytes))
    }

    /// Reads a `u16` list count.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Truncated`].
    pub fn count(&mut self) -> Result<usize, ProtoError> {
        Ok(usize::from(self.u16()?))
    }

    /// Succeeds only if every byte has been consumed.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TrailingBytes`] if any input remains.
    pub fn finish(self) -> Result<(), ProtoError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::TrailingBytes)
        }
    }
    /// True when no input remains.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Appends a byte.
pub fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

/// Appends a big-endian `u16`.
pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends a big-endian `u32`.
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends a big-endian `u64`.
pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends a boolean as `0` or `1`.
pub fn put_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

/// Appends an optional `u64`.
pub fn put_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            put_bool(out, true);
            put_u64(out, x);
        }
        None => put_bool(out, false),
    }
}

/// Appends a `u16`-length-prefixed UTF-8 string.
///
/// # Errors
///
/// [`ProtoError::TooLarge`] if the string is longer than `u16::MAX` bytes.
pub fn put_string(out: &mut Vec<u8>, s: &str) -> Result<(), ProtoError> {
    let len = u16::try_from(s.len()).map_err(|_| ProtoError::TooLarge)?;
    put_u16(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Appends a `u32`-length-prefixed byte field of at most `max` bytes.
///
/// # Errors
///
/// [`ProtoError::TooLarge`] if `bytes` is longer than `max`.
pub fn put_blob(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<(), ProtoError> {
    if bytes.len() > max {
        return Err(ProtoError::TooLarge);
    }
    let len = u32::try_from(bytes.len()).map_err(|_| ProtoError::TooLarge)?;
    put_u32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends a `u16` list count.
///
/// # Errors
///
/// [`ProtoError::TooLarge`] if `n` exceeds `u16::MAX`.
pub fn put_count(out: &mut Vec<u8>, n: usize) -> Result<(), ProtoError> {
    let n = u16::try_from(n).map_err(|_| ProtoError::TooLarge)?;
    put_u16(out, n);
    Ok(())
}

/// Bytes that may be secret: wiped on drop, redacted in `Debug`, never
/// `Display`ed.
///
/// This is a transport container only. Long-lived plaintext belongs in the
/// client core's locked buffer, not here.
#[derive(Clone, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Copies `bytes` into a new wiped-on-drop buffer of exact capacity.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut v = Vec::with_capacity(bytes.len());
        v.extend_from_slice(bytes);
        Self(Zeroizing::new(v))
    }

    /// The bytes, for passing straight to the consumer.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted {} bytes>)", self.0.len())
    }
}

impl PartialEq for SecretBytes {
    /// Length-then-content comparison without an early exit on content, so
    /// tests can compare round trips without a data-dependent timing leak.
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let diff = self
            .0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        diff == 0
    }
}

impl Eq for SecretBytes {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_big_endian() {
        let mut out = Vec::new();
        put_u8(&mut out, 0xab);
        put_u16(&mut out, 0x0102);
        put_u32(&mut out, 0x0304_0506);
        put_u64(&mut out, 0x0708_090a_0b0c_0d0e);
        assert_eq!(out, [0xab, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
        let mut r = Reader::new(&out);
        assert_eq!(r.u8(), Ok(0xab));
        assert_eq!(r.u16(), Ok(0x0102));
        assert_eq!(r.u32(), Ok(0x0304_0506));
        assert_eq!(r.u64(), Ok(0x0708_090a_0b0c_0d0e));
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn truncated_reads_fail() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u32(), Err(ProtoError::Truncated));
    }

    #[test]
    fn trailing_bytes_fail() {
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.finish(), Err(ProtoError::TrailingBytes));
    }

    #[test]
    fn bool_rejects_other_values() {
        assert_eq!(Reader::new(&[2]).bool(), Err(ProtoError::BadValue));
        assert_eq!(Reader::new(&[1]).bool(), Ok(true));
    }

    #[test]
    fn string_rejects_bad_utf8() {
        assert_eq!(
            Reader::new(&[0, 1, 0xff]).string(),
            Err(ProtoError::BadUtf8)
        );
    }

    #[test]
    fn string_length_capped_at_u16() {
        let long = "a".repeat(usize::from(u16::MAX) + 1);
        assert_eq!(
            put_string(&mut Vec::new(), &long),
            Err(ProtoError::TooLarge)
        );
    }

    #[test]
    fn blob_rejects_oversize_length() {
        let mut out = Vec::new();
        put_u32(&mut out, 5);
        out.extend_from_slice(&[0; 5]);
        assert_eq!(Reader::new(&out).blob(4), Err(ProtoError::TooLarge));
        assert_eq!(
            put_blob(&mut Vec::new(), &[0; 5], 4),
            Err(ProtoError::TooLarge)
        );
    }

    #[test]
    fn huge_blob_length_is_too_large_not_truncated() {
        let out = [0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            Reader::new(&out).blob(MAX_PAYLOAD),
            Err(ProtoError::TooLarge)
        );
    }

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let s = SecretBytes::from_slice(b"hunter2");
        let shown = format!("{s:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn secret_bytes_eq() {
        assert_eq!(
            SecretBytes::from_slice(b"ab"),
            SecretBytes::from_slice(b"ab")
        );
        assert_ne!(
            SecretBytes::from_slice(b"ab"),
            SecretBytes::from_slice(b"ac")
        );
        assert_ne!(
            SecretBytes::from_slice(b"ab"),
            SecretBytes::from_slice(b"abc")
        );
    }
}
