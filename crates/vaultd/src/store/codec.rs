//! Bounds-checked big-endian reading for the on-disk formats.

use super::StoreError;

/// A cursor over untrusted bytes. Every read is bounds-checked and any
/// shortfall is reported as [`StoreError::Corrupt`].
#[derive(Debug)]
pub(crate) struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        if self.0.len() < n {
            return Err(StoreError::Corrupt);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?.try_into().map_err(|_| StoreError::Corrupt)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0
    }

    /// Fail unless every byte was consumed.
    pub(crate) fn finish(&self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Corrupt)
        }
    }
}

/// Convert a length to `usize`, treating overflow as corruption.
pub(crate) fn usize_of(n: u64) -> Result<usize, StoreError> {
    usize::try_from(n).map_err(|_| StoreError::Corrupt)
}
