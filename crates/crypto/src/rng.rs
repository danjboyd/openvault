//! Randomness from the OS CSPRNG only (spec: `getrandom(2)`, `arc4random(3)`,
//! `BCryptGenRandom`). The `getrandom` crate maps to exactly those calls.
//!
//! Failure to obtain randomness is an unrecoverable invariant failure: we
//! `abort()` (spec: invariant failures call `abort()`), never fall back and
//! never return predictable bytes.

use core::convert::Infallible;

/// Fill `dest` from the OS CSPRNG, aborting the process if the OS refuses.
pub fn fill(dest: &mut [u8]) {
    if getrandom::fill(dest).is_err() {
        std::process::abort();
    }
}

/// Return `N` fresh random bytes.
#[must_use]
pub fn array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill(&mut out);
    out
}

/// A `rand_core` RNG backed directly by the OS CSPRNG, for libraries that
/// take an RNG argument (`x-wing`, `vsss-rs`). Holds no state.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(array()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(array()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        fill(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_distinct_output() {
        let a: [u8; 32] = array();
        let b: [u8; 32] = array();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
