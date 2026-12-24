//! Every cryptographic operation in OpenVault goes through this crate
//! (spec § Cryptography). Nothing here invents a construction: each module
//! wraps one named construction from one named library and is pinned by
//! known-answer tests under `tests/`.
//!
//! | Module | Construction | Library |
//! | --- | --- | --- |
//! | [`aead`] | XChaCha20-Poly1305 | `chacha20poly1305` |
//! | [`record`] | per-secret DEK, double-wrapped under MK | `aead` |
//! | [`e2e`] | X-Wing (X25519 + ML-KEM-768) → HKDF-SHA-512 → XChaCha20-Poly1305 | `x-wing`, provider, `aead` |
//! | [`sign`] | Ed25519 + ML-DSA-65, both must verify | provider |
//! | [`hash`] | SHA-512/256, RFC 6962-style Merkle tree | provider |
//! | [`kdf`] | HKDF-SHA-512 | provider |
//! | [`kcv`] | key check values | [`kdf`] |
//! | [`shamir`] | GF(256) Shamir, with per-share checksum | `vsss-rs` |
//! | `passphrase` | Argon2id (feature `passphrase`, off by default) | `argon2` |
//! | [`rng`] | OS CSPRNG only | `getrandom` |
//! | [`tpm`] | TPM2 `MakeCredential` (`KDFa`, `KDFe`, RSA-OAEP, AES-CFB, HMAC) | provider |
//!
//! "Provider" is aws-lc-rs (decision #2 seam, `provider-aws-lc` feature).
//! Client targets it doesn't build for use `provider-client`, which has only
//! [`hash`], [`kdf`] and what stands on them. With both, aws-lc-rs is used.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

#[cfg(not(any(feature = "provider-aws-lc", feature = "provider-client")))]
compile_error!("openvault-crypto needs a provider feature: `provider-aws-lc` or `provider-client`");

pub mod aead;
#[cfg(feature = "provider-client")]
#[cfg_attr(
    feature = "provider-aws-lc",
    allow(dead_code, reason = "aws-lc-rs is used when both are built")
)]
mod client;
pub mod e2e;
pub mod hash;
pub mod hsmwrap;
#[cfg(feature = "provider-aws-lc")]
pub mod ident;
pub mod kcv;
pub mod kdf;
pub mod keys;
#[cfg(feature = "passphrase")]
pub mod passphrase;
pub mod record;
pub mod rng;
pub mod shamir;
#[cfg(feature = "provider-aws-lc")]
pub mod sign;
#[cfg(feature = "provider-aws-lc")]
pub mod tpm;

use core::fmt;

/// Errors carry no detail on purpose: callers log the variant, never data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// AEAD tag did not verify, or the ciphertext was malformed.
    Decrypt,
    /// A signature did not verify (either half of a dual signature).
    Verify,
    /// Key bytes were the wrong length or rejected by the library.
    InvalidKey,
    /// An input was out of range (length, parameters).
    InvalidInput,
    /// A self-check failed (double wrap mismatch, read-back mismatch, own
    /// signature not verifying). Callers MUST treat this as fatal.
    IntegrityFault,
    /// A Shamir share failed its checksum, or the share set was inconsistent.
    BadShare,
    /// Locked memory could not be obtained.
    Memory,
    /// The underlying library reported an unexpected failure.
    Library,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Decrypt => "decryption failed",
            Self::Verify => "signature verification failed",
            Self::InvalidKey => "invalid key",
            Self::InvalidInput => "invalid input",
            Self::IntegrityFault => "integrity self-check failed",
            Self::BadShare => "bad share",
            Self::Memory => "locked memory unavailable",
            Self::Library => "crypto library failure",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Error {}

impl From<memlock::Error> for Error {
    fn from(_: memlock::Error) -> Self {
        Self::Memory
    }
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Constant-time equality for tags, MACs, key check values and read-back
/// comparisons (spec: "constant-time comparisons for every MAC, tag and key
/// check value"). Lengths are not secret.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
