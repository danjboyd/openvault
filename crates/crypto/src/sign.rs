//! Dual signatures: Ed25519 and ML-DSA-65, and both MUST verify (spec: database
//! root, audit log, policy).
//!
//! Every signature is bound to a purpose label so a signature made for one
//! purpose (say, the database root) can never be accepted for another (say,
//! an audit entry). Both algorithms sign the same byte string:
//!
//! `"openvault/sig/v1" || u16be(len(label)) || label || message`
//!
//! A signing key is two 32-byte seeds (Ed25519 seed, ML-DSA-65 seed `xi`),
//! 64 bytes in all, which is what gets stored encrypted under RK. After every
//! signature we verify it with our own public key, so a bit flip in the key or
//! in memory during signing surfaces as [`Error::IntegrityFault`] instead of
//! a bad signature on disk.

use crate::{Error, Result, rng};
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use core::fmt;
use memlock::LockedBuf;

/// Ed25519 public key length.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 public key length (FIPS 204).
pub const MLDSA65_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Serialized seed length: Ed25519 seed (32) || ML-DSA-65 seed (32).
pub const SEED_LEN: usize = 64;

const DOMAIN: &[u8] = b"openvault/sig/v1";

fn signed_bytes(label: &str, msg: &[u8]) -> Result<Vec<u8>> {
    let lb = label.as_bytes();
    let len = u16::try_from(lb.len()).map_err(|_| Error::InvalidInput)?;
    if lb.is_empty() {
        return Err(Error::InvalidInput);
    }
    let mut out = Vec::with_capacity(
        DOMAIN
            .len()
            .saturating_add(2)
            .saturating_add(lb.len())
            .saturating_add(msg.len()),
    );
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(lb);
    out.extend_from_slice(msg);
    Ok(out)
}

/// A dual signing key. Not `Clone`; `Debug` is redacted.
pub struct DualSigningKey {
    seeds: LockedBuf,
    ed: Ed25519KeyPair,
    ml: PqdsaKeyPair,
    public: DualPublicKey,
}

impl fmt::Debug for DualSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualSigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// The public half of a [`DualSigningKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct DualPublicKey {
    /// Ed25519 public key.
    pub ed25519: [u8; ED25519_PUBLIC_LEN],
    /// ML-DSA-65 public key.
    pub mldsa65: Vec<u8>,
}

/// Encoded length of a [`DualPublicKey`].
pub const DUAL_PUBLIC_LEN: usize = ED25519_PUBLIC_LEN + MLDSA65_PUBLIC_LEN;

impl DualPublicKey {
    /// `ed25519 (32) || mldsa65 (1952)`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DUAL_PUBLIC_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65);
        out
    }

    /// Parse the fixed-length encoding.
    ///
    /// # Errors
    /// [`Error::InvalidKey`] on any other length.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DUAL_PUBLIC_LEN {
            return Err(Error::InvalidKey);
        }
        let (ed, ml) = bytes.split_at(ED25519_PUBLIC_LEN);
        Ok(Self {
            ed25519: ed.try_into().map_err(|_| Error::InvalidKey)?,
            mldsa65: ml.to_vec(),
        })
    }
}

impl fmt::Debug for DualPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = crate::hash::sha512_256(&[&self.ed25519, &self.mldsa65]);
        write!(f, "DualPublicKey(fp=")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// An encoded [`DualSignature`]: Ed25519 then ML-DSA-65.
pub const DUAL_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// An Ed25519 signature and an ML-DSA-65 signature over the same bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DualSignature {
    /// Ed25519 signature.
    pub ed25519: [u8; ED25519_SIG_LEN],
    /// ML-DSA-65 signature.
    pub mldsa65: Vec<u8>,
}

impl DualSignature {
    /// `ed25519(64) || mldsa65(3309)`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DUAL_SIG_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.mldsa65);
        out
    }

    /// Parse [`encode`](Self::encode)'s output.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] unless exactly [`DUAL_SIG_LEN`] bytes.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != DUAL_SIG_LEN {
            return Err(Error::InvalidInput);
        }
        let (ed, ml) = b.split_at(ED25519_SIG_LEN);
        Ok(Self {
            ed25519: ed.try_into().map_err(|_| Error::InvalidInput)?,
            mldsa65: ml.to_vec(),
        })
    }
}

impl DualSigningKey {
    /// Generate a new key from 64 bytes of OS randomness.
    ///
    /// # Errors
    /// [`Error::Memory`] or [`Error::Library`].
    pub fn generate() -> Result<Self> {
        let mut seeds = LockedBuf::new(SEED_LEN)?;
        rng::fill(seeds.as_mut_slice());
        Self::from_locked_seeds(seeds)
    }

    /// Rebuild a key from its 64 seed bytes (as stored under RK).
    ///
    /// # Errors
    /// [`Error::InvalidKey`] if the length is wrong or a library rejects it.
    pub fn from_seeds(seeds: &[u8]) -> Result<Self> {
        if seeds.len() != SEED_LEN {
            return Err(Error::InvalidKey);
        }
        Self::from_locked_seeds(LockedBuf::from_slice(seeds)?)
    }

    fn from_locked_seeds(seeds: LockedBuf) -> Result<Self> {
        let (ed_seed, ml_seed) = seeds.as_slice().split_at(32);
        let ed = Ed25519KeyPair::from_seed_unchecked(ed_seed).map_err(|_| Error::InvalidKey)?;
        let ml =
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_seed).map_err(|_| Error::InvalidKey)?;
        let ed_pub: [u8; ED25519_PUBLIC_LEN] = ed
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Library)?;
        let public = DualPublicKey {
            ed25519: ed_pub,
            mldsa65: ml.public_key().as_ref().to_vec(),
        };
        if public.mldsa65.len() != MLDSA65_PUBLIC_LEN {
            return Err(Error::Library);
        }
        Ok(Self {
            seeds,
            ed,
            ml,
            public,
        })
    }

    /// The 64 seed bytes, for encryption under RK. Keep the borrow short.
    #[must_use]
    pub fn expose_seeds(&self) -> &[u8] {
        self.seeds.as_slice()
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> &DualPublicKey {
        &self.public
    }

    /// Sign `msg` for purpose `label`, then verify the result ourselves.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty or oversize label;
    /// [`Error::Library`] if signing fails; [`Error::IntegrityFault`] if our
    /// own signature does not verify.
    pub fn sign(&self, label: &str, msg: &[u8]) -> Result<DualSignature> {
        let bytes = signed_bytes(label, msg)?;
        let ed: [u8; ED25519_SIG_LEN] = self
            .ed
            .try_sign(&bytes)
            .map_err(|_| Error::Library)?
            .as_ref()
            .try_into()
            .map_err(|_| Error::Library)?;
        let mut ml = vec![0u8; MLDSA65_SIG_LEN];
        let n = self.ml.sign(&bytes, &mut ml).map_err(|_| Error::Library)?;
        if n != MLDSA65_SIG_LEN {
            return Err(Error::Library);
        }
        let sig = DualSignature {
            ed25519: ed,
            mldsa65: ml,
        };
        verify(&self.public, label, msg, &sig).map_err(|_| Error::IntegrityFault)?;
        Ok(sig)
    }
}

/// Verify a dual signature. Succeeds only if BOTH halves verify.
///
/// # Errors
/// [`Error::Verify`] if either signature fails; [`Error::InvalidInput`] for a
/// bad label.
pub fn verify(pk: &DualPublicKey, label: &str, msg: &[u8], sig: &DualSignature) -> Result<()> {
    let bytes = signed_bytes(label, msg)?;
    let ed_ok = UnparsedPublicKey::new(&ED25519, &pk.ed25519)
        .verify(&bytes, &sig.ed25519)
        .is_ok();
    let ml_ok = UnparsedPublicKey::new(&ML_DSA_65, &pk.mldsa65)
        .verify(&bytes, &sig.mldsa65)
        .is_ok();
    // Evaluate both before deciding, so the result does not reveal which half
    // failed through timing.
    if ed_ok & ml_ok {
        Ok(())
    } else {
        Err(Error::Verify)
    }
}

/// Verify a raw Ed25519 signature (no label framing). For known-answer tests.
#[must_use]
pub fn raw_ed25519_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(msg, sig)
        .is_ok()
}

/// Verify a raw ML-DSA-65 signature (empty context, no label framing). For
/// known-answer tests.
#[must_use]
pub fn raw_mldsa65_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_65, pk)
        .verify(msg, sig)
        .is_ok()
}

/// The ML-DSA-65 public key derived from a 32-byte seed. For known-answer
/// tests of key generation.
///
/// # Errors
/// [`Error::InvalidKey`] if the seed is rejected.
pub fn mldsa65_public_from_seed(seed: &[u8]) -> Result<Vec<u8>> {
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| Error::InvalidKey)?;
    Ok(kp.public_key().as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_encoding_round_trips() {
        let k = DualSigningKey::generate().unwrap();
        let enc = k.public().encode();
        assert_eq!(enc.len(), DUAL_PUBLIC_LEN);
        assert_eq!(&DualPublicKey::decode(&enc).unwrap(), k.public());
        assert!(DualPublicKey::decode(&enc[1..]).is_err());
    }

    #[test]
    fn sign_verify_round_trip() {
        let k = DualSigningKey::generate().unwrap();
        let sig = k.sign("db-root", b"root bytes").unwrap();
        assert_eq!(sig.mldsa65.len(), MLDSA65_SIG_LEN);
        verify(k.public(), "db-root", b"root bytes", &sig).unwrap();
    }

    #[test]
    fn label_is_bound() {
        let k = DualSigningKey::generate().unwrap();
        let sig = k.sign("db-root", b"m").unwrap();
        assert_eq!(
            verify(k.public(), "audit", b"m", &sig).unwrap_err(),
            Error::Verify
        );
    }

    #[test]
    fn either_half_failing_fails() {
        let k = DualSigningKey::generate().unwrap();
        let sig = k.sign("x", b"m").unwrap();
        let mut bad_ed = sig.clone();
        bad_ed.ed25519[0] ^= 1;
        assert_eq!(
            verify(k.public(), "x", b"m", &bad_ed).unwrap_err(),
            Error::Verify
        );
        let mut bad_ml = sig;
        bad_ml.mldsa65[0] ^= 1;
        assert_eq!(
            verify(k.public(), "x", b"m", &bad_ml).unwrap_err(),
            Error::Verify
        );
    }

    #[test]
    fn seeds_round_trip() {
        let k = DualSigningKey::generate().unwrap();
        let k2 = DualSigningKey::from_seeds(k.expose_seeds()).unwrap();
        assert_eq!(k.public(), k2.public());
        let sig = k2.sign("x", b"m").unwrap();
        verify(k.public(), "x", b"m", &sig).unwrap();
    }

    #[test]
    fn empty_label_rejected() {
        let k = DualSigningKey::generate().unwrap();
        assert_eq!(k.sign("", b"m").unwrap_err(), Error::InvalidInput);
    }

    #[test]
    fn debug_does_not_leak_seeds() {
        let k = DualSigningKey::from_seeds(&[0x5au8; SEED_LEN]).unwrap();
        let s = format!("{k:?}");
        assert!(!s.contains("5a5a5a5a"));
    }
}
