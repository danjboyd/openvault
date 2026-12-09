//! The signed database root (spec § Storage format: "The signed database root
//! holds: Merkle root, monotonic counter, timestamp, signatures").
//!
//! We add `tree_size` (the number of log records the Merkle root covers) so
//! recovery knows exactly which records are committed (docs/m1-plan.md).
//!
//! Layout (fixed 3431 bytes, big-endian):
//! `format u16 | tree_size u64 | merkle_root [32] | counter u64 |
//!  timestamp u64 | ed25519 sig [64] | ml-dsa-65 sig [3309]`
//!
//! Both signatures cover the first 58 bytes under the label `"db-root"`.

use crypto::hash::Hash;
use crypto::sign::{self, DualPublicKey, DualSignature, DualSigningKey};

/// Root format version.
pub const ROOT_FORMAT: u16 = 1;
/// Signature purpose label for database roots.
pub const LABEL: &str = "db-root";
/// Length of the signed body.
pub const BODY_LEN: usize = 2 + 8 + 32 + 8 + 8;
/// Total encoded length.
pub const ENCODED_LEN: usize = BODY_LEN + sign::ED25519_SIG_LEN + sign::MLDSA65_SIG_LEN;

/// What a root commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootBody {
    /// Number of log records covered.
    pub tree_size: u64,
    /// RFC 6962 Merkle root over those records.
    pub merkle_root: Hash,
    /// Monotonic counter; every new root is exactly one greater.
    pub counter: u64,
    /// Unix seconds when signed.
    pub timestamp: u64,
}

/// A root body plus its dual signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRoot {
    /// The committed values.
    pub body: RootBody,
    /// Ed25519 + ML-DSA-65 signature over [`RootBody::encode`].
    pub sig: DualSignature,
}

/// Why a root could not be decoded or verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootError {
    /// Wrong length or unknown format.
    Malformed,
    /// A signature half did not verify.
    BadSignature,
    /// Signing failed.
    Sign,
}

impl core::fmt::Display for RootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed root",
            Self::BadSignature => "root signature invalid",
            Self::Sign => "root signing failed",
        })
    }
}

impl std::error::Error for RootError {}

impl RootBody {
    /// The signed bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; BODY_LEN] {
        let mut out = [0u8; BODY_LEN];
        let parts: [&[u8]; 5] = [
            &ROOT_FORMAT.to_be_bytes(),
            &self.tree_size.to_be_bytes(),
            &self.merkle_root,
            &self.counter.to_be_bytes(),
            &self.timestamp.to_be_bytes(),
        ];
        let mut pos = 0usize;
        for p in parts {
            if let Some(dst) = out.get_mut(pos..pos.saturating_add(p.len())) {
                dst.copy_from_slice(p);
            }
            pos = pos.saturating_add(p.len());
        }
        out
    }

    /// Sign this body.
    ///
    /// # Errors
    /// [`RootError::Sign`] if signing (or its self-verification) fails.
    pub fn sign(self, key: &DualSigningKey) -> Result<SignedRoot, RootError> {
        let sig = key
            .sign(LABEL, &self.encode())
            .map_err(|_| RootError::Sign)?;
        Ok(SignedRoot { body: self, sig })
    }
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], RootError> {
    if input.len() < n {
        return Err(RootError::Malformed);
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Ok(head)
}

fn be_u64(b: &[u8]) -> Result<u64, RootError> {
    Ok(u64::from_be_bytes(
        b.try_into().map_err(|_| RootError::Malformed)?,
    ))
}

impl SignedRoot {
    /// Encode to the fixed on-disk layout.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_LEN);
        out.extend_from_slice(&self.body.encode());
        out.extend_from_slice(&self.sig.ed25519);
        out.extend_from_slice(&self.sig.mldsa65);
        out
    }

    /// Decode without verifying signatures.
    ///
    /// # Errors
    /// [`RootError::Malformed`] unless the input is exactly one root of a
    /// known format.
    pub fn decode(bytes: &[u8]) -> Result<Self, RootError> {
        if bytes.len() != ENCODED_LEN {
            return Err(RootError::Malformed);
        }
        let mut b = bytes;
        let format = u16::from_be_bytes(
            take(&mut b, 2)?
                .try_into()
                .map_err(|_| RootError::Malformed)?,
        );
        if format != ROOT_FORMAT {
            return Err(RootError::Malformed);
        }
        let tree_size = be_u64(take(&mut b, 8)?)?;
        let merkle_root: Hash = take(&mut b, 32)?
            .try_into()
            .map_err(|_| RootError::Malformed)?;
        let counter = be_u64(take(&mut b, 8)?)?;
        let timestamp = be_u64(take(&mut b, 8)?)?;
        let ed25519 = take(&mut b, sign::ED25519_SIG_LEN)?
            .try_into()
            .map_err(|_| RootError::Malformed)?;
        let mldsa65 = take(&mut b, sign::MLDSA65_SIG_LEN)?.to_vec();
        if !b.is_empty() {
            return Err(RootError::Malformed);
        }
        Ok(Self {
            body: RootBody {
                tree_size,
                merkle_root,
                counter,
                timestamp,
            },
            sig: DualSignature { ed25519, mldsa65 },
        })
    }

    /// Verify both signatures against the root signing public key.
    ///
    /// # Errors
    /// [`RootError::BadSignature`].
    pub fn verify(&self, pk: &DualPublicKey) -> Result<(), RootError> {
        sign::verify(pk, LABEL, &self.body.encode(), &self.sig).map_err(|_| RootError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> RootBody {
        RootBody {
            tree_size: 5,
            merkle_root: [9u8; 32],
            counter: 12,
            timestamp: 1_800_000_000,
        }
    }

    #[test]
    fn round_trip_and_verify() {
        let k = DualSigningKey::generate().unwrap();
        let r = body().sign(&k).unwrap();
        let enc = r.encode();
        assert_eq!(enc.len(), ENCODED_LEN);
        let d = SignedRoot::decode(&enc).unwrap();
        assert_eq!(d, r);
        d.verify(k.public()).unwrap();
    }

    #[test]
    fn any_body_flip_breaks_signature() {
        let k = DualSigningKey::generate().unwrap();
        let enc = body().sign(&k).unwrap().encode();
        for i in 2..BODY_LEN {
            let mut e = enc.clone();
            e[i] ^= 1;
            let d = SignedRoot::decode(&e).unwrap();
            assert_eq!(d.verify(k.public()).unwrap_err(), RootError::BadSignature);
        }
    }

    #[test]
    fn wrong_length_or_format() {
        assert_eq!(SignedRoot::decode(&[]).unwrap_err(), RootError::Malformed);
        let k = DualSigningKey::generate().unwrap();
        let mut enc = body().sign(&k).unwrap().encode();
        enc[1] = 2;
        assert_eq!(SignedRoot::decode(&enc).unwrap_err(), RootError::Malformed);
        enc[1] = 1;
        enc.push(0);
        assert_eq!(SignedRoot::decode(&enc).unwrap_err(), RootError::Malformed);
    }
}
