//! Host identity signatures: ECDSA P-256 with SHA-256 (spec § Identity:
//! "a non-exportable P-256 identity key").
//!
//! On a real host the private key lives in the TPM or Secure Enclave and only
//! [`verify`] runs here, in the vault. [`IdentityKey`] is the interim software
//! key for agents before the TPM back end exists (M3); it is capped at tier
//! T3, which is what it is.
//!
//! Signatures are ASN.1 DER (what TLS, TPM tooling and X.509 use). Every
//! signature is bound to a purpose label, as in [`crate::sign`]:
//! `"openvault/ident/v1" || u16be(len(label)) || label || message`.

use crate::{Error, Result};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use core::fmt;
use memlock::LockedBuf;

/// Uncompressed SEC1 point length (`0x04 || X || Y`).
pub const PUBLIC_LEN: usize = 65;
/// Largest DER ECDSA P-256 signature.
pub const MAX_SIG_LEN: usize = 72;

const DOMAIN: &[u8] = b"openvault/ident/v1";

/// The exact bytes signed for `label` and `msg` (domain-separated), so a
/// verifier holding only a certificate can check a signature.
///
/// # Errors
/// [`Error::InvalidInput`] for an empty or oversize label.
pub fn signing_input(label: &str, msg: &[u8]) -> Result<Vec<u8>> {
    let lb = label.as_bytes();
    if lb.is_empty() {
        return Err(Error::InvalidInput);
    }
    let len = u16::try_from(lb.len()).map_err(|_| Error::InvalidInput)?;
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

/// Verify a DER ECDSA-P256-SHA256 signature over `msg` as is, with no
/// label: for signatures made under someone else's framing (a TLS
/// handshake), never for the vault's own messages.
///
/// # Errors
/// [`Error::InvalidKey`] for a malformed point; [`Error::Verify`].
pub fn verify_der_raw(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if public.len() != PUBLIC_LEN || public.first() != Some(&0x04) {
        return Err(Error::InvalidKey);
    }
    if sig.is_empty() || sig.len() > MAX_SIG_LEN {
        return Err(Error::Verify);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
        .verify(msg, sig)
        .map_err(|_| Error::Verify)
}

/// SHA-256 of [`signing_input`]: the digest a hardware key (TPM, Secure
/// Enclave) signs so that [`verify`] accepts the result.
///
/// # Errors
/// As [`signing_input`].
pub fn signing_digest(label: &str, msg: &[u8]) -> Result<[u8; 32]> {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &signing_input(label, msg)?);
    <[u8; 32]>::try_from(d.as_ref()).map_err(|_| Error::Library)
}

/// Verify a host identity signature.
///
/// # Errors
/// [`Error::InvalidKey`] for a public key that is not a 65-byte uncompressed
/// point; [`Error::Verify`] if the signature does not verify.
pub fn verify(public: &[u8], label: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
    if public.len() != PUBLIC_LEN || public.first() != Some(&0x04) {
        return Err(Error::InvalidKey);
    }
    if sig.is_empty() || sig.len() > MAX_SIG_LEN {
        return Err(Error::Verify);
    }
    let bytes = signing_input(label, msg)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
        .verify(&bytes, sig)
        .map_err(|_| Error::Verify)
}

/// A software P-256 identity key (interim, T3 only). The PKCS#8 encoding is
/// kept in locked memory.
pub struct IdentityKey {
    pkcs8: LockedBuf,
    pair: EcdsaKeyPair,
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKey([redacted])")
    }
}

impl IdentityKey {
    /// Generate a fresh key.
    ///
    /// # Errors
    /// [`Error::Library`]; [`Error::Memory`].
    pub fn generate() -> Result<Self> {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Library)?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// Load from PKCS#8 DER.
    ///
    /// # Errors
    /// [`Error::InvalidKey`]; [`Error::Memory`].
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der)
            .map_err(|_| Error::InvalidKey)?;
        let pkcs8 = LockedBuf::from_slice(der).map_err(|_| Error::Memory)?;
        Ok(Self { pkcs8, pair })
    }

    /// The PKCS#8 DER, for storing the key (root-only file, interim).
    #[must_use]
    pub fn expose_pkcs8(&self) -> &[u8] {
        self.pkcs8.as_slice()
    }

    /// The 65-byte uncompressed public point.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    /// Sign `msg` for `label`, then verify the signature with our own public
    /// key (a fault during signing becomes [`Error::IntegrityFault`]).
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty label; [`Error::Library`];
    /// [`Error::IntegrityFault`].
    pub fn sign(&self, label: &str, msg: &[u8]) -> Result<Vec<u8>> {
        let bytes = signing_input(label, msg)?;
        let sig = self
            .pair
            .sign(&SystemRandom::new(), &bytes)
            .map_err(|_| Error::Library)?;
        let sig = sig.as_ref().to_vec();
        verify(&self.public_key(), label, msg, &sig).map_err(|_| Error::IntegrityFault)?;
        Ok(sig)
    }

    /// ECDSA P-256 SHA-256 over `msg` itself, DER, verified before it is
    /// returned: what a Secure Enclave key or rustls produces, and what
    /// [`verify_der_raw`] checks. For stand-ins of hardware keys in tests.
    ///
    /// # Errors
    /// [`Error::Library`]; [`Error::IntegrityFault`].
    pub fn sign_der_raw(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| Error::Library)?;
        let sig = sig.as_ref().to_vec();
        verify_der_raw(&self.public_key(), msg, &sig).map_err(|_| Error::IntegrityFault)?;
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_round_trip_and_label_binding() {
        let k = IdentityKey::generate().unwrap();
        let pk = k.public_key();
        assert_eq!(pk.len(), PUBLIC_LEN);
        let sig = k.sign("attest", b"nonce").unwrap();
        verify(&pk, "attest", b"nonce", &sig).unwrap();
        assert_eq!(verify(&pk, "other", b"nonce", &sig), Err(Error::Verify));
        assert_eq!(verify(&pk, "attest", b"nonce!", &sig), Err(Error::Verify));
        let k2 = IdentityKey::from_pkcs8(k.expose_pkcs8()).unwrap();
        assert_eq!(k2.public_key(), pk);
    }

    #[test]
    fn bad_keys_and_signatures_refused() {
        let k = IdentityKey::generate().unwrap();
        let sig = k.sign("x", b"m").unwrap();
        assert_eq!(verify(&[4u8; 64], "x", b"m", &sig), Err(Error::InvalidKey));
        let mut pk = k.public_key();
        pk[0] = 2;
        assert_eq!(verify(&pk, "x", b"m", &sig), Err(Error::InvalidKey));
        assert_eq!(verify(&k.public_key(), "x", b"m", &[]), Err(Error::Verify));
        assert_eq!(
            verify(&k.public_key(), "x", b"m", &[0u8; 80]),
            Err(Error::Verify)
        );
        assert_eq!(k.sign("", b"m"), Err(Error::InvalidInput));
        assert!(IdentityKey::from_pkcs8(b"junk").is_err());
        assert_eq!(format!("{k:?}"), "IdentityKey([redacted])");
    }
}
