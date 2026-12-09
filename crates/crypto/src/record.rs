//! Secrets at rest (spec § Algorithms "Secret at rest" and "DEK wrapping",
//! § Integrity "Write path").
//!
//! Each secret version gets a fresh random 256-bit DEK. The secret is sealed
//! under the DEK with XChaCha20-Poly1305; the AAD binds the record's format
//! version, name, version and policy hash, so a ciphertext can never be
//! replayed under another name, version or policy. The DEK is then sealed
//! under MK, twice, with the same nonce: the two results MUST be identical,
//! which catches a bit flip in MK, the DEK or the cipher state during the
//! write (spec: "Wrap is done twice and compared").
//!
//! `wrapped_dek` layout: `wrap_nonce(24) || sealed_dek(32 + 16)`.

use crate::aead::{self, NONCE_LEN, TAG_LEN};
use crate::keys::{KEY_LEN, Key32};
use crate::{Error, Result, ct_eq, rng};
use memlock::LockedBuf;

/// Storage format version this code writes.
pub const FORMAT_VERSION: u16 = 1;
/// Largest secret the vault stores (spec non-goal: blobs; cap 64 KiB).
pub const MAX_SECRET_LEN: usize = 64 * 1024;
/// Length of `wrapped_dek`.
pub const WRAPPED_DEK_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// Longest secret name (spec: `^[a-z0-9][a-z0-9._/-]{0,254}$`).
pub const MAX_NAME_LEN: usize = 255;

const WRAP_DOMAIN: &[u8] = b"openvault/dek-wrap/v1";

/// The fields a record's ciphertext is bound to.
#[derive(Debug, Clone, Copy)]
pub struct RecordAad<'a> {
    /// Storage format version.
    pub format_version: u16,
    /// Secret name (validated by the caller against the name grammar).
    pub name: &'a str,
    /// Secret version.
    pub version: u64,
    /// SHA-512/256 of the policy in force when written.
    pub policy_hash: &'a [u8; 32],
}

impl RecordAad<'_> {
    /// Canonical encoding:
    /// `u16be(format_version) || u8(len(name)) || name || u64be(version) || policy_hash(32)`.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if the name is empty or longer than 255 bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let name = self.name.as_bytes();
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(Error::InvalidInput);
        }
        let name_len = u8::try_from(name.len()).map_err(|_| Error::InvalidInput)?;
        let mut out = Vec::new();
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.push(name_len);
        out.extend_from_slice(name);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(self.policy_hash);
        Ok(out)
    }
}

/// The encrypted parts of a stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecord {
    /// `wrap_nonce || DEK sealed under MK`.
    pub wrapped_dek: Vec<u8>,
    /// Nonce for the secret ciphertext.
    pub nonce: [u8; NONCE_LEN],
    /// `secret sealed under DEK || tag`.
    pub ciphertext: Vec<u8>,
}

fn wrap_aad(record_aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(WRAP_DOMAIN);
    v.extend_from_slice(record_aad);
    v
}

/// Encrypt a secret for storage under `mk`.
///
/// # Errors
/// [`Error::InvalidInput`] for an empty or oversize secret or bad AAD;
/// [`Error::IntegrityFault`] if the two DEK wraps differ (caller MUST abort);
/// [`Error::Memory`] if locked memory is unavailable.
pub fn seal(mk: &Key32, aad: &RecordAad<'_>, plaintext: &[u8]) -> Result<SealedRecord> {
    let dek = Key32::generate()?;
    seal_with(mk, aad, plaintext, &dek, &rng::array(), &rng::array())
}

/// [`seal`] with caller-chosen DEK and nonces: the single code path behind
/// `seal`, exposed to the crate so known-answer tests exercise it exactly.
pub(crate) fn seal_with(
    mk: &Key32,
    aad: &RecordAad<'_>,
    plaintext: &[u8],
    dek: &Key32,
    nonce: &[u8; NONCE_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
) -> Result<SealedRecord> {
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_LEN {
        return Err(Error::InvalidInput);
    }
    let aad_bytes = aad.encode()?;
    let ciphertext = aead::seal(dek.expose(), nonce, &aad_bytes, plaintext)?;

    let waad = wrap_aad(&aad_bytes);
    let first = aead::seal(mk.expose(), wrap_nonce, &waad, dek.expose())?;
    let second = aead::seal(mk.expose(), wrap_nonce, &waad, dek.expose())?;
    if !ct_eq(&first, &second) {
        return Err(Error::IntegrityFault);
    }

    let mut wrapped_dek = Vec::with_capacity(WRAPPED_DEK_LEN);
    wrapped_dek.extend_from_slice(wrap_nonce);
    wrapped_dek.extend_from_slice(&first);
    Ok(SealedRecord {
        wrapped_dek,
        nonce: *nonce,
        ciphertext,
    })
}

/// Decrypt a stored record into locked memory.
///
/// # Errors
/// [`Error::Decrypt`] if any tag fails (wrong MK, altered record, wrong AAD,
/// bit flip); [`Error::InvalidInput`] for bad AAD; [`Error::Memory`].
pub fn open(mk: &Key32, aad: &RecordAad<'_>, rec: &SealedRecord) -> Result<LockedBuf> {
    if rec.wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(Error::Decrypt);
    }
    let aad_bytes = aad.encode()?;
    let (wrap_nonce, sealed_dek) = rec.wrapped_dek.split_at(NONCE_LEN);
    let wrap_nonce: [u8; NONCE_LEN] = wrap_nonce.try_into().map_err(|_| Error::Decrypt)?;
    let dek = aead::open_locked(mk.expose(), &wrap_nonce, &wrap_aad(&aad_bytes), sealed_dek)?;
    if dek.len() != KEY_LEN {
        return Err(Error::Decrypt);
    }
    aead::open_locked(dek.as_slice(), &rec.nonce, &aad_bytes, &rec.ciphertext)
}

/// Write-path step 4: decrypt what was read back from disk and compare it,
/// in constant time, with the plaintext that was meant to be written.
///
/// # Errors
/// [`Error::IntegrityFault`] on any mismatch or decryption failure.
pub fn verify_readback(
    mk: &Key32,
    aad: &RecordAad<'_>,
    rec: &SealedRecord,
    original: &[u8],
) -> Result<()> {
    let pt = open(mk, aad, rec).map_err(|_| Error::IntegrityFault)?;
    if ct_eq(pt.as_slice(), original) {
        Ok(())
    } else {
        Err(Error::IntegrityFault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PH: [u8; 32] = [0xabu8; 32];

    fn aad(name: &str, version: u64) -> RecordAad<'_> {
        RecordAad {
            format_version: FORMAT_VERSION,
            name,
            version,
            policy_hash: &PH,
        }
    }

    #[test]
    fn round_trip_and_readback() {
        let mk = Key32::generate().unwrap();
        let a = aad("db/prod/password", 3);
        let rec = seal(&mk, &a, b"correct horse").unwrap();
        assert_eq!(rec.wrapped_dek.len(), WRAPPED_DEK_LEN);
        assert_eq!(open(&mk, &a, &rec).unwrap().as_slice(), b"correct horse");
        verify_readback(&mk, &a, &rec, b"correct horse").unwrap();
        assert_eq!(
            verify_readback(&mk, &a, &rec, b"correct horsf").unwrap_err(),
            Error::IntegrityFault
        );
    }

    #[test]
    fn aad_fields_are_bound() {
        let mk = Key32::generate().unwrap();
        let rec = seal(&mk, &aad("a", 1), b"s").unwrap();
        assert_eq!(open(&mk, &aad("b", 1), &rec).unwrap_err(), Error::Decrypt);
        assert_eq!(open(&mk, &aad("a", 2), &rec).unwrap_err(), Error::Decrypt);
        let other = [0u8; 32];
        let a3 = RecordAad {
            policy_hash: &other,
            ..aad("a", 1)
        };
        assert_eq!(open(&mk, &a3, &rec).unwrap_err(), Error::Decrypt);
        let a4 = RecordAad {
            format_version: 2,
            ..aad("a", 1)
        };
        assert_eq!(open(&mk, &a4, &rec).unwrap_err(), Error::Decrypt);
    }

    #[test]
    fn wrong_mk_fails() {
        let mk = Key32::generate().unwrap();
        let mk2 = Key32::generate().unwrap();
        let rec = seal(&mk, &aad("a", 1), b"s").unwrap();
        assert_eq!(open(&mk2, &aad("a", 1), &rec).unwrap_err(), Error::Decrypt);
    }

    #[test]
    fn bit_flips_anywhere_are_detected() {
        let mk = Key32::generate().unwrap();
        let a = aad("a", 1);
        let rec = seal(&mk, &a, b"secret value").unwrap();
        for i in 0..rec.wrapped_dek.len() * 8 {
            let mut r = rec.clone();
            r.wrapped_dek[i / 8] ^= 1 << (i % 8);
            assert!(open(&mk, &a, &r).is_err());
        }
        for i in 0..rec.ciphertext.len() * 8 {
            let mut r = rec.clone();
            r.ciphertext[i / 8] ^= 1 << (i % 8);
            assert!(open(&mk, &a, &r).is_err());
        }
        for i in 0..NONCE_LEN * 8 {
            let mut r = rec.clone();
            r.nonce[i / 8] ^= 1 << (i % 8);
            assert!(open(&mk, &a, &r).is_err());
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Vector produced by `tests/vectors/gen_independent.py` (libsodium).
    #[test]
    fn independent_known_answer() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/independent_vectors.json"))
                .unwrap();
        let v = &all["record"];
        let h = |k: &str| hex(v[k].as_str().unwrap());
        let mk = Key32::from_slice(&h("mk")).unwrap();
        let dek = Key32::from_slice(&h("dek")).unwrap();
        let ph: [u8; 32] = h("policy_hash").try_into().unwrap();
        let a = RecordAad {
            format_version: u16::try_from(v["format_version"].as_u64().unwrap()).unwrap(),
            name: v["name"].as_str().unwrap(),
            version: v["version"].as_u64().unwrap(),
            policy_hash: &ph,
        };
        let nonce: [u8; NONCE_LEN] = h("nonce").try_into().unwrap();
        let wrap_nonce: [u8; NONCE_LEN] = h("wrap_nonce").try_into().unwrap();
        let rec = seal_with(&mk, &a, &h("plaintext"), &dek, &nonce, &wrap_nonce).unwrap();
        assert_eq!(rec.wrapped_dek, h("wrapped_dek"));
        assert_eq!(rec.ciphertext, h("ciphertext"));
        assert_eq!(
            open(&mk, &a, &rec).unwrap().as_slice(),
            h("plaintext").as_slice()
        );
    }

    #[test]
    fn size_limits() {
        let mk = Key32::generate().unwrap();
        let a = aad("a", 1);
        assert_eq!(seal(&mk, &a, b"").unwrap_err(), Error::InvalidInput);
        assert_eq!(
            seal(&mk, &a, &vec![0u8; MAX_SECRET_LEN + 1]).unwrap_err(),
            Error::InvalidInput
        );
        seal(&mk, &a, &vec![1u8; MAX_SECRET_LEN]).unwrap();
        assert_eq!(
            seal(&mk, &aad("", 1), b"s").unwrap_err(),
            Error::InvalidInput
        );
    }
}
