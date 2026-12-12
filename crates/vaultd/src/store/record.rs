//! One stored record (docs/m1-plan.md § Storage format).
//!
//! Layout, big-endian:
//!
//! `format u16 | name_len u8 | name | version u64 | policy_hash [32] |
//!  created_at u64 | kind u8 | wrapped_dek_len u16 | wrapped_dek |
//!  nonce [24] | ciphertext_len u32 | ciphertext | record_mac [32]`
//!
//! `record_mac = SHA-512/256("openvault/record/v1" || every preceding byte)`.
//! It is an unkeyed corruption check the store can run while sealed;
//! authenticity comes from the keeper-signed Merkle root over records.

use super::StoreError;
use super::codec::Cur;
use core::fmt;
use crypto::aead::{NONCE_LEN, TAG_LEN};
use crypto::hash::{self, Hash};
use crypto::record::{MAX_SECRET_LEN, RecordAad, SealedRecord, WRAPPED_DEK_LEN};
use proto::SecretName;

/// Record format of a vault without an HSM (`crypto::record`, format 1).
pub const RECORD_FORMAT: u16 = 1;
/// Record format of a vault with an HSM: the DEK in the YubiHSM's wrap
/// format (format 2, DECISIONS N58). Tombstones carry no DEK and are
/// always format 1.
pub const RECORD_FORMAT_HSM: u16 = crypto::record::FORMAT_HSM;

// A record and a root fit a replication message (M6 piece 3).
const _: () = assert!(MAX_RECORD_LEN <= proto::vault::MAX_REPL_RECORD);
const _: () = assert!(crate::root::ENCODED_LEN <= proto::vault::MAX_REPL_ROOT);
/// Largest ciphertext a value record may carry (64 KiB secret + tag).
pub const MAX_CIPHERTEXT_LEN: usize = MAX_SECRET_LEN + TAG_LEN;
/// Largest encoded record.
pub const MAX_RECORD_LEN: usize =
    2 + 1 + 255 + 8 + 32 + 8 + 1 + 2 + WRAPPED_DEK_LEN + NONCE_LEN + 4 + MAX_CIPHERTEXT_LEN + 32;

const MAC_DOMAIN: &[u8] = b"openvault/record/v1";
const MAC_LEN: usize = 32;

/// What a record stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A secret version.
    Value,
    /// Deletion marker; older versions stay on disk.
    Tombstone,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::Value => 1,
            Self::Tombstone => 2,
        }
    }

    fn from_code(c: u8) -> Result<Self, StoreError> {
        match c {
            1 => Ok(Self::Value),
            2 => Ok(Self::Tombstone),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// A validated record. Fields are private so the MAC always matches them.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    format: u16,
    name: SecretName,
    version: u64,
    policy_hash: Hash,
    created_at: u64,
    kind: Kind,
    wrapped_dek: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
    mac: Hash,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("name", &self.name.as_str())
            .field("version", &self.version)
            .field("kind", &self.kind)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// The format a value record with this wrapped DEK is in.
fn value_format(wrapped_dek: &[u8], ciphertext: &[u8]) -> Result<u16, StoreError> {
    let ct_ok = ciphertext.len() > TAG_LEN && ciphertext.len() <= MAX_CIPHERTEXT_LEN;
    match wrapped_dek.len() {
        _ if !ct_ok => Err(StoreError::Invalid),
        WRAPPED_DEK_LEN => Ok(RECORD_FORMAT),
        crypto::record::WRAPPED_DEK_HSM_LEN => Ok(RECORD_FORMAT_HSM),
        _ => Err(StoreError::Invalid),
    }
}

impl Record {
    /// A value record from the keeper's sealed output.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] if the sealed parts have impossible lengths.
    pub fn value(
        name: &SecretName,
        version: u64,
        policy_hash: Hash,
        created_at: u64,
        sealed: &SealedRecord,
    ) -> Result<Self, StoreError> {
        let format = value_format(&sealed.wrapped_dek, &sealed.ciphertext)?;
        Ok(Self::build(
            format,
            name.clone(),
            version,
            policy_hash,
            created_at,
            Kind::Value,
            sealed.wrapped_dek.clone(),
            sealed.nonce,
            sealed.ciphertext.clone(),
        ))
    }

    /// A tombstone for `name` at `version`.
    #[must_use]
    pub fn tombstone(name: &SecretName, version: u64, policy_hash: Hash, created_at: u64) -> Self {
        Self::build(
            RECORD_FORMAT,
            name.clone(),
            version,
            policy_hash,
            created_at,
            Kind::Tombstone,
            Vec::new(),
            [0u8; NONCE_LEN],
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        format: u16,
        name: SecretName,
        version: u64,
        policy_hash: Hash,
        created_at: u64,
        kind: Kind,
        wrapped_dek: Vec<u8>,
        nonce: [u8; NONCE_LEN],
        ciphertext: Vec<u8>,
    ) -> Self {
        let mut r = Self {
            format,
            name,
            version,
            policy_hash,
            created_at,
            kind,
            wrapped_dek,
            nonce,
            ciphertext,
            mac: [0u8; MAC_LEN],
        };
        r.mac = hash::sha512_256(&[MAC_DOMAIN, &r.encode_body()]);
        r
    }

    /// Storage format: [`RECORD_FORMAT`] or [`RECORD_FORMAT_HSM`].
    #[must_use]
    pub fn format(&self) -> u16 {
        self.format
    }

    /// Secret name.
    #[must_use]
    pub fn name(&self) -> &SecretName {
        &self.name
    }

    /// Secret version.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Policy hash in force when written.
    #[must_use]
    pub fn policy_hash(&self) -> &Hash {
        &self.policy_hash
    }

    /// Unix seconds when written.
    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Value or tombstone.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The record MAC.
    #[must_use]
    pub fn mac(&self) -> &Hash {
        &self.mac
    }

    /// The AAD the ciphertext is bound to.
    #[must_use]
    pub fn aad(&self) -> RecordAad<'_> {
        RecordAad {
            format_version: self.format,
            name: self.name.as_str(),
            version: self.version,
            policy_hash: &self.policy_hash,
        }
    }

    /// The sealed parts, for the keeper to open; `None` for tombstones.
    #[must_use]
    pub fn sealed(&self) -> Option<SealedRecord> {
        match self.kind {
            Kind::Tombstone => None,
            Kind::Value => Some(SealedRecord {
                wrapped_dek: self.wrapped_dek.clone(),
                nonce: self.nonce,
                ciphertext: self.ciphertext.clone(),
            }),
        }
    }

    fn encode_body(&self) -> Vec<u8> {
        let name = self.name.as_str().as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&self.format.to_be_bytes());
        // SecretName guarantees 1..=255 bytes.
        out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(name);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.policy_hash);
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.push(self.kind.code());
        // Lengths are bounded by construction (72 and 64 KiB + 16).
        out.extend_from_slice(
            &u16::try_from(self.wrapped_dek.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.wrapped_dek);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(
            &u32::try_from(self.ciphertext.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Encode with the MAC appended.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        out.extend_from_slice(&self.mac);
        out
    }

    /// Decode and verify one record.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] for any malformed input, unknown format or
    /// kind, impossible lengths, invalid name, trailing bytes, or MAC
    /// mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() > MAX_RECORD_LEN || bytes.len() < MAC_LEN {
            return Err(StoreError::Corrupt);
        }
        let (body, mac) = bytes.split_at(bytes.len().saturating_sub(MAC_LEN));
        let rec = Self::decode_body(body)?;
        if !crypto::ct_eq(&rec.mac, mac) {
            return Err(StoreError::Corrupt);
        }
        Ok(rec)
    }

    fn decode_body(body: &[u8]) -> Result<Self, StoreError> {
        let mut c = Cur::new(body);
        let format = c.u16()?;
        let name_len = usize::from(c.u8()?);
        let name = core::str::from_utf8(c.take(name_len)?).map_err(|_| StoreError::Corrupt)?;
        let name = SecretName::new(name).map_err(|_| StoreError::Corrupt)?;
        let version = c.u64()?;
        let policy_hash = c.array::<32>()?;
        let created_at = c.u64()?;
        let kind = Kind::from_code(c.u8()?)?;
        let wd_len = usize::from(c.u16()?);
        let wrapped_dek = c.take(wd_len)?.to_vec();
        let nonce = c.array::<NONCE_LEN>()?;
        let ct_len = usize::try_from(c.u32()?).map_err(|_| StoreError::Corrupt)?;
        let ciphertext = c.take(ct_len)?.to_vec();
        c.finish()?;
        match kind {
            Kind::Value => {
                if value_format(&wrapped_dek, &ciphertext).map_err(|_| StoreError::Corrupt)?
                    != format
                {
                    return Err(StoreError::Corrupt);
                }
            }
            Kind::Tombstone => {
                if format != RECORD_FORMAT
                    || !wrapped_dek.is_empty()
                    || !ciphertext.is_empty()
                    || nonce != [0u8; NONCE_LEN]
                {
                    return Err(StoreError::Corrupt);
                }
            }
        }
        Ok(Self::build(
            format,
            name,
            version,
            policy_hash,
            created_at,
            kind,
            wrapped_dek,
            nonce,
            ciphertext,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::keys::Key32;
    use proptest::prelude::*;

    fn name(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    pub(crate) fn sample(n: &str, version: u64) -> Record {
        let mk = Key32::from_slice(&[1u8; 32]).unwrap();
        let ph = [2u8; 32];
        let aad = RecordAad {
            format_version: RECORD_FORMAT,
            name: n,
            version,
            policy_hash: &ph,
        };
        let sealed = crypto::record::seal(&mk, &aad, b"value").unwrap();
        Record::value(&name(n), version, ph, 1_800_000_000, &sealed).unwrap()
    }

    #[test]
    fn round_trip_and_keeper_can_open() {
        let r = sample("db/prod/password", 3);
        let d = Record::decode(&r.encode()).unwrap();
        assert_eq!(d, r);
        let mk = Key32::from_slice(&[1u8; 32]).unwrap();
        let pt = crypto::record::open(&mk, &d.aad(), &d.sealed().unwrap()).unwrap();
        assert_eq!(pt.as_slice(), b"value");
    }

    #[test]
    fn tombstone_round_trip() {
        let t = Record::tombstone(&name("a"), 2, [0u8; 32], 5);
        let d = Record::decode(&t.encode()).unwrap();
        assert_eq!(d.kind(), Kind::Tombstone);
        assert!(d.sealed().is_none());
    }

    #[test]
    fn every_byte_flip_is_rejected() {
        let enc = sample("a/b", 1).encode();
        for i in 0..enc.len() {
            let mut e = enc.clone();
            e[i] ^= 0x01;
            assert!(Record::decode(&e).is_err(), "byte {i}");
        }
    }

    #[test]
    fn trailing_and_truncated_rejected() {
        let enc = sample("a", 1).encode();
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(Record::decode(&long).unwrap_err(), StoreError::Corrupt);
        for n in 0..enc.len() {
            assert!(Record::decode(&enc[..n]).is_err());
        }
    }

    #[test]
    fn invalid_value_parts_refused() {
        let sealed = SealedRecord {
            wrapped_dek: vec![0u8; 10],
            nonce: [0u8; NONCE_LEN],
            ciphertext: vec![0u8; 20],
        };
        assert_eq!(
            Record::value(&name("a"), 1, [0u8; 32], 0, &sealed).unwrap_err(),
            StoreError::Invalid
        );
    }

    #[test]
    fn debug_hides_ciphertext() {
        let s = format!("{:?}", sample("a", 1));
        assert!(s.contains("ciphertext_len"));
        assert!(!s.contains("wrapped_dek"));
    }

    proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = Record::decode(&bytes);
        }

        #[test]
        fn round_trip_any_fields(
            n in "[a-z0-9][a-z0-9._/-]{0,40}",
            version in any::<u64>(),
            created in any::<u64>(),
            ph in any::<[u8; 32]>(),
            tomb in any::<bool>(),
        ) {
            let r = if tomb {
                Record::tombstone(&name(&n), version, ph, created)
            } else {
                let sealed = SealedRecord {
                    wrapped_dek: vec![7u8; WRAPPED_DEK_LEN],
                    nonce: [3u8; NONCE_LEN],
                    ciphertext: vec![9u8; 40],
                };
                Record::value(&name(&n), version, ph, created, &sealed).unwrap()
            };
            prop_assert_eq!(Record::decode(&r.encode()).unwrap(), r);
        }
    }
}
