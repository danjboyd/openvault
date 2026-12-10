//! The admin allowlist, `sys/admins` (docs/m3-plan.md step 8, DECISIONS
//! N24). Each entry is an admin's name and certificate; the keeper accepts
//! an admin request or signature only from a listed certificate, so
//! removing an admin takes effect at once. The list is written at
//! `vaultd init` and changed only by two-person operations
//! ([`crate::ops`]).
//!
//! A vault initialised before the list existed has none, and accepts any
//! admin certificate from its CA; it can't add or remove admins.

use crate::service::{ServiceError, Vault};
use crate::storage::Storage;
use crate::store::StoreError;
use crypto::hash::sha256;
use proto::codec::{put_blob, put_count, put_string};
use proto::vault::{AdminEntry, MAX_ADMIN_CERT};
use proto::{Reader, SecretName};

/// The allowlist record.
pub const ADMINS_NAME: &str = "sys/admins";
/// Fewest admins a removal may leave: two-person operations, including
/// adding an admin, need two.
pub const MIN_ADMINS: usize = 2;
const RECORD_VERSION: u8 = 1;

fn record() -> Result<SecretName, ServiceError> {
    SecretName::new(ADMINS_NAME).map_err(|_| ServiceError::Policy)
}

/// A certificate's fingerprint as listed: SHA-256 of its DER.
#[must_use]
pub fn fingerprint(cert_der: &[u8]) -> [u8; 32] {
    sha256(cert_der)
}

fn encode(entries: &[AdminEntry]) -> Result<Vec<u8>, ServiceError> {
    let mut out = vec![RECORD_VERSION];
    let bad = |_| ServiceError::Policy;
    put_count(&mut out, entries.len()).map_err(bad)?;
    for e in entries {
        put_string(&mut out, &e.name).map_err(bad)?;
        put_blob(&mut out, &e.cert_der, MAX_ADMIN_CERT).map_err(bad)?;
    }
    Ok(out)
}

fn decode(b: &[u8]) -> Result<Vec<AdminEntry>, ServiceError> {
    let bad = |_| ServiceError::Store(StoreError::Corrupt);
    let mut r = Reader::new(b);
    if r.u8().map_err(bad)? != RECORD_VERSION {
        return Err(ServiceError::Store(StoreError::Corrupt));
    }
    let n = r.count().map_err(bad)?;
    let mut out = Vec::new();
    for _ in 0..n {
        let name = r.string().map_err(bad)?;
        let cert_der = r.blob(MAX_ADMIN_CERT).map_err(bad)?.to_vec();
        out.push(AdminEntry {
            name,
            fingerprint: fingerprint(&cert_der),
            cert_der,
        });
    }
    r.finish().map_err(bad)?;
    Ok(out)
}

/// The list, or `None` for a vault initialised before it existed.
///
/// # Errors
/// Vault errors; a corrupt record.
pub fn load<S: Storage>(v: &mut Vault<S>) -> Result<Option<Vec<AdminEntry>>, ServiceError> {
    match v.get(&record()?, None) {
        Ok(s) => decode(s.value.as_slice()).map(Some),
        Err(ServiceError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether the certificate with `fp` may act as an admin.
///
/// # Errors
/// Vault errors.
pub fn listed<S: Storage>(v: &mut Vault<S>, fp: &[u8; 32]) -> Result<bool, ServiceError> {
    Ok(load(v)?.is_none_or(|l| l.iter().any(|e| e.fingerprint == *fp)))
}

/// The list as it must exist for a change: [`ServiceError::Policy`] for a
/// vault without one.
fn existing<S: Storage>(v: &mut Vault<S>) -> Result<Vec<AdminEntry>, ServiceError> {
    load(v)?.ok_or(ServiceError::Policy)
}

fn names(l: &[AdminEntry]) -> std::collections::BTreeSet<&str> {
    l.iter().map(|e| e.name.as_str()).collect()
}

/// The listed key IDs ([`crate::adminsig::cert_key`]): one key may not
/// stand behind two names, or "a second admin" would be one person.
fn keys(l: &[AdminEntry]) -> Result<std::collections::BTreeSet<[u8; 32]>, ServiceError> {
    l.iter()
        .map(|e| crate::adminsig::cert_key(&e.cert_der).ok_or(ServiceError::Policy))
        .collect()
}

/// Write the first list (`vaultd init`). Names and keys must be distinct.
///
/// # Errors
/// [`ServiceError::Policy`] for a duplicate name or key, or an existing list;
/// vault errors.
pub fn create<S: Storage>(
    v: &mut Vault<S>,
    certs: &[(String, Vec<u8>)],
    now: u64,
) -> Result<(), ServiceError> {
    if load(v)?.is_some() {
        return Err(ServiceError::Policy);
    }
    let entries: Vec<AdminEntry> = certs
        .iter()
        .map(|(name, cert)| AdminEntry {
            name: name.clone(),
            fingerprint: fingerprint(cert),
            cert_der: cert.clone(),
        })
        .collect();
    if names(&entries).len() != entries.len() || keys(&entries)?.len() != entries.len() {
        return Err(ServiceError::Policy);
    }
    v.put(&record()?, &encode(&entries)?, [0; 32], now)
        .map(drop)
}

/// Check that `name` could be added: a list exists, the name is a valid
/// admin name and not listed, and `spki` is a P-256 key no listed admin
/// has.
///
/// # Errors
/// [`ServiceError::Policy`]; vault errors.
pub fn check_add<S: Storage>(
    v: &mut Vault<S>,
    name: &str,
    spki: &[u8],
) -> Result<(), ServiceError> {
    let l = existing(v)?;
    if names(&l).contains(name)
        || crate::pki::check_admin(name, spki).is_err()
        || keys(&l)?.contains(&sha256(spki))
    {
        return Err(ServiceError::Policy);
    }
    Ok(())
}

/// Issue `name` a certificate for `spki` and list it.
///
/// # Errors
/// As [`check_add`]; vault errors.
pub fn add<S: Storage>(
    v: &mut Vault<S>,
    name: &str,
    spki: &[u8],
    now: u64,
) -> Result<(), ServiceError> {
    check_add(v, name, spki)?;
    let mut l = existing(v)?;
    let cert_der = v.issue_admin(name, spki, now)?;
    l.push(AdminEntry {
        name: name.to_owned(),
        fingerprint: fingerprint(&cert_der),
        cert_der,
    });
    v.put(&record()?, &encode(&l)?, [0; 32], now).map(drop)
}

/// Check that `name` could be removed: it is listed, and at least
/// [`MIN_ADMINS`] other names would remain.
///
/// # Errors
/// [`ServiceError::NotFound`] for an unlisted name;
/// [`ServiceError::Policy`] for too few left or no list; vault errors.
pub fn check_remove<S: Storage>(v: &mut Vault<S>, name: &str) -> Result<(), ServiceError> {
    let l = existing(v)?;
    let all = names(&l);
    if !all.contains(name) {
        return Err(ServiceError::NotFound);
    }
    if all.len().saturating_sub(1) < MIN_ADMINS {
        return Err(ServiceError::Policy);
    }
    Ok(())
}

/// Remove every certificate listed under `name`.
///
/// # Errors
/// As [`check_remove`]; vault errors.
pub fn remove<S: Storage>(v: &mut Vault<S>, name: &str, now: u64) -> Result<(), ServiceError> {
    check_remove(v, name)?;
    let mut l = existing(v)?;
    l.retain(|e| e.name != name);
    v.put(&record()?, &encode(&l)?, [0; 32], now).map(drop)
}

/// See `crate::fuzzing::admins_record`.
#[doc(hidden)]
#[must_use]
pub fn fuzz_round_trip(data: &[u8]) -> bool {
    decode(data).map_or(true, |l| encode(&l).ok().as_deref() == Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_round_trips_and_rejects_junk() {
        let l = vec![
            AdminEntry {
                name: "alice".into(),
                fingerprint: fingerprint(b"cert-a"),
                cert_der: b"cert-a".to_vec(),
            },
            AdminEntry {
                name: "bob".into(),
                fingerprint: fingerprint(b"cert-b"),
                cert_der: b"cert-b".to_vec(),
            },
        ];
        let b = encode(&l).unwrap();
        assert_eq!(decode(&b).unwrap(), l);
        assert!(decode(b.get(..b.len() - 1).unwrap()).is_err());
        let mut v2 = b.clone();
        v2[0] = 9;
        assert!(decode(&v2).is_err());
        let mut extra = b;
        extra.push(0);
        assert!(decode(&extra).is_err());
    }
}
