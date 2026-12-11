//! The vault's internal CA (spec § Algorithms "Client identity", § Key
//! hierarchy item 4: the internal CA key and TLS server key are separate keys,
//! never derived from MK).
//!
//! All certificates use ECDSA P-256, because that is what TPMs, the Secure
//! Enclave and YubiKey PIV slots support. Certificate generation uses `rcgen`
//! on the aws-lc-rs provider.
//!
//! - CA: self-signed, path length 0, key usages keyCertSign + cRLSign.
//! - TLS server certificate: serverAuth, SANs from configuration.
//! - Admin client certificates: clientAuth, CN `admin:<name>`. In M1 the
//!   admin supplies a public key (`SPKI` DER); with YubiKeys the SPKI comes
//!   from the token's PIV slot, so nothing changes here.
//! - Agent client certificates (1 hour) arrive in M2/M3.

use core::fmt;
use crypto::rng;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber,
    SignatureAlgorithm,
};
use std::time::{Duration, SystemTime};

/// CN prefix on admin client certificates (for humans reading them).
pub const ADMIN_CN_PREFIX: &str = "admin:";
/// URI SAN prefix carrying the admin identity the server trusts.
pub const ADMIN_URI_PREFIX: &str = "urn:openvault:admin:";
/// URI SAN prefix of agent certificates.
pub const AGENT_URI_PREFIX: &str = "urn:openvault:agent:";
/// The URI SAN of the logger's client certificate, which the collector
/// requires (DECISIONS N45).
pub const LOGGER_URI: &str = "urn:openvault:logger";
/// The URI SAN of a primary's node certificate, for replicating to its
/// standby (M6 piece 3).
pub const NODE_URI: &str = "urn:openvault:node";
const CA_CN: &str = "OpenVault internal CA";
const CA_YEARS: u64 = 20;
const SERVER_DAYS: u64 = 397;
const ADMIN_DAYS: u64 = 365;
const DAY: u64 = 86_400;

/// PKI failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiError {
    /// Key generation or parsing failed.
    Key,
    /// Certificate construction or signing failed.
    Cert,
    /// An input (name, SAN, SPKI) was invalid.
    Invalid,
}

impl fmt::Display for PkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Key => "key error",
            Self::Cert => "certificate error",
            Self::Invalid => "invalid certificate request",
        })
    }
}

impl std::error::Error for PkiError {}

/// A freshly generated P-256 key and its certificate.
#[derive(Debug)]
pub struct KeyAndCert {
    /// PKCS#8 private key (store sealed; wipe after use).
    pub key_pkcs8: zeroize::Zeroizing<Vec<u8>>,
    /// DER certificate.
    pub cert_der: Vec<u8>,
}

fn serial() -> SerialNumber {
    let mut s: [u8; 16] = rng::array();
    // Positive, non-zero leading byte (RFC 5280 § 4.1.2.2).
    if let Some(first) = s.first_mut() {
        *first = (*first & 0x7f) | 0x01;
    }
    SerialNumber::from_slice(&s)
}

fn validity(params: &mut CertificateParams, now: u64, secs: u64) {
    // Back-date by an hour to tolerate small clock skew on the verifier.
    let at = |t: u64| {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(t))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    };
    let start = at(now.saturating_sub(3600));
    let end = at(now.saturating_add(secs));
    params.not_before = start.into();
    params.not_after = end.into();
}

fn new_key() -> Result<KeyPair, PkiError> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| PkiError::Key)
}

/// DER prefix of a P-256 `SubjectPublicKeyInfo` (id-ecPublicKey, prime256v1,
/// BIT STRING of 66 bytes), followed by the 65-byte uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const P256_POINT_LEN: usize = 65;

/// An admin's P-256 public key, as supplied (from a YubiKey PIV slot later).
struct P256Spki<'a> {
    point: &'a [u8],
}

impl<'a> P256Spki<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, PkiError> {
        let point = der
            .strip_prefix(&P256_SPKI_PREFIX[..])
            .ok_or(PkiError::Invalid)?;
        if point.len() != P256_POINT_LEN || point.first() != Some(&0x04) {
            return Err(PkiError::Invalid);
        }
        Ok(Self { point })
    }
}

impl PublicKeyData for P256Spki<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.point
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// Whether `name` and `spki_der` are acceptable for an admin certificate:
/// a name of 1–64 characters from `a-z 0-9 - _`, and a P-256 SPKI.
///
/// # Errors
/// [`PkiError::Invalid`].
pub fn check_admin(name: &str, spki_der: &[u8]) -> Result<(), PkiError> {
    let ok_name = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !ok_name {
        return Err(PkiError::Invalid);
    }
    P256Spki::parse(spki_der).map(drop)
}

/// The CA's name and constraints. Issued certificates take their issuer
/// name and authority key identifier from these plus the CA key, so the
/// issuer can be rebuilt from the key alone.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_CN);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// The internal CA: its key and certificate.
pub struct Ca {
    key: KeyPair,
    cert_der: Vec<u8>,
}

impl fmt::Debug for Ca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ca").finish_non_exhaustive()
    }
}

impl Ca {
    /// Generate a new CA key and self-signed certificate.
    ///
    /// # Errors
    /// [`PkiError::Key`] or [`PkiError::Cert`].
    pub fn generate(now: u64) -> Result<Self, PkiError> {
        let key = new_key()?;
        let mut params = ca_params();
        params.serial_number = Some(serial());
        validity(
            &mut params,
            now,
            CA_YEARS.saturating_mul(365).saturating_mul(DAY),
        );
        let cert = params.self_signed(&key).map_err(|_| PkiError::Cert)?;
        Ok(Self {
            key,
            cert_der: cert.der().to_vec(),
        })
    }

    /// Rebuild from the sealed key and the certificate.
    ///
    /// # Errors
    /// [`PkiError::Key`] if the key does not parse or does not match.
    pub fn from_parts(key_pkcs8: &[u8], cert_der: &[u8]) -> Result<Self, PkiError> {
        let key = KeyPair::try_from(key_pkcs8).map_err(|_| PkiError::Key)?;
        // Confirm the key belongs to the certificate before trusting either.
        let der = rustls_pki_types::CertificateDer::from(cert_der);
        let cert = webpki::EndEntityCert::try_from(&der).map_err(|_| PkiError::Key)?;
        let spki = cert.subject_public_key_info();
        if spki.as_ref() != key.subject_public_key_info().as_slice() {
            return Err(PkiError::Key);
        }
        Ok(Self {
            key,
            cert_der: cert_der.to_vec(),
        })
    }

    /// The CA private key as PKCS#8, for sealing under RK.
    #[must_use]
    pub fn key_pkcs8(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.key.serialize_der())
    }

    /// The CA certificate (DER). Agents and vaultctl pin its public key.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn issuer(&self) -> Issuer<'static, &KeyPair> {
        Issuer::new(ca_params(), &self.key)
    }

    /// Generate the TLS server key and issue its certificate.
    ///
    /// # Errors
    /// [`PkiError::Invalid`] for empty or unparsable names; key or cert errors.
    pub fn issue_server(&self, names: &[String], now: u64) -> Result<KeyAndCert, PkiError> {
        if names.is_empty() {
            return Err(PkiError::Invalid);
        }
        let key = new_key()?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            names.first().map_or("vaultd", String::as_str),
        );
        params.distinguished_name = dn;
        params.subject_alt_names = names
            .iter()
            .map(|n| match n.parse::<std::net::IpAddr>() {
                Ok(ip) => Ok(SanType::IpAddress(ip)),
                Err(_) => n
                    .clone()
                    .try_into()
                    .map(SanType::DnsName)
                    .map_err(|_| PkiError::Invalid),
            })
            .collect::<Result<_, _>>()?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(serial());
        validity(&mut params, now, SERVER_DAYS.saturating_mul(DAY));
        let cert = params
            .signed_by(&key, &self.issuer())
            .map_err(|_| PkiError::Cert)?;
        Ok(KeyAndCert {
            key_pkcs8: zeroize::Zeroizing::new(key.serialize_der()),
            cert_der: cert.der().to_vec(),
        })
    }

    /// Generate the logger's key and issue its client certificate (URI SAN
    /// [`LOGGER_URI`]), for shipping to the collector.
    ///
    /// # Errors
    /// Key or certificate errors.
    pub fn issue_logger(&self, now: u64) -> Result<KeyAndCert, PkiError> {
        self.issue_service_client("vaultd logger", LOGGER_URI, now)
    }

    /// Issue a primary's node client certificate (one URI SAN,
    /// [`NODE_URI`]), for replicating to its standby.
    ///
    /// # Errors
    /// Key or certificate errors.
    pub fn issue_node(&self, now: u64) -> Result<KeyAndCert, PkiError> {
        self.issue_service_client("vaultd node", NODE_URI, now)
    }

    fn issue_service_client(&self, cn: &str, uri: &str, now: u64) -> Result<KeyAndCert, PkiError> {
        let key = new_key()?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.subject_alt_names =
            vec![SanType::URI(uri.try_into().map_err(|_| PkiError::Invalid)?)];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(serial());
        validity(&mut params, now, SERVER_DAYS.saturating_mul(DAY));
        let cert = params
            .signed_by(&key, &self.issuer())
            .map_err(|_| PkiError::Cert)?;
        Ok(KeyAndCert {
            key_pkcs8: zeroize::Zeroizing::new(key.serialize_der()),
            cert_der: cert.der().to_vec(),
        })
    }

    /// Issue an admin client certificate for a P-256 public key (SPKI DER).
    ///
    /// # Errors
    /// [`PkiError::Invalid`] for a bad name or SPKI; [`PkiError::Cert`].
    pub fn issue_admin(&self, name: &str, spki_der: &[u8], now: u64) -> Result<Vec<u8>, PkiError> {
        check_admin(name, spki_der)?;
        let spki = P256Spki::parse(spki_der)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("{ADMIN_CN_PREFIX}{name}"));
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            format!("{ADMIN_URI_PREFIX}{name}")
                .try_into()
                .map_err(|_| PkiError::Invalid)?,
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(serial());
        validity(&mut params, now, ADMIN_DAYS.saturating_mul(DAY));
        let cert = params
            .signed_by(&spki, &self.issuer())
            .map_err(|_| PkiError::Cert)?;
        Ok(cert.der().to_vec())
    }
}

impl Ca {
    /// Issue a 1-hour agent client certificate for an enrolled host's P-256
    /// identity key (uncompressed point), URI SAN `urn:openvault:agent:<hex>`.
    ///
    /// # Errors
    /// [`PkiError::Invalid`] for a bad point; [`PkiError::Cert`].
    pub fn issue_agent(&self, id: &[u8; 16], point: &[u8], now: u64) -> Result<Vec<u8>, PkiError> {
        let mut der = P256_SPKI_PREFIX.to_vec();
        der.extend_from_slice(point);
        let spki = P256Spki::parse(&der)?;
        let hex_id = hex16(id);
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("agent:{hex_id}"));
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::URI(
            format!("{AGENT_URI_PREFIX}{hex_id}")
                .try_into()
                .map_err(|_| PkiError::Invalid)?,
        )];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(serial());
        agent_validity(&mut params, now);
        let cert = params
            .signed_by(&spki, &self.issuer())
            .map_err(|_| PkiError::Cert)?;
        Ok(cert.der().to_vec())
    }
}

/// Agent certificates live one hour (spec § Identity), with five minutes of
/// clock-skew allowance before `now`.
pub const AGENT_CERT_SECS: u64 = 3600;

fn agent_validity(params: &mut CertificateParams, now: u64) {
    let at = |t: u64| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(t));
    if let (Some(start), Some(end)) = (
        at(now.saturating_sub(300)),
        at(now.saturating_add(AGENT_CERT_SECS)),
    ) {
        params.not_before = start.into();
        params.not_after = end.into();
    }
}

/// Lowercase hex of an enrollment ID.
#[must_use]
pub fn hex16(id: &[u8; 16]) -> String {
    use core::fmt::Write;
    id.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Parse a 32-character lowercase hex enrollment ID.
#[must_use]
pub fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = s.get(i.checked_mul(2)?..i.checked_mul(2)?.checked_add(2)?)?;
        if !pair
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        *o = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Generate a P-256 key pair for an admin (M1 software key; YubiKey later).
/// Returns `(pkcs8, spki_der)`.
///
/// # Errors
/// [`PkiError::Key`].
pub fn generate_admin_key() -> Result<(zeroize::Zeroizing<Vec<u8>>, Vec<u8>), PkiError> {
    let key = new_key()?;
    Ok((
        zeroize::Zeroizing::new(key.serialize_der()),
        key.subject_public_key_info(),
    ))
}

/// The SPKI of a PKCS#8 key from [`generate_admin_key`] (tests).
#[cfg(test)]
pub(crate) fn spki_of_key(pkcs8: &[u8]) -> Option<Vec<u8>> {
    KeyPair::try_from(pkcs8)
        .ok()
        .map(|k| k.subject_public_key_info())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn ca_round_trips_and_issues() {
        let ca = Ca::generate(NOW).unwrap();
        let ca2 = Ca::from_parts(&ca.key_pkcs8(), ca.cert_der()).unwrap();
        let srv = ca2
            .issue_server(&["vault.test".into(), "127.0.0.1".into()], NOW)
            .unwrap();
        assert!(!srv.cert_der.is_empty());
        let (_k, spki) = generate_admin_key().unwrap();
        assert!(!ca2.issue_admin("alice", &spki, NOW).unwrap().is_empty());
    }

    #[test]
    fn mismatched_ca_key_refused() {
        let a = Ca::generate(NOW).unwrap();
        let b = Ca::generate(NOW).unwrap();
        assert_eq!(
            Ca::from_parts(&a.key_pkcs8(), b.cert_der()).unwrap_err(),
            PkiError::Key
        );
    }

    #[test]
    fn bad_admin_names_and_keys() {
        let ca = Ca::generate(NOW).unwrap();
        let (_k, spki) = generate_admin_key().unwrap();
        for bad in ["", "Alice", "a b", "x/y", &"a".repeat(65)] {
            assert_eq!(
                ca.issue_admin(bad, &spki, NOW).unwrap_err(),
                PkiError::Invalid
            );
        }
        assert_eq!(
            ca.issue_admin("bob", b"junk", NOW).unwrap_err(),
            PkiError::Invalid
        );
        assert_eq!(ca.issue_server(&[], NOW).unwrap_err(), PkiError::Invalid);
    }
}
