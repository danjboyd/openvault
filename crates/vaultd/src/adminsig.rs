//! Admin signatures the keeper checks itself (DECISIONS N13).
//!
//! The frontend faces the network and only says which principal a request
//! came from; a compromised frontend could claim to be an admin. Operations
//! that could lead to releasing a secret to a key the attacker holds
//! therefore carry the admin's own signature, which the keeper verifies
//! against an admin certificate chained to the CA whose private key it
//! holds:
//!
//! - approving an enrollment signs the enrollment ID and the fingerprint of
//!   the exact host key being approved;
//! - pushing a policy signs its hash and an issue time that must increase,
//!   so an older signed policy can't be replayed.
//!
//! Interim: the signing key is the admin's software P-256 key (the same key
//! as their TLS client certificate, under a distinct domain-separated
//! label). The YubiKey PIV back end changes only where the key lives.

use crate::tls::admin_name;
use core::fmt::Write as _;
use crypto::hash::sha512_256;
use crypto::ident::{self, IdentityKey};
use proto::vault::AdminAuth;
use rustls::pki_types::{CertificateDer, UnixTime};

/// Label for approving an enrollment.
pub const APPROVE_LABEL: &str = "admin-approve";
/// Label for pushing a policy.
pub const POLICY_LABEL: &str = "admin-policy";
/// Label for pushing the trusted EK CA bundle.
pub const EKCA_LABEL: &str = "admin-ekca";

/// Fingerprint of a host identity key (shown to the host operator and the
/// approving admin).
#[must_use]
pub fn key_fingerprint(identity: &[u8]) -> [u8; 32] {
    sha512_256(&[b"openvault/host-key/v1", identity])
}

/// The short form people compare: the first 16 bytes in hex, in groups.
#[must_use]
pub fn short_fingerprint(fp: &[u8; 32]) -> String {
    let mut s = String::with_capacity(39);
    for (i, b) in fp.iter().take(16).enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// What an approval signs: the enrollment, the host key, and the hostname
/// and tier ceiling the admin meant, so a frontend that rewrote the
/// unsigned `ENROLL_BEGIN` can't get a key approved under another name.
#[must_use]
pub fn approve_message(
    id: &[u8; 16],
    fingerprint: &[u8; 32],
    hostname: &str,
    max_tier: proto::vault::Tier,
    review: &[u8; 32],
) -> Vec<u8> {
    let mut m = id.to_vec();
    m.extend_from_slice(fingerprint);
    m.push(max_tier.code());
    // Length-prefixed: hostnames are bounded far below 2^16 by the protocol.
    m.extend_from_slice(
        &u16::try_from(hostname.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    m.extend_from_slice(hostname.as_bytes());
    // The record under review, so an approval can't be replayed to lift a
    // later suspension (docs/m3-plan.md, "Renewal").
    m.extend_from_slice(review);
    m
}

/// What an EK CA bundle push signs.
#[must_use]
pub fn ekca_message(issued_at: u64, bundle: &[u8]) -> Vec<u8> {
    let mut m = issued_at.to_be_bytes().to_vec();
    m.extend_from_slice(&sha512_256(&[b"openvault/ekca/v1", bundle]));
    m
}

/// What a policy push signs.
#[must_use]
pub fn policy_message(issued_at: u64, policy: &[u8]) -> Vec<u8> {
    let mut m = issued_at.to_be_bytes().to_vec();
    m.extend_from_slice(&sha512_256(&[b"openvault/policy/v1", policy]));
    m
}

/// Sign with an admin key (vaultctl, tests).
///
/// # Errors
/// [`crypto::Error`] for a bad key.
pub fn sign(
    key_pkcs8: &[u8],
    cert_der: &[u8],
    label: &str,
    msg: &[u8],
) -> Result<AdminAuth, crypto::Error> {
    let key = IdentityKey::from_pkcs8(key_pkcs8)?;
    Ok(AdminAuth {
        cert_der: cert_der.to_vec(),
        signature: key.sign(label, msg)?,
    })
}

/// Verify `auth` over `label`/`msg`: the certificate chains to `ca_der`, is
/// valid at `now`, is an admin client certificate, and its key made the
/// signature. Returns the admin's name.
///
/// `ca_der` must come from a source the caller trusts (the keeper checks
/// it against the CA private key it holds; see `Vault::verify_admin`).
#[must_use]
pub fn verify(
    ca_der: &[u8],
    auth: &AdminAuth,
    label: &str,
    msg: &[u8],
    now: u64,
) -> Option<String> {
    let ca = CertificateDer::from(ca_der);
    let anchor = webpki::anchor_from_trusted_cert(&ca).ok()?;
    let der = CertificateDer::from(auth.cert_der.as_slice());
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    cert.verify_for_usage(
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
        &[anchor],
        &[],
        UnixTime::since_unix_epoch(core::time::Duration::from_secs(now)),
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .ok()?;
    let name = admin_name(&auth.cert_der)?;
    let input = ident::signing_input(label, msg).ok()?;
    cert.verify_signature(
        webpki::aws_lc_rs::ECDSA_P256_SHA256,
        &input,
        &auth.signature,
    )
    .ok()?;
    Some(name)
}

/// An admin's key identity: SHA-256 of the SPKI in their certificate. The
/// same key under two names, or in two certificates, has one key ID.
#[must_use]
pub fn cert_key(cert_der: &[u8]) -> Option<[u8; 32]> {
    let der = CertificateDer::from(cert_der);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    Some(crypto::hash::sha256(
        cert.subject_public_key_info().as_ref(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{Ca, generate_admin_key};

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn signatures_bind_cert_label_and_message() {
        let ca = Ca::generate(NOW).unwrap();
        let (key, spki) = generate_admin_key().unwrap();
        let cert = ca.issue_admin("alice", &spki, NOW).unwrap();
        let msg = approve_message(&[1; 16], &[2; 32], "h", proto::vault::Tier::T3, &[0; 32]);
        let auth = sign(&key, &cert, APPROVE_LABEL, &msg).unwrap();
        assert_eq!(
            verify(ca.cert_der(), &auth, APPROVE_LABEL, &msg, NOW).as_deref(),
            Some("alice")
        );
        // Another label, message, CA or time fails.
        assert!(verify(ca.cert_der(), &auth, POLICY_LABEL, &msg, NOW).is_none());
        assert!(
            verify(
                ca.cert_der(),
                &auth,
                APPROVE_LABEL,
                &approve_message(&[1; 16], &[3; 32], "h", proto::vault::Tier::T3, &[0; 32]),
                NOW
            )
            .is_none()
        );
        let other = Ca::generate(NOW).unwrap();
        assert!(verify(other.cert_der(), &auth, APPROVE_LABEL, &msg, NOW).is_none());
        assert!(
            verify(
                ca.cert_der(),
                &auth,
                APPROVE_LABEL,
                &msg,
                NOW + 10 * 365 * 86400
            )
            .is_none()
        );
        // A certificate from another CA, signed by its own key, fails.
        let (k2, s2) = generate_admin_key().unwrap();
        let c2 = other.issue_admin("mallory", &s2, NOW).unwrap();
        let forged = sign(&k2, &c2, APPROVE_LABEL, &msg).unwrap();
        assert!(verify(ca.cert_der(), &forged, APPROVE_LABEL, &msg, NOW).is_none());
        // A non-admin certificate from the right CA fails.
        let ident = IdentityKey::generate().unwrap();
        let agent = ca.issue_agent(&[9; 16], &ident.public_key(), NOW).unwrap();
        let a = AdminAuth {
            cert_der: agent,
            signature: ident.sign(APPROVE_LABEL, &msg).unwrap(),
        };
        assert!(verify(ca.cert_der(), &a, APPROVE_LABEL, &msg, NOW).is_none());
        assert_eq!(short_fingerprint(&[0xab; 32]).len(), 35);
    }
}
