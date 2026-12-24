//! Prototype (feature `hybrid-admin`, off by default; docs/hybrid-admin-signature.md):
//! an admin signature in two halves, and both must verify.
//!
//! - The classical half is today's: the admin's P-256 key (meant for a
//!   YubiKey's PIV slot 9c, N27) signs through [`adminsig::sign`], and the
//!   certificate chains to the vault's CA.
//! - The post-quantum half is a [`DualSigningKey`] (Ed25519 and ML-DSA-65,
//!   the same construction as the root and the audit log), held in software
//!   by the admin. Its public key is bound to the admin's name in the admins
//!   record, which the vault's dual root key signs. It is not in the X.509
//!   certificate, whose CA signature is P-256.
//!
//! What each half stops:
//! - A quantum attacker who can forge P-256 (both the admin's key and the CA
//!   that issues certificates) still can't make the ML-DSA half.
//! - A thief of the admin's laptop file still can't make the P-256 half,
//!   which never leaves the hardware key.
//!
//! The post-quantum half signs the classical certificate's key ID along with
//! the message, under its own label. A post-quantum signature therefore
//! can't be paired with another admin's certificate, and neither half can be
//! reused for another purpose.

use crate::adminsig;
use crypto::sign::{DualPublicKey, DualSignature, DualSigningKey};
use proto::vault::AdminAuth;

/// Prefix of the post-quantum half's label: `admin-pq/` + the operation's label.
pub const PQ_LABEL_PREFIX: &str = "admin-pq/";

/// Both halves of one admin signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridAuth {
    /// Certificate and P-256 signature, exactly as today.
    pub classical: AdminAuth,
    /// Ed25519 and ML-DSA-65 over the certificate's key ID and the message.
    pub pq: DualSignature,
}

fn pq_label(label: &str) -> String {
    let mut s = String::with_capacity(PQ_LABEL_PREFIX.len().saturating_add(label.len()));
    s.push_str(PQ_LABEL_PREFIX);
    s.push_str(label);
    s
}

fn pq_message(cert_der: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let key = adminsig::cert_key(cert_der)?;
    let mut m = Vec::with_capacity(msg.len().saturating_add(32));
    m.extend_from_slice(&key);
    m.extend_from_slice(msg);
    Some(m)
}

/// Sign `label`/`msg` with both halves.
///
/// # Errors
/// What either key's signing returns; [`crypto::Error::InvalidInput`] for a
/// certificate with no readable key.
pub fn sign(
    p256_pkcs8: &[u8],
    cert_der: &[u8],
    pq_key: &DualSigningKey,
    label: &str,
    msg: &[u8],
) -> Result<HybridAuth, crypto::Error> {
    let classical = adminsig::sign(p256_pkcs8, cert_der, label, msg)?;
    let m = pq_message(cert_der, msg).ok_or(crypto::Error::InvalidInput)?;
    let pq = pq_key.sign(&pq_label(label), &m)?;
    Ok(HybridAuth { classical, pq })
}

/// Verify both halves. `pq_keys` is the admins record's binding of admin
/// name to post-quantum public key (from the root-signed record, never from
/// the request). Returns the admin's name only if the certificate chains,
/// the P-256 signature verifies, the name has a post-quantum key, and that
/// key's dual signature verifies over this certificate's key ID and message.
#[must_use]
pub fn verify<'a>(
    ca_der: &[u8],
    pq_keys: impl Fn(&str) -> Option<&'a DualPublicKey>,
    auth: &HybridAuth,
    label: &str,
    msg: &[u8],
    now: u64,
) -> Option<String> {
    let name = adminsig::verify(ca_der, &auth.classical, label, msg, now)?;
    let pk = pq_keys(&name)?;
    let m = pq_message(&auth.classical.cert_der, msg)?;
    crypto::sign::verify(pk, &pq_label(label), &m, &auth.pq).ok()?;
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{Ca, generate_admin_key};

    const NOW: u64 = 1_800_000_000;
    const L: &str = adminsig::POLICY_LABEL;

    struct Admin {
        key: Vec<u8>,
        cert: Vec<u8>,
        pq: DualSigningKey,
    }

    fn admin(ca: &Ca, name: &str) -> Admin {
        let (key, spki) = generate_admin_key().unwrap();
        let cert = ca.issue_admin(name, &spki, NOW).unwrap();
        Admin {
            key: key.to_vec(),
            cert,
            pq: DualSigningKey::generate().unwrap(),
        }
    }

    #[test]
    fn both_halves_must_verify() {
        let ca = Ca::generate(NOW).unwrap();
        let alice = admin(&ca, "alice");
        let bob = admin(&ca, "bob");
        let keys = |n: &str| match n {
            "alice" => Some(alice.pq.public()),
            "bob" => Some(bob.pq.public()),
            _ => None,
        };
        let msg = b"policy hash and issue time";
        let a = sign(&alice.key, &alice.cert, &alice.pq, L, msg).unwrap();
        assert_eq!(
            verify(ca.cert_der(), keys, &a, L, msg, NOW).as_deref(),
            Some("alice")
        );

        // Another message or another purpose: refused.
        assert!(verify(ca.cert_der(), keys, &a, L, b"other", NOW).is_none());
        assert!(verify(ca.cert_der(), keys, &a, adminsig::APPROVE_LABEL, msg, NOW).is_none());

        // The post-quantum half made with the wrong admin's key: refused.
        let mut wrong = a.clone();
        wrong.pq = sign(&alice.key, &alice.cert, &bob.pq, L, msg).unwrap().pq;
        assert!(verify(ca.cert_der(), keys, &wrong, L, msg, NOW).is_none());

        // Bob's post-quantum half paired with Alice's certificate (or the
        // reverse): refused, the key ID is signed.
        let b = sign(&bob.key, &bob.cert, &bob.pq, L, msg).unwrap();
        let mixed = HybridAuth {
            classical: a.classical.clone(),
            pq: b.pq.clone(),
        };
        assert!(verify(ca.cert_der(), keys, &mixed, L, msg, NOW).is_none());

        // A good post-quantum half with a broken P-256 signature: refused.
        let mut broken = a.clone();
        if let Some(x) = broken.classical.signature.last_mut() {
            *x ^= 1;
        }
        assert!(verify(ca.cert_der(), keys, &broken, L, msg, NOW).is_none());

        // An admin with no post-quantum key in the record: refused.
        let none = |_: &str| None;
        assert!(verify(ca.cert_der(), none, &a, L, msg, NOW).is_none());

        // Either half of the dual signature damaged: refused.
        let mut ed = a.clone();
        ed.pq.ed25519[0] ^= 1;
        assert!(verify(ca.cert_der(), keys, &ed, L, msg, NOW).is_none());
        let mut ml = a;
        if let Some(x) = ml.pq.mldsa65.first_mut() {
            *x ^= 1;
        }
        assert!(verify(ca.cert_der(), keys, &ml, L, msg, NOW).is_none());
    }

    #[test]
    fn a_certificate_from_another_ca_is_refused_even_with_a_good_pq_half() {
        let ca = Ca::generate(NOW).unwrap();
        let rogue = Ca::generate(NOW).unwrap();
        let alice = admin(&ca, "alice");
        // Stands in for a forged certificate: right name, wrong issuer.
        let (key, spki) = generate_admin_key().unwrap();
        let forged = rogue.issue_admin("alice", &spki, NOW).unwrap();
        let keys = |n: &str| (n == "alice").then(|| alice.pq.public());
        let a = sign(&key, &forged, &alice.pq, L, b"m").unwrap();
        assert!(verify(ca.cert_der(), keys, &a, L, b"m", NOW).is_none());
    }
}
