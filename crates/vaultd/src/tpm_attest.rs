//! Checking TPM evidence (docs/m3-plan.md, steps 2 and 4). Pure functions
//! over bytes: no store, no keys, so the attest process can run them under
//! `pledge("stdio")` (step 3).

use crypto::tpm::{EkPublic, object_name, verify_attest};
use proto::tpm::{
    Attest, Attested, EcdsaSignature, EkKey, Public, PublicKey, TpmEnrollment, TpmEvidence,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};

/// The PCR set every quote must cover: SHA-256 PCRs 0, 2, 4, 7, 8 and 9
/// (spec § Per-platform evidence, Linux).
pub const PCRS: [u8; 6] = [0, 2, 4, 7, 8, 9];

/// [`PCRS`] as a bit mask.
#[must_use]
pub fn pcr_mask() -> u32 {
    PCRS.iter().fold(0, |m, &i| m | (1u32 << i))
}

/// Why evidence was refused. Logged, never sent to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// A structure did not parse in an accepted shape.
    Format,
    /// A key is not TPM-resident (`fixedTPM`, `fixedParent`,
    /// `sensitiveDataOrigin`), or has the wrong role.
    Key,
    /// The identity point does not match the identity public area.
    IdentityMismatch,
    /// The certification does not name the identity key, or is not bound to
    /// the nonce.
    Certify,
    /// The quote is not bound to the nonce or covers the wrong PCR set.
    Quote,
    /// An AK signature did not verify.
    Signature,
}

fn point(p: &Public) -> Result<[u8; 65], Reject> {
    let PublicKey::SigningP256 { x, y } = &p.key else {
        return Err(Reject::Key);
    };
    let mut out = [0u8; 65];
    let (head, xy) = out.split_at_mut(1);
    let (ox, oy) = xy.split_at_mut(32);
    head.copy_from_slice(&[0x04]);
    ox.copy_from_slice(x);
    oy.copy_from_slice(y);
    Ok(out)
}

fn verify_signed(ak: &[u8; 65], attest: &[u8], sig: &[u8]) -> Result<(), Reject> {
    let s = EcdsaSignature::decode(sig).map_err(|_| Reject::Format)?;
    verify_attest(ak, attest, &s.r, &s.s).map_err(|_| Reject::Signature)
}

/// A quote's PCR selection and digest, after its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quoted {
    /// PCR bit mask.
    pub mask: u32,
    /// SHA-256 over the selected PCR values.
    pub digest: [u8; 32],
}

/// Check a quote: AK-signed, bound to `nonce`, over exactly [`PCRS`].
///
/// # Errors
/// [`Reject`].
pub fn verify_quote(
    nonce: &[u8; 32],
    ak_public: &[u8],
    ev: &TpmEvidence,
) -> Result<Quoted, Reject> {
    let ak = Public::decode(ak_public).map_err(|_| Reject::Format)?;
    let ak_point = point(&ak)?;
    verify_signed(&ak_point, &ev.quote_attest, &ev.quote_sig)?;
    let a = Attest::decode(&ev.quote_attest).map_err(|_| Reject::Format)?;
    if !crypto::ct_eq(&a.extra_data, nonce) {
        return Err(Reject::Quote);
    }
    match a.attested {
        Attested::Quote { pcrs, digest } if pcrs == pcr_mask() => Ok(Quoted { mask: pcrs, digest }),
        _ => Err(Reject::Quote),
    }
}

/// What first-enrollment evidence established.
#[derive(Debug, Clone)]
pub struct Enrolled {
    /// The EK, for credential activation.
    pub ek: EkPublic,
    /// The AK's TPM name, which the credential is bound to.
    pub ak_name: [u8; 34],
    /// The quote at enrollment: the golden PCR values.
    pub golden: Quoted,
}

/// Check first-enrollment evidence: every key TPM-resident and in its role,
/// the identity point matching its public area, the AK certifying the
/// identity key, and a quote, all bound to `nonce`. The caller checks the
/// code, the identity signature and, afterwards, credential activation.
///
/// # Errors
/// [`Reject`].
pub fn verify_enrollment(
    nonce: &[u8; 32],
    identity_point: &[u8],
    t: &TpmEnrollment,
    ev: &TpmEvidence,
) -> Result<Enrolled, Reject> {
    let ek = Public::decode(&t.ek_public).map_err(|_| Reject::Format)?;
    let ak = Public::decode(&t.ak_public).map_err(|_| Reject::Format)?;
    let ident = Public::decode(&t.ident_public).map_err(|_| Reject::Format)?;
    for k in [&ek, &ak, &ident] {
        if !k.is_tpm_resident() {
            return Err(Reject::Key);
        }
    }
    let ek = match ek.key {
        PublicKey::Ek(EkKey::Rsa2048 { modulus }) => EkPublic::Rsa2048(modulus),
        PublicKey::Ek(EkKey::EccP256 { x, y }) => EkPublic::EccP256 { x, y },
        PublicKey::SigningP256 { .. } => return Err(Reject::Key),
    };
    // The AK is restricted (it signs only TPM-made structures); the identity
    // key is not.
    if ak.attributes & proto::tpm::ATTR_RESTRICTED == 0
        || ident.attributes & proto::tpm::ATTR_RESTRICTED != 0
    {
        return Err(Reject::Key);
    }
    let ak_point = point(&ak)?;
    if !crypto::ct_eq(&point(&ident)?, identity_point) {
        return Err(Reject::IdentityMismatch);
    }
    verify_signed(&ak_point, &ev.certify_attest, &ev.certify_sig)?;
    let c = Attest::decode(&ev.certify_attest).map_err(|_| Reject::Format)?;
    match &c.attested {
        Attested::Certify { name, .. }
            if crypto::ct_eq(name, &object_name(&t.ident_public))
                && crypto::ct_eq(&c.extra_data, nonce) => {}
        _ => return Err(Reject::Certify),
    }
    let golden = verify_quote(nonce, &t.ak_public, ev)?;
    Ok(Enrolled {
        ek,
        ak_name: object_name(&t.ak_public),
        golden,
    })
}

/// Whether `ek_cert` is a valid certificate for `ek_public`, chaining to one
/// of the CAs in `bundle_pem` at `now`. An empty certificate or bundle is
/// simply untrusted.
#[must_use]
pub fn ek_trusted(ek_cert: &[u8], ek_public: &[u8], bundle_pem: &[u8], now: u64) -> bool {
    if ek_cert.is_empty() || bundle_pem.is_empty() {
        return false;
    }
    let Ok(ek) = Public::decode(ek_public) else {
        return false;
    };
    let ek = match ek.key {
        PublicKey::Ek(EkKey::Rsa2048 { modulus }) => EkPublic::Rsa2048(modulus),
        PublicKey::Ek(EkKey::EccP256 { x, y }) => EkPublic::EccP256 { x, y },
        PublicKey::SigningP256 { .. } => return false,
    };
    let Ok(want) = crypto::tpm::ek_spki(&ek) else {
        return false;
    };
    let cas: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(bundle_pem)
        .filter_map(Result::ok)
        .collect();
    let anchors: Vec<_> = cas
        .iter()
        .filter_map(|c| {
            webpki::anchor_from_trusted_cert(c)
                .ok()
                .map(|a| a.to_owned())
        })
        .collect();
    let der = CertificateDer::from(ek_cert);
    let Ok(ee) = webpki::EndEntityCert::try_from(&der) else {
        return false;
    };
    if !crypto::ct_eq(ee.subject_public_key_info().as_ref(), &want) {
        return false;
    }
    // TCG EK certificates carry tcg-kp-EKCertificate (2.23.133.8.1) when
    // they have an EKU at all.
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &cas,
        UnixTime::since_unix_epoch(core::time::Duration::from_secs(now)),
        webpki::KeyUsage::required_if_present(&[0x67, 0x81, 0x05, 0x08, 0x01]),
        None,
        None,
    )
    .is_ok()
}

#[cfg(test)]
mod tests;
