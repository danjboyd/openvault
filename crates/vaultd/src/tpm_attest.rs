//! Checking TPM evidence (docs/m3-plan.md, steps 2–4). Pure functions over
//! bytes: no store, no keys. The keeper reaches them through [`Checker`]:
//! in production [`AttestClient`], which asks the attest process (a privsep
//! child under `pledge("stdio")`, [`serve_attest`]), so TPM structures and
//! X.509 are never parsed where the master key lives; in tests, [`Local`].

use crypto::tpm::{EkPublic, object_name, verify_attest, verify_attest_rsa};
use proto::tpm::{
    Attest, Attested, EkKey, Public, PublicKey, TpmEnrollment, TpmEvidence, TpmSignature,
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
    /// The attest process could not answer. Not the host's fault: never
    /// grounds for suspending it.
    Unavailable,
}

impl Reject {
    fn code(self) -> u8 {
        match self {
            Self::Format => 1,
            Self::Key => 2,
            Self::IdentityMismatch => 3,
            Self::Certify => 4,
            Self::Quote => 5,
            Self::Signature => 6,
            Self::Unavailable => 7,
        }
    }

    fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Format,
            2 => Self::Key,
            3 => Self::IdentityMismatch,
            4 => Self::Certify,
            5 => Self::Quote,
            6 => Self::Signature,
            _ => Self::Unavailable,
        }
    }
}

/// The TPM checks, wherever they run.
pub trait Checker: Send {
    /// [`verify_enrollment`].
    ///
    /// # Errors
    /// [`Reject`].
    fn enrollment(
        &mut self,
        nonce: &[u8; 32],
        identity_point: &[u8],
        t: &TpmEnrollment,
        ev: &TpmEvidence,
    ) -> Result<Enrolled, Reject>;

    /// [`verify_quote`].
    ///
    /// # Errors
    /// [`Reject`].
    fn quote(
        &mut self,
        nonce: &[u8; 32],
        ak_public: &[u8],
        ev: &TpmEvidence,
    ) -> Result<Quoted, Reject>;

    /// [`ek_trusted`]; false if it can't be checked.
    fn ek_trusted(&mut self, ek_cert: &[u8], ek_public: &[u8], bundle_pem: &[u8], now: u64)
    -> bool;
}

/// The checks in this process (tests, and tools that don't fork).
#[derive(Debug, Default, Clone, Copy)]
pub struct Local;

impl Checker for Local {
    fn enrollment(
        &mut self,
        nonce: &[u8; 32],
        identity_point: &[u8],
        t: &TpmEnrollment,
        ev: &TpmEvidence,
    ) -> Result<Enrolled, Reject> {
        verify_enrollment(nonce, identity_point, t, ev)
    }

    fn quote(
        &mut self,
        nonce: &[u8; 32],
        ak_public: &[u8],
        ev: &TpmEvidence,
    ) -> Result<Quoted, Reject> {
        verify_quote(nonce, ak_public, ev)
    }

    fn ek_trusted(
        &mut self,
        ek_cert: &[u8],
        ek_public: &[u8],
        bundle_pem: &[u8],
        now: u64,
    ) -> bool {
        ek_trusted(ek_cert, ek_public, bundle_pem, now)
    }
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

/// An AK: P-256 ECDSA (Linux), or RSA 2048 RSASSA (the Windows PCP, N42).
enum Ak {
    P256([u8; 65]),
    Rsa(Vec<u8>),
}

fn ak_key(p: &Public) -> Result<Ak, Reject> {
    match &p.key {
        PublicKey::SigningRsa2048 { modulus } => Ok(Ak::Rsa(modulus.clone())),
        _ => point(p).map(Ak::P256),
    }
}

/// Check an AK signature; its kind must match the AK's.
fn verify_signed(ak: &Ak, attest: &[u8], sig: &[u8]) -> Result<(), Reject> {
    match (ak, TpmSignature::decode(sig).map_err(|_| Reject::Format)?) {
        (Ak::P256(p), TpmSignature::Ecdsa(s)) => verify_attest(p, attest, &s.r, &s.s),
        (Ak::Rsa(m), TpmSignature::RsaSsa(s)) => verify_attest_rsa(m, attest, &s),
        _ => return Err(Reject::Signature),
    }
    .map_err(|_| Reject::Signature)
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
    verify_signed(&ak_key(&ak)?, &ev.quote_attest, &ev.quote_sig)?;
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
        PublicKey::SigningP256 { .. } | PublicKey::SigningRsa2048 { .. } => {
            return Err(Reject::Key);
        }
    };
    // The AK is restricted (it signs only TPM-made structures); the identity
    // key is not.
    if ak.attributes & proto::tpm::ATTR_RESTRICTED == 0
        || ident.attributes & proto::tpm::ATTR_RESTRICTED != 0
    {
        return Err(Reject::Key);
    }
    let ak_key = ak_key(&ak)?;
    if !crypto::ct_eq(&point(&ident)?, identity_point) {
        return Err(Reject::IdentityMismatch);
    }
    verify_signed(&ak_key, &ev.certify_attest, &ev.certify_sig)?;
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
        PublicKey::SigningP256 { .. } | PublicKey::SigningRsa2048 { .. } => return false,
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

// ---- keeper ↔ attest process ----
//
// Requests: op, then u32-length fields. Replies: `R_OK` and the result, or
// `R_ERR` and a one-byte [`Reject`] code. Everything the attest process
// returns is plain values the keeper can check the shape of.

const A_ENROLL: u8 = 1;
const A_QUOTE: u8 = 2;
const A_EK: u8 = 3;
const R_OK: u8 = 0;
const R_ERR: u8 = 1;
/// Largest request field (an EK CA bundle).
const MAX_FIELD: usize = 1 << 20;

fn put(out: &mut Vec<u8>, b: &[u8]) -> Result<(), Reject> {
    proto::codec::put_blob(out, b, MAX_FIELD).map_err(|_| Reject::Format)
}

fn put_quoted(out: &mut Vec<u8>, q: &Quoted) {
    out.extend_from_slice(&q.mask.to_be_bytes());
    out.extend_from_slice(&q.digest);
}

fn read_quoted(r: &mut proto::Reader<'_>) -> Result<Quoted, proto::ProtoError> {
    Ok(Quoted {
        mask: r.u32()?,
        digest: r.array()?,
    })
}

fn put_ek(out: &mut Vec<u8>, ek: &EkPublic) {
    match ek {
        EkPublic::Rsa2048(m) => {
            out.push(1);
            out.extend_from_slice(m);
        }
        EkPublic::EccP256 { x, y } => {
            out.push(2);
            out.extend_from_slice(x);
            out.extend_from_slice(y);
        }
    }
}

fn read_ek(r: &mut proto::Reader<'_>) -> Result<EkPublic, proto::ProtoError> {
    Ok(match r.u8()? {
        1 => EkPublic::Rsa2048(r.take(256)?.to_vec()),
        2 => EkPublic::EccP256 {
            x: r.array()?,
            y: r.array()?,
        },
        _ => return Err(proto::ProtoError::BadValue),
    })
}

fn evidence_fields(out: &mut Vec<u8>, ev: &TpmEvidence) -> Result<(), Reject> {
    put(out, &ev.encode().map_err(|_| Reject::Format)?)
}

/// The keeper's handle on the attest process. Any channel failure is
/// [`Reject::Unavailable`] (and `ek_trusted` false): fail closed, never
/// blame the host.
#[derive(Debug)]
pub struct AttestClient<T> {
    chan: crate::ipc::Channel<T>,
}

impl<T: std::io::Read + std::io::Write> AttestClient<T> {
    /// Wrap the keeper's end of the attest channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: crate::ipc::Channel::new(io),
        }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, Reject> {
        self.chan.send(op, body).map_err(|_| Reject::Unavailable)?;
        match self.chan.recv() {
            Ok(Some((R_OK, out))) => Ok(out),
            Ok(Some((R_ERR, out))) if out.len() == 1 => {
                Err(Reject::from_code(out.first().copied().unwrap_or(0)))
            }
            _ => Err(Reject::Unavailable),
        }
    }
}

impl<T: std::io::Read + std::io::Write + Send> Checker for AttestClient<T> {
    fn enrollment(
        &mut self,
        nonce: &[u8; 32],
        identity_point: &[u8],
        t: &TpmEnrollment,
        ev: &TpmEvidence,
    ) -> Result<Enrolled, Reject> {
        let mut b = nonce.to_vec();
        put(&mut b, identity_point)?;
        put(&mut b, &t.encode().map_err(|_| Reject::Format)?)?;
        evidence_fields(&mut b, ev)?;
        let out = self.call(A_ENROLL, &b)?;
        let mut r = proto::Reader::new(&out);
        let e = (|| {
            Ok::<_, proto::ProtoError>(Enrolled {
                ek: read_ek(&mut r)?,
                ak_name: r.array()?,
                golden: read_quoted(&mut r)?,
            })
        })()
        .map_err(|_| Reject::Unavailable)?;
        r.finish().map_err(|_| Reject::Unavailable)?;
        Ok(e)
    }

    fn quote(
        &mut self,
        nonce: &[u8; 32],
        ak_public: &[u8],
        ev: &TpmEvidence,
    ) -> Result<Quoted, Reject> {
        let mut b = nonce.to_vec();
        put(&mut b, ak_public)?;
        evidence_fields(&mut b, ev)?;
        let out = self.call(A_QUOTE, &b)?;
        let mut r = proto::Reader::new(&out);
        let q = read_quoted(&mut r).map_err(|_| Reject::Unavailable)?;
        r.finish().map_err(|_| Reject::Unavailable)?;
        Ok(q)
    }

    fn ek_trusted(
        &mut self,
        ek_cert: &[u8],
        ek_public: &[u8],
        bundle_pem: &[u8],
        now: u64,
    ) -> bool {
        let mut b = Vec::new();
        let built = put(&mut b, ek_cert)
            .and_then(|()| put(&mut b, ek_public))
            .and_then(|()| put(&mut b, bundle_pem));
        if built.is_err() {
            return false;
        }
        b.extend_from_slice(&now.to_be_bytes());
        matches!(self.call(A_EK, &b).as_deref().map(Vec::as_slice), Ok([1]))
    }
}

/// One request to the attest process.
fn handle(op: u8, body: &[u8]) -> Result<Vec<u8>, Reject> {
    let mut r = proto::Reader::new(body);
    let bad = |_| Reject::Format;
    let mut out = Vec::new();
    match op {
        A_ENROLL => {
            let nonce: [u8; 32] = r.array().map_err(bad)?;
            let point = r.blob(MAX_FIELD).map_err(bad)?;
            let t = TpmEnrollment::decode(r.blob(MAX_FIELD).map_err(bad)?).map_err(bad)?;
            let ev = TpmEvidence::decode(r.blob(MAX_FIELD).map_err(bad)?).map_err(bad)?;
            r.finish().map_err(bad)?;
            let e = verify_enrollment(&nonce, point, &t, &ev)?;
            put_ek(&mut out, &e.ek);
            out.extend_from_slice(&e.ak_name);
            put_quoted(&mut out, &e.golden);
        }
        A_QUOTE => {
            let nonce: [u8; 32] = r.array().map_err(bad)?;
            let ak = r.blob(MAX_FIELD).map_err(bad)?;
            let ev = TpmEvidence::decode(r.blob(MAX_FIELD).map_err(bad)?).map_err(bad)?;
            r.finish().map_err(bad)?;
            put_quoted(&mut out, &verify_quote(&nonce, ak, &ev)?);
        }
        A_EK => {
            let cert = r.blob(MAX_FIELD).map_err(bad)?;
            let ek = r.blob(MAX_FIELD).map_err(bad)?;
            let bundle = r.blob(MAX_FIELD).map_err(bad)?;
            let now = r.u64().map_err(bad)?;
            r.finish().map_err(bad)?;
            out.push(u8::from(ek_trusted(cert, ek, bundle, now)));
        }
        _ => return Err(Reject::Format),
    }
    Ok(out)
}

/// See `crate::fuzzing::attest_request`.
#[doc(hidden)]
pub fn fuzz_handle(op: u8, body: &[u8]) {
    let _ = handle(op, body);
}

/// The attest process's loop: answer until the keeper closes the channel.
///
/// # Errors
/// Channel failures.
pub fn serve_attest<T: std::io::Read + std::io::Write>(
    chan: &mut crate::ipc::Channel<T>,
) -> Result<(), crate::ipc::IpcError> {
    while let Some((op, body)) = chan.recv()? {
        match handle(op, &body) {
            Ok(out) => chan.send(R_OK, &out)?,
            Err(e) => chan.send(R_ERR, &[e.code()])?,
        }
    }
    Ok(())
}

// Socketpair tests: the vault server is Unix-only.
#[cfg(test)]
#[cfg(unix)]
mod tests;
