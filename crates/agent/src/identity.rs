//! The host's identity: enrollment ID, signing key and X-Wing key.
//!
//! Two back ends (docs/m3-plan.md, step 1):
//!
//! * **TPM** (Linux, `vault-agent enroll -t TCTI`): the identity key is a
//!   TPM-resident P-256 key that never leaves the TPM, and the X-Wing seed
//!   is sealed to the TPM. Only TPM-encrypted blobs and the TCTI string are
//!   stored (`tpm.blobs`, `tcti`).
//! * **Software** (interim, DECISIONS N11): both keys in root-only 0600
//!   files. Capped at tier T3, which is what it is.
//! * **Secure Enclave** (macOS, `vault-agent -e HELPER enroll`, M7): the
//!   identity key and a key-agreement key in the Secure Enclave, reached
//!   through `vault-se-helper` (`se.rs`); the X-Wing seed is HPKE-sealed
//!   to the latter. Proof of possession only, so T3 without MDM.
//!
//! The rest of the agent sees only [`Identity`] and [`IdentKey`].

use crate::AgentError;
use crypto::e2e::AgentKemSecret;
use crypto::ident::IdentityKey;
use std::path::Path;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// The TPM back end for this target: the Platform Crypto Provider on
/// Windows (`platform_win`, or through the TPM broker: N66), `tss-esapi` elsewhere (`platform_tpm`, which
/// fails closed where there is no TPM stack).
#[cfg(windows)]
type Tpm = crate::broker::WinTpm;
#[cfg(not(windows))]
type Tpm = platform_tpm::Tpm;

const ID_FILE: &str = "enrollment";
const IDENT_FILE: &str = "identity.key";
const KEM_FILE: &str = "kem.seed";
const TPM_FILE: &str = "tpm.blobs";
const TCTI_FILE: &str = "tcti";

/// A TPM-resident identity key.
pub struct TpmKey {
    tpm: Mutex<Tpm>,
    point: [u8; 65],
    blobs: platform_tpm::Blobs,
    tcti: String,
}

impl core::fmt::Debug for TpmKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TpmKey")
            .field("tcti", &self.tcti)
            .finish_non_exhaustive()
    }
}

impl TpmKey {
    /// Run `f` on the TPM. A poisoned lock means a thread panicked mid
    /// command; the TPM state is still sound, so carry on.
    fn with<T>(&self, f: impl FnOnce(&mut Tpm) -> T) -> T {
        let mut g = self
            .tpm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    /// Sign a SHA-256 digest; DER signature, checked against our own public
    /// key before it is returned (a fault becomes [`AgentError::Crypto`]).
    fn sign_digest(
        &self,
        digest: &[u8; 32],
        check: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, AgentError> {
        let (r, s) = self
            .with(|t| t.sign_digest(digest))
            .map_err(|_| AgentError::Crypto)?;
        let der = platform_tpm::ecdsa_der(&r, &s);
        if check(&der) {
            Ok(der)
        } else {
            Err(AgentError::Crypto)
        }
    }
}

/// An `ATTEST_RESPONSE`'s evidence kind, `quote` field and enrollment
/// evidence.
pub type AttestParts = (proto::vault::EvidenceKind, Vec<u8>, Zeroizing<Vec<u8>>);

/// The host's identity key.
#[derive(Debug)]
pub enum IdentKey {
    /// Software key (interim, T3 only).
    Software(IdentityKey),
    /// Key inside the TPM.
    Tpm(Arc<TpmKey>),
    /// Key inside the Secure Enclave (macOS).
    Se(Arc<crate::se::SeKey>),
}

impl IdentKey {
    /// The 65-byte uncompressed public point.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Software(k) => k.public_key(),
            Self::Tpm(k) => k.point.to_vec(),
            Self::Se(k) => k.point.to_vec(),
        }
    }

    /// Whether the key is bound to hardware.
    #[must_use]
    pub fn is_hardware(&self) -> bool {
        matches!(self, Self::Tpm(_) | Self::Se(_))
    }

    /// Sign `msg` for `label` (`crypto::ident` framing, DER signature).
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn sign(&self, label: &str, msg: &[u8]) -> Result<Vec<u8>, AgentError> {
        match self {
            Self::Software(k) => k.sign(label, msg).map_err(|_| AgentError::Crypto),
            Self::Tpm(k) => {
                let d =
                    crypto::ident::signing_digest(label, msg).map_err(|_| AgentError::Crypto)?;
                k.sign_digest(&d, |sig| {
                    crypto::ident::verify(&k.point, label, msg, sig).is_ok()
                })
            }
            Self::Se(k) => {
                let input =
                    crypto::ident::signing_input(label, msg).map_err(|_| AgentError::Crypto)?;
                k.sign_msg(&input, |sig| {
                    crypto::ident::verify(&k.point, label, msg, sig).is_ok()
                })
            }
        }
    }

    /// The key as rustls sees it, for the TLS client certificate.
    ///
    /// # Errors
    /// [`AgentError::Tls`].
    pub fn tls_signer(&self) -> Result<Arc<dyn rustls::sign::SigningKey>, AgentError> {
        match self {
            Self::Software(k) => {
                let der = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(k.expose_pkcs8().to_vec()),
                );
                vaultd::tls::pq_provider()
                    .key_provider
                    .load_private_key(der)
                    .map_err(|e| AgentError::Tls(e.to_string()))
            }
            Self::Tpm(k) => Ok(Arc::new(TpmTls(k.clone()))),
            Self::Se(k) => Ok(Arc::new(SeTls(k.clone()))),
        }
    }
}

/// rustls signing through the TPM: ECDSA P-256 with SHA-256 only, which is
/// what the TPM key is.
#[derive(Debug)]
struct TpmTls(Arc<TpmKey>);

impl rustls::sign::SigningKey for TpmTls {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(TpmTls(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for TpmTls {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let digest = crypto::hash::sha256(message);
        let k = &self.0;
        k.sign_digest(&digest, |sig| {
            crypto::ident::verify_der_raw(&k.point, message, sig).is_ok()
        })
        .map_err(|e| rustls::Error::General(e.to_string()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// rustls signing through the Secure Enclave helper (ECDSA P-256 SHA-256).
#[derive(Debug)]
struct SeTls(Arc<crate::se::SeKey>);

impl rustls::sign::SigningKey for SeTls {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(SeTls(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for SeTls {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let k = &self.0;
        k.sign_msg(message, |sig| {
            crypto::ident::verify_der_raw(&k.point, message, sig).is_ok()
        })
        .map_err(|e| rustls::Error::General(e.to_string()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// The enrolled host's keys.
pub struct Identity {
    /// Enrollment ID the vault assigned.
    pub id: [u8; 16],
    /// Signs attestation responses; also the TLS client key.
    pub ident: IdentKey,
    /// Opens secrets the vault seals to this host.
    pub kem: AgentKemSecret,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &vaultd::pki::hex16(&self.id))
            .field("hardware", &self.ident.is_hardware())
            .finish_non_exhaustive()
    }
}

/// Windows: a new file with a protected DACL (`SYSTEM` and the agent's
/// account; Administrators read), renamed into place.
#[cfg(windows)]
fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), AgentError> {
    platform_win::fs::write_private(dir, name, bytes)
        .map_err(|e| AgentError::State(format!("{}: {e}", dir.join(name).display())))
}

#[cfg(not(any(unix, windows)))]
fn write_private(dir: &Path, name: &str, _bytes: &[u8]) -> Result<(), AgentError> {
    Err(AgentError::State(format!(
        "{}: private files are not supported on this system",
        dir.join(name).display()
    )))
}

#[cfg(unix)]
fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), AgentError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| AgentError::State(format!("{}: {e}", tmp.display())))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| AgentError::State(e.to_string()))?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| AgentError::State(e.to_string()))
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> Result<(), AgentError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| AgentError::State(e.to_string()))
}

/// Windows: created (or re-secured) with the same protected DACL.
#[cfg(windows)]
fn private_dir(dir: &Path) -> Result<(), AgentError> {
    platform_win::fs::private_dir(dir)
        .map_err(|e| AgentError::State(format!("{}: {e}", dir.display())))
}

#[cfg(not(any(unix, windows)))]
fn private_dir(dir: &Path) -> Result<(), AgentError> {
    Err(AgentError::State(format!(
        "{}: private directories are not supported on this system",
        dir.display()
    )))
}

/// Open the TPM named in `dir` and load the agent's keys into it: the
/// TPM, the stored blobs and the TCTI string.
fn open_tpm_parts(dir: &Path) -> Result<(Tpm, platform_tpm::Blobs, String), AgentError> {
    let read = |f: &str| {
        std::fs::read(dir.join(f))
            .map(Zeroizing::new)
            .map_err(|e| AgentError::State(format!("{}: {e}", dir.join(f).display())))
    };
    let tcti = String::from_utf8(read(TCTI_FILE)?.to_vec())
        .map_err(|_| AgentError::State("bad tcti file".into()))?;
    let tcti = tcti.trim().to_owned();
    let blobs = platform_tpm::Blobs::decode(&read(TPM_FILE)?).map_err(tpm_err)?;
    let mut tpm = Tpm::open(&tcti).map_err(tpm_err)?;
    tpm.load(&blobs).map_err(tpm_err)?;
    Ok((tpm, blobs, tcti))
}

/// The TPM back end with the agent's keys from `dir` loaded (the
/// Windows broker serves from it).
///
/// # Errors
/// [`AgentError::State`].
#[cfg(windows)]
pub(crate) fn open_tpm(dir: &Path) -> Result<Tpm, AgentError> {
    open_tpm_parts(dir).map(|(t, _, _)| t)
}

fn tpm_err(e: platform_tpm::Error) -> AgentError {
    AgentError::State(format!("tpm: {e}"))
}

impl Identity {
    /// Fresh software keys for enrollment `id` (interim, T3 only).
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn generate(id: [u8; 16]) -> Result<Self, AgentError> {
        Ok(Self {
            id,
            ident: IdentKey::Software(IdentityKey::generate().map_err(|_| AgentError::Crypto)?),
            kem: AgentKemSecret::generate().map_err(|_| AgentError::Crypto)?,
        })
    }

    /// Fresh keys in the TPM named by `tcti` for enrollment `id`.
    ///
    /// # Errors
    /// [`AgentError::State`] if the TPM can't be used; [`AgentError::Crypto`].
    pub fn generate_tpm(id: [u8; 16], tcti: &str) -> Result<Self, AgentError> {
        let kem = AgentKemSecret::generate().map_err(|_| AgentError::Crypto)?;
        let mut tpm = Tpm::open(tcti).map_err(tpm_err)?;
        let blobs = tpm.provision(kem.expose_seed()).map_err(tpm_err)?;
        let point = tpm.ident_point().map_err(tpm_err)?;
        Ok(Self {
            id,
            ident: IdentKey::Tpm(Arc::new(TpmKey {
                tpm: Mutex::new(tpm),
                point,
                blobs,
                tcti: tcti.to_owned(),
            })),
            kem,
        })
    }

    /// Fresh keys in the Secure Enclave for enrollment `id`: `helper`
    /// creates them and writes its files to `dir` (created 0700), then a
    /// helper session serves them. Refuses a `dir` that holds an
    /// enrollment.
    ///
    /// # Errors
    /// [`AgentError::State`] if the helper fails; [`AgentError::Crypto`].
    pub fn generate_se(id: [u8; 16], helper: &Path, dir: &Path) -> Result<Self, AgentError> {
        if dir.join(ID_FILE).exists() {
            return Err(AgentError::State(format!(
                "{} already holds an enrollment",
                dir.display()
            )));
        }
        private_dir(dir)?;
        let kem = AgentKemSecret::generate().map_err(|_| AgentError::Crypto)?;
        let point = crate::se::create(helper, dir, kem.expose_seed())?;
        Self::open_se(id, helper, dir, Some(&point), Some(&kem))
    }

    /// A helper session for `dir`, checked against what enrollment saw.
    fn open_se(
        id: [u8; 16],
        helper: &Path,
        dir: &Path,
        want_point: Option<&[u8; 65]>,
        kem: Option<&AgentKemSecret>,
    ) -> Result<Self, AgentError> {
        let mut conn = crate::se::Conn::spawn(helper, dir)?;
        let point = conn.point()?;
        if want_point.is_some_and(|p| p != &point) {
            return Err(AgentError::State("se helper: point changed".into()));
        }
        let seed = conn.seed()?;
        let opened = AgentKemSecret::from_seed(&seed).map_err(|_| AgentError::Crypto)?;
        if let Some(k) = kem
            && k.public_key().ok() != opened.public_key().ok()
        {
            return Err(AgentError::State("se helper: seed changed".into()));
        }
        Ok(Self {
            id,
            ident: IdentKey::Se(Arc::new(crate::se::SeKey::new(
                conn,
                point,
                helper.to_path_buf(),
            ))),
            kem: opened,
        })
    }

    /// Save to `dir` (created 0700 if missing). Refuses to overwrite an
    /// existing identity.
    ///
    /// # Errors
    /// [`AgentError::State`].
    pub fn save(&self, dir: &Path) -> Result<(), AgentError> {
        if dir.join(ID_FILE).exists() {
            return Err(AgentError::State(format!(
                "{} already holds an enrollment",
                dir.display()
            )));
        }
        private_dir(dir)?;
        match &self.ident {
            IdentKey::Software(k) => {
                write_private(dir, IDENT_FILE, k.expose_pkcs8())?;
                write_private(dir, KEM_FILE, self.kem.expose_seed())?;
            }
            IdentKey::Tpm(k) => {
                let enc = k.blobs.encode().map_err(tpm_err)?;
                write_private(dir, TPM_FILE, &enc)?;
                write_private(dir, TCTI_FILE, k.tcti.as_bytes())?;
            }
            IdentKey::Se(k) => {
                // The helper wrote its own files at create.
                let path = k
                    .helper
                    .to_str()
                    .ok_or_else(|| AgentError::State("se helper path is not UTF-8".into()))?;
                write_private(dir, crate::se::POINT_FILE, &k.point)?;
                write_private(dir, crate::se::HELPER_FILE, path.as_bytes())?;
            }
        }
        // Written last: its presence marks a complete identity.
        write_private(dir, ID_FILE, vaultd::pki::hex16(&self.id).as_bytes())
    }

    /// Load from `dir`. A TPM identity opens its TPM and unseals the KEM
    /// seed into locked memory.
    ///
    /// # Errors
    /// [`AgentError::State`], [`AgentError::Crypto`].
    pub fn load(dir: &Path) -> Result<Self, AgentError> {
        let read = |f: &str| {
            std::fs::read(dir.join(f))
                .map(Zeroizing::new)
                .map_err(|e| AgentError::State(format!("{}: {e}", dir.join(f).display())))
        };
        let id_text = read(ID_FILE)?;
        let id = core::str::from_utf8(&id_text)
            .ok()
            .and_then(|s| vaultd::pki::parse_hex16(s.trim()))
            .ok_or_else(|| AgentError::State("bad enrollment file".into()))?;
        if dir.join(crate::se::HELPER_FILE).exists() {
            let helper = String::from_utf8(read(crate::se::HELPER_FILE)?.to_vec())
                .map_err(|_| AgentError::State("bad se-helper file".into()))?;
            let point: [u8; 65] = read(crate::se::POINT_FILE)?
                .as_slice()
                .try_into()
                .map_err(|_| AgentError::State("bad se-point file".into()))?;
            return Self::open_se(id, Path::new(helper.trim()), dir, Some(&point), None);
        }
        if dir.join(TPM_FILE).exists() {
            let (mut tpm, blobs, tcti) = open_tpm_parts(dir)?;
            let seed = tpm.unseal_seed().map_err(tpm_err)?;
            let kem = AgentKemSecret::from_seed(&seed).map_err(|_| AgentError::Crypto)?;
            let point = tpm.ident_point().map_err(tpm_err)?;
            return Ok(Self {
                id,
                ident: IdentKey::Tpm(Arc::new(TpmKey {
                    tpm: Mutex::new(tpm),
                    point,
                    blobs,
                    tcti,
                })),
                kem,
            });
        }
        Ok(Self {
            id,
            ident: IdentKey::Software(
                IdentityKey::from_pkcs8(&read(IDENT_FILE)?).map_err(|_| AgentError::Crypto)?,
            ),
            kem: AgentKemSecret::from_seed(&read(KEM_FILE)?).map_err(|_| AgentError::Crypto)?,
        })
    }

    /// The first-enrollment evidence: `code | identity point | KEM key`.
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn evidence(&self, code: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut ev = code.to_vec();
        ev.extend_from_slice(&self.ident.public_key());
        ev.extend_from_slice(&self.kem.public_key().map_err(|_| AgentError::Crypto)?);
        Ok(ev)
    }

    /// Build an `ATTEST_RESPONSE`'s evidence: `(kind, quote, enrollment
    /// evidence)`. `code` is the enrollment code on first enrollment, `None`
    /// on renewal. A software key proves possession; a TPM key adds the
    /// TPM part and a quote (docs/m3-plan.md, "Evidence on the wire").
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn attest_response(
        &self,
        nonce: &[u8; 32],
        code: Option<&[u8]>,
    ) -> Result<AttestParts, AgentError> {
        let mut ev = Zeroizing::new(match code {
            Some(c) => self.evidence(c)?,
            None => Vec::new(),
        });
        let IdentKey::Tpm(k) = &self.ident else {
            let sig = self.sign_attest(nonce, &ev)?;
            return Ok((proto::vault::EvidenceKind::Possession, sig, ev));
        };
        let enc = |_| AgentError::Crypto;
        let quote = k
            .with(|t| t.quote(nonce, &vaultd::tpm_attest::PCRS))
            .map_err(tpm_err)?;
        if code.is_some() {
            let (pubs, cert) = k.with(|t| (t.publics(), t.ek_certificate()));
            let [ek_public, ak_public, ident_public] = pubs.map_err(tpm_err)?;
            let part = proto::tpm::TpmEnrollment {
                ek_public,
                ak_public,
                ident_public,
                ek_cert: cert.unwrap_or_default(),
            }
            .encode()
            .map_err(enc)?;
            ev.extend_from_slice(&part);
        }
        let quote = proto::tpm::TpmEvidence {
            ident_sig: self.sign_attest(nonce, &ev)?,
            quote_attest: quote.attest,
            quote_sig: quote.signature,
        }
        .encode()
        .map_err(enc)?;
        Ok((proto::vault::EvidenceKind::TpmQuote, quote, ev))
    }

    /// Recover the vault's two enrollment credentials with
    /// `TPM2_ActivateCredential`, through the AK and through the identity
    /// key (N43); the response carries them in that order.
    ///
    /// # Errors
    /// [`AgentError::Crypto`] for a software key or a malformed blob; TPM
    /// errors (a credential was not made for this TPM's EK and keys).
    pub fn activate(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        let IdentKey::Tpm(k) = &self.ident else {
            return Err(AgentError::Crypto);
        };
        let p = proto::tpm::CredentialPair::decode(blob).map_err(|_| AgentError::Crypto)?;
        k.with(|t| {
            let mut out = t.activate(&p.ak.id_object, &p.ak.secret)?;
            out.extend_from_slice(&t.activate_ident(&p.ident.id_object, &p.ident.secret)?);
            Ok(out)
        })
        .map_err(tpm_err)
    }

    /// Sign an attestation response: `id | nonce | SHA-512/256(evidence)`.
    ///
    /// # Errors
    /// [`AgentError::Crypto`].
    pub fn sign_attest(&self, nonce: &[u8; 32], evidence: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut t = self.id.to_vec();
        t.extend_from_slice(nonce);
        t.extend_from_slice(&crypto::hash::sha512_256(&[evidence]));
        self.ident.sign(vaultd::agents::ATTEST_LABEL, &t)
    }
}
