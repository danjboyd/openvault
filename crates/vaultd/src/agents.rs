//! Agents: enrollment, certificate renewal and `FETCH` (docs/m2-plan.md,
//! "Protocol details"). Runs in the keeper, on top of [`Vault`].
//!
//! Enrollment records and the policy are ordinary store records under the
//! reserved `sys/` prefix, sealed under MK and covered by the signed root.
//! Evidence is possession of a software key (T3), or a TPM quote with
//! credential activation (docs/m3-plan.md, "Step 2–4 protocol details").

use crate::adminsig;
use crate::authz::{self, Authorizer};
use crate::clock::lapsed;
use crate::pki::hex16;
use crate::policy::{self, Location, Requester, Tier as PTier};
use crate::service::{ServiceError, Vault};
use crate::storage::Storage;
use crate::store::StoreError;
use crate::tpm_attest;
use crypto::hash::{Hash, sha512_256};
use crypto::{e2e, ident};
use proto::codec::{put_blob, put_string, put_u8, put_u64};
use proto::tpm::{TpmEnrollment, TpmEvidence};
use proto::vault::{AdminAuth, EvidenceKind, PendingEnrollment, Tier};
use proto::{Reader, SecretName};
use zeroize::Zeroizing;

/// Names under this prefix belong to the vault itself; admins can't touch
/// them directly.
pub const SYS_PREFIX: &str = "sys/";
/// The policy record.
pub const POLICY_NAME: &str = "sys/policy";
const ENROLL_PREFIX: &str = "sys/enroll/";
/// Enrollment codes are valid this long (spec: 15 minutes).
pub const CODE_SECS: u64 = 15 * 60;
/// Code length in bytes.
pub const CODE_LEN: usize = 32;
/// A challenge nonce is valid this long.
pub const NONCE_SECS: u64 = 60;
/// Signature label for attestation responses.
pub const ATTEST_LABEL: &str = "attest";
const RECORD_VERSION: u8 = 2;
/// The trusted EK CA bundle record: `issued_at (u64) | PEM`.
pub const EKCA_NAME: &str = "sys/ekca";

/// Whether `name` is reserved for the vault.
#[must_use]
pub fn is_reserved(name: &str) -> bool {
    name.starts_with(SYS_PREFIX)
}

/// Lifecycle of one enrollment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Code issued; waiting for the host.
    Waiting,
    /// Host presented the code and its keys; waiting for an admin.
    Pending,
    /// Approved.
    Active,
    /// Revoked; terminal.
    Revoked,
    /// A renewal check failed: tier none until an admin re-approves.
    Suspended,
}

impl State {
    fn code(self) -> u8 {
        match self {
            Self::Waiting => 1,
            Self::Pending => 2,
            Self::Active => 3,
            Self::Revoked => 4,
            Self::Suspended => 5,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::Waiting,
            2 => Self::Pending,
            3 => Self::Active,
            4 => Self::Revoked,
            5 => Self::Suspended,
            _ => return None,
        })
    }
}

fn tier_code(t: Tier) -> u8 {
    match t {
        Tier::T1 => 1,
        Tier::T2 => 2,
        Tier::T3 => 3,
    }
}

fn tier_from(c: u8) -> Option<Tier> {
    Some(match c {
        1 => Tier::T1,
        2 => Tier::T2,
        3 => Tier::T3,
        _ => return None,
    })
}

fn location_code(l: Location) -> u8 {
    match l {
        Location::OnPrem => 1,
        Location::Oci => 2,
    }
}

fn location_from(c: u8) -> Option<Location> {
    Some(match c {
        1 => Location::OnPrem,
        2 => Location::Oci,
        _ => return None,
    })
}

/// One enrollment, as stored (sealed) in `sys/enroll/<hex id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    /// Enrollment ID.
    pub id: [u8; 16],
    /// Hostname the admin enrolled.
    pub hostname: String,
    /// Tier ceiling the admin set.
    pub max_tier: Tier,
    /// Lifecycle state.
    pub state: State,
    /// Hash of the one-time code (zero once used).
    pub code_hash: Hash,
    /// When the code expires.
    pub code_expires: u64,
    /// P-256 identity public key (65 bytes), once presented.
    pub identity: Vec<u8>,
    /// X-Wing KEM public key, once presented.
    pub kem: Vec<u8>,
    /// Enrollment location (changes only through `enroll migrate`).
    pub location: Location,
    /// TPM evidence on record; `None` for a software-key host.
    pub tpm: Option<TpmRecord>,
    /// Fresh each time the host enters `Pending` or `Suspended`, so an
    /// admin's approval covers exactly one review and can't be replayed.
    pub review_nonce: [u8; 16],
}

/// What a TPM host's enrollment established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmRecord {
    /// EK `TPMT_PUBLIC`.
    pub ek_public: Vec<u8>,
    /// AK `TPMT_PUBLIC`.
    pub ak_public: Vec<u8>,
    /// EK certificate (DER), or empty.
    pub ek_cert: Vec<u8>,
    /// Golden PCR mask and digest (approved values).
    pub golden_mask: u32,
    /// SHA-256 over the golden PCR values.
    pub golden: [u8; 32],
    /// The tier the latest check supported.
    pub checked: Tier,
    /// The PCR digest a failed renewal quoted, for the admin to review.
    pub seen: Option<[u8; 32]>,
}

const MAX_TPM_STRUCT: usize = 1024;

impl TpmRecord {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), proto::ProtoError> {
        put_blob(out, &self.ek_public, MAX_TPM_STRUCT)?;
        put_blob(out, &self.ak_public, MAX_TPM_STRUCT)?;
        put_blob(out, &self.ek_cert, proto::tpm::MAX_EK_CERT)?;
        out.extend_from_slice(&self.golden_mask.to_be_bytes());
        out.extend_from_slice(&self.golden);
        put_u8(out, tier_code(self.checked));
        match &self.seen {
            Some(d) => {
                put_u8(out, 1);
                out.extend_from_slice(d);
            }
            None => put_u8(out, 0),
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, proto::ProtoError> {
        Ok(Self {
            ek_public: r.blob(MAX_TPM_STRUCT)?.to_vec(),
            ak_public: r.blob(MAX_TPM_STRUCT)?.to_vec(),
            ek_cert: r.blob(proto::tpm::MAX_EK_CERT)?.to_vec(),
            golden_mask: r.u32()?,
            golden: r.array()?,
            checked: tier_from(r.u8()?).ok_or(proto::ProtoError::BadValue)?,
            seen: if r.option_tag()? {
                Some(r.array()?)
            } else {
                None
            },
        })
    }
}

impl Enrollment {
    /// The sealed record's plaintext (version byte first).
    ///
    /// # Errors
    /// [`ServiceError::Store`] for an oversize field.
    pub fn encode(&self) -> Result<Vec<u8>, ServiceError> {
        let bad = |_| ServiceError::Store(StoreError::Invalid);
        let mut out = Vec::new();
        put_u8(&mut out, RECORD_VERSION);
        out.extend_from_slice(&self.id);
        put_string(&mut out, &self.hostname).map_err(bad)?;
        put_u8(&mut out, tier_code(self.max_tier));
        put_u8(&mut out, self.state.code());
        out.extend_from_slice(&self.code_hash);
        put_u64(&mut out, self.code_expires);
        put_blob(&mut out, &self.identity, ident::PUBLIC_LEN).map_err(bad)?;
        put_blob(&mut out, &self.kem, e2e::PUBLIC_KEY_LEN).map_err(bad)?;
        put_u8(&mut out, location_code(self.location));
        out.extend_from_slice(&self.review_nonce);
        match &self.tpm {
            Some(t) => {
                put_u8(&mut out, 1);
                t.write(&mut out).map_err(bad)?;
            }
            None => put_u8(&mut out, 0),
        }
        Ok(out)
    }

    /// Parse a record; strict (unknown versions, codes and trailing bytes
    /// are refused).
    ///
    /// # Errors
    /// [`ServiceError::Store`] (`Corrupt`).
    pub fn decode(b: &[u8]) -> Result<Self, ServiceError> {
        let corrupt = || ServiceError::Store(StoreError::Corrupt);
        let mut r = Reader::new(b);
        let p = (|| -> Result<Self, proto::ProtoError> {
            // Version 1 (M2) records have no TPM field.
            let version = r.u8()?;
            if version != 1 && version != RECORD_VERSION {
                return Err(proto::ProtoError::BadValue);
            }
            let id = r.array::<16>()?;
            let hostname = r.string()?;
            let max_tier = tier_from(r.u8()?).ok_or(proto::ProtoError::BadValue)?;
            let state = State::from_code(r.u8()?).ok_or(proto::ProtoError::BadValue)?;
            let code_hash = r.array::<32>()?;
            let code_expires = r.u64()?;
            let identity = r.blob(ident::PUBLIC_LEN)?.to_vec();
            let kem = r.blob(e2e::PUBLIC_KEY_LEN)?.to_vec();
            let location = location_from(r.u8()?).ok_or(proto::ProtoError::BadValue)?;
            let review_nonce = if version >= 2 { r.array()? } else { [0; 16] };
            let tpm = if version >= 2 && r.option_tag()? {
                Some(TpmRecord::read(&mut r)?)
            } else {
                None
            };
            Ok(Self {
                id,
                hostname,
                max_tier,
                state,
                code_hash,
                code_expires,
                identity,
                kem,
                location,
                tpm,
                review_nonce,
            })
        })()
        .map_err(|_| corrupt())?;
        r.finish().map_err(|_| corrupt())?;
        Ok(p)
    }

    /// The tier this host has now: what its latest check supported
    /// (possession of a software key supports T3), never above the admin's
    /// ceiling, and none while suspended or not active.
    #[must_use]
    pub fn tier(&self) -> Option<PTier> {
        if self.state != State::Active {
            return None;
        }
        let checked = self.tpm.as_ref().map_or(Tier::T3, |t| t.checked);
        // Lower code = stronger tier; take the weaker of the two.
        let t = if tier_code(checked) >= tier_code(self.max_tier) {
            checked
        } else {
            self.max_tier
        };
        Some(match t {
            Tier::T1 => PTier::T1,
            Tier::T2 => PTier::T2,
            Tier::T3 => PTier::T3,
        })
    }
}

impl Enrollment {
    /// What an admin's approval must cover: the whole record as it stands,
    /// review nonce included.
    ///
    /// # Errors
    /// [`ServiceError::Store`].
    pub fn review(&self) -> Result<[u8; 32], ServiceError> {
        let rec = Zeroizing::new(self.encode()?);
        Ok(sha512_256(&[b"openvault/review/v1", &rec]))
    }

    fn summary(&self, trusted: bool) -> String {
        match &self.tpm {
            // No hardware evidence: a software key and a macOS Secure Enclave
            // key look the same to the vault (no Apple attestation), so the
            // label claims neither (docs/m7-plan.md).
            None => "possession of a P-256 identity key, no hardware attestation \
                     (software or Secure Enclave key; the vault can't tell), T3"
                .to_owned(),
            Some(t) => {
                let mut s = format!(
                    "TPM: AK and identity key credential-activated; EK {}; PCRs 0,2,4,7,8,9 = {}",
                    if t.ek_cert.is_empty() {
                        "without certificate"
                    } else if trusted {
                        "certificate chains to a trusted EK CA"
                    } else {
                        "certificate not trusted"
                    },
                    hex32(&t.golden)
                );
                if let Some(seen) = &t.seen {
                    s.push_str("; SUSPENDED: renewal quoted ");
                    s.push_str(&hex32(seen));
                    s.push_str("; approving adopts it");
                }
                s
            }
        }
    }
}

fn hex32(b: &[u8; 32]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(String::with_capacity(64), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn record_name(id: &[u8; 16]) -> Result<SecretName, ServiceError> {
    SecretName::new(&format!("{ENROLL_PREFIX}{}", hex16(id)))
        .map_err(|_| ServiceError::Store(StoreError::Invalid))
}

/// How far ahead of the vault's clock a policy's issue time may be.
pub const POLICY_CLOCK_SKEW: u64 = 300;

/// A started enrollment: show the code to the admin once.
#[derive(Debug)]
pub struct NewEnrollment {
    /// Enrollment ID.
    pub id: [u8; 16],
    /// One-time code (the vault keeps only its hash).
    pub code: Zeroizing<[u8; CODE_LEN]>,
    /// Code expiry.
    pub expires: u64,
}

/// What a `HELLO` + `ATTEST_RESPONSE` exchange produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Attest {
    /// Approved host: a fresh 1-hour client certificate.
    Cert(Vec<u8>),
    /// Code accepted and keys recorded; an admin must approve.
    NeedsApproval,
    /// TPM enrollment checks passed so far: activate this credential
    /// (`TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET`) and answer again.
    Credential(Vec<u8>),
    /// A TPM host's renewal failed its checks; it is suspended (tier none)
    /// until an admin re-approves.
    Suspended,
    /// The identity is revoked.
    Revoked,
    /// Anything else (no such enrollment, wrong code, expired, bad signature,
    /// stale nonce). No detail, per the spec.
    Denied,
}

/// What `FETCH` produced.
#[derive(Debug)]
pub enum Fetched {
    /// The secret, sealed end to end to the agent.
    Secret {
        /// Version delivered.
        version: u64,
        /// E2E blob.
        wrapped: Vec<u8>,
        /// Absolute soft expiry.
        soft_expiry: u64,
        /// Absolute hard expiry.
        hard_expiry: u64,
    },
    /// Not allowed (default deny), or no such secret: indistinguishable.
    Denied,
    /// The identity is revoked.
    Revoked,
}

/// Which stored policy the [`Authorizer`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Synced {
    /// The empty policy (both start this way).
    Empty,
    /// This record version of [`POLICY_NAME`].
    Version(u64),
    /// Not known (a failed push or load): reload before use.
    Unknown,
}

/// Keeper-side agent state that is not stored: outstanding challenges and
/// the handles on the attest and policy processes.
pub struct Agents {
    /// Per-process key for stateless challenge nonces.
    nonce_key: Zeroizing<[u8; 32]>,
    /// Where TPM evidence is checked (the attest process in production).
    checker: Box<dyn tpm_attest::Checker>,
    /// Where policy is evaluated (the policy process in production).
    authz: Box<dyn Authorizer>,
    /// What `authz` holds.
    synced: Synced,
}

impl core::fmt::Debug for Agents {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Agents").finish_non_exhaustive()
    }
}

impl Default for Agents {
    fn default() -> Self {
        Self::new()
    }
}

impl Agents {
    /// Fresh state with a new nonce key, checking TPM evidence and
    /// policy in this process ([`tpm_attest::Local`], [`authz::Local`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with(
            Box::new(tpm_attest::Local),
            Box::new(authz::Local::default()),
        )
    }

    /// Fresh state checking TPM evidence with `checker` and policy with
    /// `authz`, which must hold the empty policy.
    #[must_use]
    pub fn with(checker: Box<dyn tpm_attest::Checker>, authz: Box<dyn Authorizer>) -> Self {
        Self {
            nonce_key: Zeroizing::new(crypto::rng::array()),
            checker,
            authz,
            synced: Synced::Empty,
        }
    }

    /// Answer `HELLO{enrollment_id}` with a challenge nonce. Nonces are
    /// stateless, `id (16) | expiry (u32) | HMAC-SHA-256 tag (12)`, so no
    /// number of anonymous HELLOs can crowd out an honest agent's. A nonce
    /// may be answered more than once within its minute; that is harmless:
    /// the code is single-use by state, and renewal only issues a
    /// certificate to the holder of the enrolled key.
    #[must_use]
    pub fn challenge(&self, id: [u8; 16], now: u64) -> [u8; 32] {
        let exp = u32::try_from(now.saturating_add(NONCE_SECS)).unwrap_or(u32::MAX);
        let tag = self.nonce_tag(&id, exp);
        let mut n = [0u8; 32];
        let (a, rest) = n.split_at_mut(16);
        let (b, c) = rest.split_at_mut(4);
        a.copy_from_slice(&id);
        b.copy_from_slice(&exp.to_be_bytes());
        c.copy_from_slice(tag.get(..12).unwrap_or_default());
        n
    }

    fn nonce_tag(&self, id: &[u8; 16], exp: u32) -> [u8; 32] {
        crypto::hash::hmac_sha256(
            self.nonce_key.as_slice(),
            &[b"openvault/attest-nonce/v1", id, &exp.to_be_bytes()],
        )
    }

    /// The enrollment ID a valid, unexpired nonce was issued for.
    fn check_nonce(&self, nonce: &[u8; 32], now: u64) -> Option<[u8; 16]> {
        let (id, rest) = nonce.split_first_chunk::<16>()?;
        let (exp, tag) = rest.split_first_chunk::<4>()?;
        let exp = u32::from_be_bytes(*exp);
        let want = self.nonce_tag(id, exp);
        (crypto::ct_eq(want.get(..12)?, tag) && !lapsed(u64::from(exp), now, NONCE_SECS))
            .then_some(*id)
    }

    /// Begin enrolling `hostname` (admin). Returns the ID, the one-time code
    /// and its expiry.
    ///
    /// # Errors
    /// Vault errors; [`StoreError::Invalid`] for a bad hostname.
    pub fn begin<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        hostname: &str,
        max_tier: Tier,
        now: u64,
    ) -> Result<NewEnrollment, ServiceError> {
        if !policy::valid_host(hostname) {
            return Err(ServiceError::Store(StoreError::Invalid));
        }
        let id: [u8; 16] = crypto::rng::array();
        let code = Zeroizing::new(crypto::rng::array::<CODE_LEN>());
        let expires = now.saturating_add(CODE_SECS);
        let e = Enrollment {
            id,
            hostname: hostname.to_owned(),
            max_tier,
            state: State::Waiting,
            code_hash: sha512_256(&[b"openvault/enroll-code/v1", code.as_slice()]),
            code_expires: expires,
            identity: Vec::new(),
            kem: Vec::new(),
            location: Location::OnPrem,
            tpm: None,
            review_nonce: [0; 16],
        };
        save(v, &e, now)?;
        Ok(NewEnrollment { id, code, expires })
    }

    /// All enrollments awaiting approval (admin).
    ///
    /// # Errors
    /// Vault errors.
    pub fn pending<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        now: u64,
    ) -> Result<Vec<PendingEnrollment>, ServiceError> {
        let bundle = ekca(v)?;
        let mut out = Vec::new();
        for e in all(v)? {
            if matches!(e.state, State::Pending | State::Suspended) {
                let trusted = e.tpm.as_ref().is_some_and(|t| {
                    self.checker
                        .ek_trusted(&t.ek_cert, &t.ek_public, &bundle, now)
                });
                out.push(PendingEnrollment {
                    enrollment_id: e.id,
                    hostname: e.hostname.clone(),
                    key_fingerprint: adminsig::key_fingerprint(&e.identity),
                    max_tier: e.max_tier,
                    evidence_tier: Some(if trusted { Tier::T1 } else { Tier::T3 }),
                    summary: e.summary(trusted),
                    review: e.review()?,
                });
            }
        }
        Ok(out)
    }

    /// Approve a pending enrollment (admin). The admin's signature must
    /// cover the ID and the fingerprint of the host key on record, so a
    /// forged request or a swapped key is refused (DECISIONS N13).
    ///
    /// # Errors
    /// [`ServiceError::NotFound`] unless it exists and is pending;
    /// [`ServiceError::AdminAuth`] for a bad signature or fingerprint.
    pub fn approve<S: Storage>(
        v: &mut Vault<S>,
        id: &[u8; 16],
        fingerprint: &[u8; 32],
        auth: &AdminAuth,
        now: u64,
    ) -> Result<(), ServiceError> {
        let mut e = load(v, id)?.ok_or(ServiceError::NotFound)?;
        if !matches!(e.state, State::Pending | State::Suspended) {
            return Err(ServiceError::NotFound);
        }
        if !crypto::ct_eq(&adminsig::key_fingerprint(&e.identity), fingerprint) {
            return Err(ServiceError::AdminAuth);
        }
        v.verify_admin(
            auth,
            adminsig::APPROVE_LABEL,
            &adminsig::approve_message(id, fingerprint, &e.hostname, e.max_tier, &e.review()?),
            now,
        )?;
        if let Some(t) = e.tpm.as_mut() {
            // Re-approval adopts the PCR values the admin just reviewed.
            if let Some(seen) = t.seen.take() {
                t.golden = seen;
            }
        }
        e.state = State::Active;
        save(v, &e, now)
    }

    /// Revoke an enrollment (admin). Idempotent.
    ///
    /// # Errors
    /// [`ServiceError::NotFound`] for an unknown ID.
    pub fn revoke<S: Storage>(
        v: &mut Vault<S>,
        id: &[u8; 16],
        now: u64,
    ) -> Result<(), ServiceError> {
        let mut e = load(v, id)?.ok_or(ServiceError::NotFound)?;
        if e.state == State::Revoked {
            return Ok(());
        }
        e.state = State::Revoked;
        e.code_hash = [0; 32];
        save(v, &e, now)
    }

    /// Suspend an active enrollment on the frontend's clone claim (N61):
    /// tier none until an admin re-approves it with `vaultctl enroll
    /// approve`. The keeper can't check the claim, so it suspends rather
    /// than revokes: a compromised frontend can then deny service but not
    /// destroy enrollments. Returns whether the state changed; any other
    /// state (pending, waiting, already suspended, revoked) is left alone.
    ///
    /// # Errors
    /// [`ServiceError::NotFound`] for an unknown ID.
    pub fn suspend<S: Storage>(
        v: &mut Vault<S>,
        id: &[u8; 16],
        now: u64,
    ) -> Result<bool, ServiceError> {
        let mut e = load(v, id)?.ok_or(ServiceError::NotFound)?;
        if e.state != State::Active {
            return Ok(false);
        }
        e.state = State::Suspended;
        e.review_nonce = crypto::rng::array();
        save(v, &e, now)?;
        Ok(true)
    }

    /// Handle `ATTEST_RESPONSE`: first enrollment or renewal, with possession
    /// (software key) or TPM evidence (docs/m3-plan.md, "Step 2–4 protocol
    /// details").
    ///
    /// # Errors
    /// Vault errors (store, keeper); protocol problems are [`Attest::Denied`].
    #[allow(clippy::too_many_arguments)]
    pub fn attest<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        nonce: &[u8; 32],
        kind: EvidenceKind,
        quote: &[u8],
        evidence: &[u8],
        activation: &[u8],
        now: u64,
    ) -> Result<Attest, ServiceError> {
        let Some(id) = self.check_nonce(nonce, now) else {
            return Ok(Attest::Denied);
        };
        // The identity key's signature: the whole `quote` field for
        // possession, the first field of the TPM evidence otherwise.
        let tpm_ev = match kind {
            EvidenceKind::Possession => None,
            EvidenceKind::TpmQuote => match TpmEvidence::decode(quote) {
                Ok(ev) => Some(ev),
                Err(_) => return Ok(Attest::Denied),
            },
            EvidenceKind::MdmAttestation => return Ok(Attest::Denied),
        };
        let sig = tpm_ev.as_ref().map_or(quote, |ev| ev.ident_sig.as_slice());
        if kind == EvidenceKind::Possession && !activation.is_empty() {
            return Ok(Attest::Denied);
        }
        let Some(mut e) = load(v, &id)? else {
            return Ok(Attest::Denied);
        };
        let mut transcript = Vec::with_capacity(16 + 32 + 32);
        transcript.extend_from_slice(&id);
        transcript.extend_from_slice(nonce);
        transcript.extend_from_slice(&sha512_256(&[evidence]));
        let signed_by = |key: &[u8]| ident::verify(key, ATTEST_LABEL, &transcript, sig).is_ok();
        match e.state {
            State::Revoked => Ok(Attest::Revoked),
            State::Pending | State::Suspended => {
                // Only the key that enrolled learns the state; anyone else
                // racing the same code gets nothing.
                Ok(if !signed_by(&e.identity) {
                    Attest::Denied
                } else if e.state == State::Pending {
                    Attest::NeedsApproval
                } else {
                    Attest::Suspended
                })
            }
            State::Waiting => {
                // evidence = code(32) | identity(65) | kem(1216) | TPM part
                let kem_end = CODE_LEN + ident::PUBLIC_LEN + e2e::PUBLIC_KEY_LEN;
                let (Some(code), Some(identity), Some(kem), Some(rest)) = (
                    evidence.get(..CODE_LEN),
                    evidence.get(CODE_LEN..CODE_LEN + ident::PUBLIC_LEN),
                    evidence.get(CODE_LEN + ident::PUBLIC_LEN..kem_end),
                    evidence.get(kem_end..),
                ) else {
                    return Ok(Attest::Denied);
                };
                let code_ok = crypto::ct_eq(
                    &sha512_256(&[b"openvault/enroll-code/v1", code]),
                    &e.code_hash,
                );
                if !code_ok || lapsed(e.code_expires, now, CODE_SECS) || !signed_by(identity) {
                    return Ok(Attest::Denied);
                }
                let tpm = match &tpm_ev {
                    None if rest.is_empty() => None,
                    None => return Ok(Attest::Denied),
                    Some(ev) => match self
                        .tpm_enroll(v, nonce, identity, rest, ev, evidence, activation, now)?
                    {
                        Ok(rec) => Some(rec),
                        Err(reply) => return Ok(reply),
                    },
                };
                e.identity = identity.to_vec();
                e.kem = kem.to_vec();
                e.code_hash = [0; 32];
                e.state = State::Pending;
                e.tpm = tpm;
                e.review_nonce = crypto::rng::array();
                save(v, &e, now)?;
                Ok(Attest::NeedsApproval)
            }
            State::Active => {
                if !evidence.is_empty() || !activation.is_empty() || !signed_by(&e.identity) {
                    return Ok(Attest::Denied);
                }
                let Some(t) = e.tpm.as_mut() else {
                    // A software-key host renews with possession only.
                    if tpm_ev.is_some() {
                        return Ok(Attest::Denied);
                    }
                    return Ok(Attest::Cert(v.issue_agent(&e.id, &e.identity, now)?));
                };
                // Possession alone is a downgrade: refused, state unchanged.
                let Some(ev) = tpm_ev.as_ref() else {
                    return Ok(Attest::Denied);
                };
                match self.renew_tpm(v, t, nonce, ev, now)? {
                    Renewal::Unavailable => Ok(Attest::Denied),
                    Renewal::Passed => {
                        save(v, &e, now)?;
                        Ok(Attest::Cert(v.issue_agent(&e.id, &e.identity, now)?))
                    }
                    Renewal::Failed => {
                        e.state = State::Suspended;
                        e.review_nonce = crypto::rng::array();
                        save(v, &e, now)?;
                        Ok(Attest::Suspended)
                    }
                }
            }
        }
    }

    /// TPM first enrollment after the code and identity signature checked:
    /// the evidence checks, then credential activation. `Err` is the reply
    /// to send instead of recording the host.
    #[allow(clippy::too_many_arguments)]
    fn tpm_enroll<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        nonce: &[u8; 32],
        identity: &[u8],
        tpm_part: &[u8],
        ev: &TpmEvidence,
        evidence: &[u8],
        activation: &[u8],
        now: u64,
    ) -> Result<Result<TpmRecord, Attest>, ServiceError> {
        let Ok(part) = TpmEnrollment::decode(tpm_part) else {
            return Ok(Err(Attest::Denied));
        };
        let Ok(checked) = self.checker.enrollment(nonce, identity, &part, ev) else {
            return Ok(Err(Attest::Denied));
        };
        // Credential activation proves the AK and the identity key live in
        // the TPM that holds this EK (N43): one credential per key, each
        // bound to its name; the host returns both. Stateless: derived from
        // the nonce and the evidence, so the second round needs nothing
        // stored.
        let creds = [
            self.credential(b"openvault/activate/ak/v1", nonce, evidence),
            self.credential(b"openvault/activate/ident/v1", nonce, evidence),
        ];
        if activation.is_empty() {
            let make = |name: &[u8; 34], cred: &[u8; 32]| {
                crypto::tpm::make_credential(&checked.ek, name, cred).map(|c| {
                    proto::tpm::CredentialBlob {
                        id_object: c.id_object,
                        secret: c.encrypted_secret,
                    }
                })
            };
            let (Ok(ak), Ok(ident)) = (
                make(&checked.ak_name, &creds[0]),
                make(&checked.ident_name, &creds[1]),
            ) else {
                return Ok(Err(Attest::Denied));
            };
            let mut out = Vec::new();
            return Ok(Err(
                match (proto::tpm::CredentialPair { ak, ident }).encode(&mut out) {
                    Ok(()) => Attest::Credential(out),
                    Err(_) => Attest::Denied,
                },
            ));
        }
        if !crypto::ct_eq(activation, &creds.concat()) {
            return Ok(Err(Attest::Denied));
        }
        let bundle = ekca(v)?;
        let trusted = self
            .checker
            .ek_trusted(&part.ek_cert, &part.ek_public, &bundle, now);
        Ok(Ok(TpmRecord {
            ek_public: part.ek_public,
            ak_public: part.ak_public,
            ek_cert: part.ek_cert,
            golden_mask: checked.golden.mask,
            golden: checked.golden.digest,
            checked: if trusted { Tier::T1 } else { Tier::T3 },
            seen: None,
        }))
    }

    /// A TPM host's renewal quote: it must match the golden PCRs. The
    /// identity key signed the response, so a failure is the host itself
    /// (changed boot state, or its key used without its TPM): records what
    /// was quoted for the admin. On success, re-checks the EK certificate
    /// (the trusted bundle may have changed).
    fn renew_tpm<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        rec: &mut TpmRecord,
        nonce: &[u8; 32],
        ev: &TpmEvidence,
        now: u64,
    ) -> Result<Renewal, ServiceError> {
        match self.checker.quote(nonce, &rec.ak_public, ev) {
            Err(tpm_attest::Reject::Unavailable) => Ok(Renewal::Unavailable),
            Ok(q) if q.mask == rec.golden_mask && crypto::ct_eq(&q.digest, &rec.golden) => {
                let bundle = ekca(v)?;
                let trusted = self
                    .checker
                    .ek_trusted(&rec.ek_cert, &rec.ek_public, &bundle, now);
                rec.checked = if trusted { Tier::T1 } else { Tier::T3 };
                Ok(Renewal::Passed)
            }
            other => {
                rec.seen = Some(other.map_or([0; 32], |q| q.digest));
                Ok(Renewal::Failed)
            }
        }
    }

    /// A credential a TPM enrollment must recover, under `label` (one per
    /// key).
    fn credential(&self, label: &[u8], nonce: &[u8; 32], evidence: &[u8]) -> [u8; 32] {
        crypto::hash::hmac_sha256(
            self.nonce_key.as_slice(),
            &[label, nonce, &sha512_256(&[evidence])],
        )
    }

    /// Replace the trusted EK CA bundle (admin). Signed and kept fresh like a
    /// policy push; every certificate in it must parse.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] for a bad bundle; [`ServiceError::Stale`]
    /// for an issue time outside the window or not newer than the stored
    /// one; [`ServiceError::AdminAuth`]; vault errors.
    pub fn push_ekca<S: Storage>(
        v: &mut Vault<S>,
        bundle: &[u8],
        issued_at: u64,
        auth: &AdminAuth,
        now: u64,
    ) -> Result<(), ServiceError> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let mut n = 0usize;
        for c in CertificateDer::pem_slice_iter(bundle) {
            let c = c.map_err(|_| ServiceError::Policy)?;
            webpki::anchor_from_trusted_cert(&c).map_err(|_| ServiceError::Policy)?;
            n = n.saturating_add(1);
        }
        if n == 0 && !bundle.is_empty() {
            return Err(ServiceError::Policy);
        }
        v.verify_admin(
            auth,
            adminsig::EKCA_LABEL,
            &adminsig::ekca_message(issued_at, bundle),
            now,
        )?;
        let name = SecretName::new(EKCA_NAME).map_err(|_| ServiceError::Policy)?;
        let last = match v.latest_version(&name) {
            Some(ver) => {
                let s = v.get(&name, Some(ver))?;
                let t = s.value.as_slice().get(..8).ok_or(ServiceError::Policy)?;
                u64::from_be_bytes(t.try_into().map_err(|_| ServiceError::Policy)?)
            }
            None => 0,
        };
        if issued_at <= last
            || issued_at > now.saturating_add(POLICY_CLOCK_SKEW)
            || issued_at < now.saturating_sub(POLICY_CLOCK_SKEW)
        {
            return Err(ServiceError::Stale);
        }
        let mut rec = issued_at.to_be_bytes().to_vec();
        rec.extend_from_slice(bundle);
        v.put(&name, &rec, [0; 32], now).map(drop)
    }

    /// The first admin's half of a policy push (two-person, M3 step 6):
    /// the admin's signature must cover the policy's hash and an issue time
    /// later than the stored policy's (no replay of an older signed policy)
    /// and within [`POLICY_CLOCK_SKEW`] of now (a frontend can't hold it
    /// back). The policy process then checks that it parses and grants no
    /// `sys/` secret. Returns the admin's name and the names whose grants
    /// would change. Nothing is stored.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] for a bad policy or issue time;
    /// [`ServiceError::AdminAuth`]; vault errors.
    pub fn policy_request<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        text: &[u8],
        issued_at: u64,
        auth: &AdminAuth,
        now: u64,
    ) -> Result<(crate::service::AdminId, Vec<SecretName>), ServiceError> {
        // The signature first: the policy process only ever parses
        // admin-signed text.
        let admin = v.verify_admin_id(
            auth,
            adminsig::POLICY_LABEL,
            &adminsig::policy_message(issued_at, text),
            now,
        )?;
        if issued_at > now.saturating_add(POLICY_CLOCK_SKEW)
            || issued_at < now.saturating_sub(POLICY_CLOCK_SKEW)
        {
            return Err(ServiceError::Stale);
        }
        self.after_stored(v, issued_at)?;
        let changed = self.authz.check(text).map_err(|e| {
            if e == authz::Reject::Unavailable {
                self.synced = Synced::Unknown;
            }
            ServiceError::Policy
        })?;
        Ok((admin, changed))
    }

    /// The approved half: store `text` as the policy and make it current.
    /// Its signature and freshness were checked by
    /// [`Agents::policy_request`]; it must still be newer than the stored
    /// policy. Returns the names whose grants changed, so agents can drop
    /// them.
    ///
    /// # Errors
    /// [`ServiceError::Stale`] for a policy not newer than the stored one;
    /// [`ServiceError::Policy`] for a bad one; vault errors.
    pub fn apply_policy<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        text: &[u8],
        issued_at: u64,
        now: u64,
    ) -> Result<Vec<SecretName>, ServiceError> {
        let name = self.after_stored(v, issued_at)?;
        let changed = self.authz.load(text).map_err(|e| {
            if e == authz::Reject::Unavailable {
                self.synced = Synced::Unknown;
            }
            ServiceError::Policy
        })?;
        // It now holds a policy that is not stored yet.
        self.synced = Synced::Unknown;
        let mut rec = issued_at.to_be_bytes().to_vec();
        rec.extend_from_slice(text);
        let version = v.put(&name, &rec, [0; 32], now)?;
        self.synced = Synced::Version(version);
        Ok(changed)
    }

    /// Refuse a policy not newer than the stored one (rollback), and bring
    /// the policy process up to the stored one so it diffs against it.
    fn after_stored<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        issued_at: u64,
    ) -> Result<SecretName, ServiceError> {
        let name = SecretName::new(POLICY_NAME).map_err(|_| ServiceError::Policy)?;
        match v.latest_version(&name) {
            Some(ver) => {
                let (last, old) = stored_policy(v, &name, ver)?;
                if issued_at <= last {
                    return Err(ServiceError::Stale);
                }
                self.sync_to(Some(ver), &old)?;
            }
            None => self.sync_to(None, &[])?,
        }
        Ok(name)
    }

    /// Check `text` against the stored policy without applying it: the
    /// names whose grants would change.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] if it doesn't parse, or the policy process
    /// can't answer; vault errors.
    pub fn check_policy<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        text: &[u8],
    ) -> Result<Vec<SecretName>, ServiceError> {
        self.sync(v)?;
        self.authz.check(text).map_err(|e| {
            if e == authz::Reject::Unavailable {
                self.synced = Synced::Unknown;
            }
            ServiceError::Policy
        })
    }

    /// Both halves at once, for tests of the single-admin parts.
    #[cfg(test)]
    pub(crate) fn push_policy<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        text: &[u8],
        issued_at: u64,
        auth: &AdminAuth,
        now: u64,
    ) -> Result<Vec<SecretName>, ServiceError> {
        self.policy_request(v, text, issued_at, auth, now)?;
        self.apply_policy(v, text, issued_at, now)
    }

    /// Forget which policy the policy process holds, so the next request
    /// loads the stored one (after a restore, a version number may mean
    /// other text).
    pub fn forget_policy_sync(&mut self) {
        self.synced = Synced::Unknown;
    }

    /// Make the policy process hold record `ver` (whose text is `text`),
    /// or the empty policy for `None`.
    fn sync_to(&mut self, ver: Option<u64>, text: &[u8]) -> Result<(), ServiceError> {
        let want = ver.map_or(Synced::Empty, Synced::Version);
        if self.synced == want {
            return Ok(());
        }
        self.synced = Synced::Unknown;
        self.authz.load(text).map_err(|_| ServiceError::Policy)?;
        self.synced = want;
        Ok(())
    }

    /// Bring the policy process up to the stored policy.
    fn sync<S: Storage>(&mut self, v: &mut Vault<S>) -> Result<(), ServiceError> {
        let name = SecretName::new(POLICY_NAME).map_err(|_| ServiceError::Policy)?;
        match v.latest_version(&name) {
            None => self.sync_to(None, &[]),
            Some(ver) if self.synced == Synced::Version(ver) => Ok(()),
            Some(ver) => {
                let (_, text) = stored_policy(v, &name, ver)?;
                self.sync_to(Some(ver), &text)
            }
        }
    }

    /// Handle `FETCH` from agent `id` for `name`, on behalf of the local
    /// caller the agent identified. The vault decides; default deny.
    ///
    /// # Errors
    /// Vault errors (store, keeper).
    #[allow(clippy::too_many_arguments)]
    pub fn fetch<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        id: &[u8; 16],
        request_id: &[u8; 16],
        name: &SecretName,
        version: Option<u64>,
        account: &str,
        exe_path: &str,
        now: u64,
    ) -> Result<Fetched, ServiceError> {
        let Some(e) = load(v, id)? else {
            return Ok(Fetched::Denied);
        };
        match e.state {
            State::Active => {}
            State::Revoked => return Ok(Fetched::Revoked),
            State::Waiting | State::Pending | State::Suspended => return Ok(Fetched::Denied),
        }
        if is_reserved(name.as_str()) {
            return Ok(Fetched::Denied);
        }
        let Some(tier) = e.tier() else {
            return Ok(Fetched::Denied);
        };
        let who = Requester {
            host: &e.hostname,
            tier,
            location: e.location,
            account,
            app: (!exe_path.is_empty()).then_some(exe_path),
        };
        // A policy process that can't answer, or can't be brought up to
        // date, denies.
        if self.sync(v).is_err() {
            return Ok(Fetched::Denied);
        }
        let Ok(Some(lease)) = self.authz.authorize(name, &who) else {
            return Ok(Fetched::Denied);
        };
        // Agents get the latest live version only: an older version (say a
        // rotated-out leaked credential) or a deleted secret is not served.
        let Some(latest) = v.latest_version(name) else {
            return Ok(Fetched::Denied);
        };
        if version.is_some_and(|want| want != latest) {
            return Ok(Fetched::Denied);
        }
        let secret = match v.get(name, Some(latest)) {
            Ok(s) => s,
            Err(ServiceError::NotFound) => return Ok(Fetched::Denied),
            Err(err) => return Err(err),
        };
        let ctx = e2e::Context {
            request_id,
            enrollment_id: id,
            name: name.as_str(),
            version: secret.version,
        };
        let wrapped = e2e::seal_to_agent(&e.kem, &ctx, secret.value.as_slice()).map_err(|_| {
            ServiceError::Keeper(crate::keeper::KeeperError::Crypto(
                crypto::Error::IntegrityFault,
            ))
        })?;
        Ok(Fetched::Secret {
            version: secret.version,
            wrapped,
            soft_expiry: now.saturating_add(lease.soft),
            hard_expiry: now.saturating_add(lease.hard),
        })
    }
}

/// The stored policy record `ver`: `issued_at (u64) | text`. Only the
/// issue time is read here; the text goes to the policy process.
fn stored_policy<S: Storage>(
    v: &mut Vault<S>,
    name: &SecretName,
    ver: u64,
) -> Result<(u64, Zeroizing<Vec<u8>>), ServiceError> {
    let s = v.get(name, Some(ver))?;
    let (t, text) = s
        .value
        .as_slice()
        .split_at_checked(8)
        .ok_or(ServiceError::Policy)?;
    let issued_at = u64::from_be_bytes(t.try_into().map_err(|_| ServiceError::Policy)?);
    Ok((issued_at, Zeroizing::new(text.to_vec())))
}

fn load<S: Storage>(v: &mut Vault<S>, id: &[u8; 16]) -> Result<Option<Enrollment>, ServiceError> {
    let name = record_name(id)?;
    match v.get(&name, None) {
        Ok(s) => {
            let e = Enrollment::decode(s.value.as_slice())?;
            if e.id != *id {
                return Err(ServiceError::Store(StoreError::Corrupt));
            }
            Ok(Some(e))
        }
        Err(ServiceError::NotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

/// How a TPM host's renewal check came out.
enum Renewal {
    /// The quote matches the golden PCRs.
    Passed,
    /// It doesn't: suspend.
    Failed,
    /// The attest process couldn't answer: refuse, change nothing.
    Unavailable,
}

/// The trusted EK CA bundle (PEM), or empty.
fn ekca<S: Storage>(v: &mut Vault<S>) -> Result<Vec<u8>, ServiceError> {
    let name = SecretName::new(EKCA_NAME).map_err(|_| ServiceError::Policy)?;
    match v.get(&name, None) {
        Ok(s) => Ok(s.value.as_slice().get(8..).unwrap_or_default().to_vec()),
        Err(ServiceError::NotFound) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

fn save<S: Storage>(v: &mut Vault<S>, e: &Enrollment, now: u64) -> Result<(), ServiceError> {
    let name = record_name(&e.id)?;
    let bytes = Zeroizing::new(e.encode()?);
    v.put(&name, &bytes, [0; 32], now).map(drop)
}

fn all<S: Storage>(v: &mut Vault<S>) -> Result<Vec<Enrollment>, ServiceError> {
    let mut out = Vec::new();
    for (name, _) in v.list(ENROLL_PREFIX)? {
        let s = v.get(&name, None)?;
        out.push(Enrollment::decode(s.value.as_slice())?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
