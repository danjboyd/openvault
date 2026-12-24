//! Vault protocol messages (agent or vaultctl to vaultd, over TLS 1.3).
//!
//! Every message starts with the 16-byte [`RequestId`]: requests carry a fresh
//! one, and each response echoes the request it answers, so one connection can
//! multiplex many requests.

use zeroize::Zeroizing;

use crate::codec::{
    Reader, SecretBytes, put_blob, put_bool, put_count, put_opt_u64, put_string, put_u8, put_u16,
    put_u32, put_u64,
};
use crate::frame::{self, MsgType, Protocol};
use crate::{MAX_PAYLOAD, MAX_SECRET, Message, ProtoError, RequestId, SecretName};

/// Error codes. Errors carry a code and no detail; details go only to the
/// vault's own log (spec § Common rules).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u16);

impl ErrorCode {
    /// The request was malformed.
    pub const BAD_REQUEST: Self = Self(1);
    /// Policy denies the request.
    pub const DENIED: Self = Self(2);
    /// No such secret or version.
    pub const NOT_FOUND: Self = Self(3);
    /// The vault is sealed.
    pub const SEALED: Self = Self(4);
    /// The caller's identity is revoked.
    pub const REVOKED: Self = Self(5);
    /// The vault (or, for the local protocol, the agent's upstream) is
    /// unreachable or not serving.
    pub const UNAVAILABLE: Self = Self(6);
    /// An internal check failed.
    pub const INTERNAL: Self = Self(7);
    /// The operation needs a second admin's approval; see `AdminPendingOp`.
    pub const NEEDS_APPROVAL: Self = Self(8);
    /// The caller's clock skew or attestation evidence is unacceptable.
    pub const ATTESTATION_FAILED: Self = Self(9);
    /// Unseal refused: a rollback witness has seen a newer database root
    /// than this vault holds (spec § Integrity, "Rollback").
    pub const ROLLED_BACK: Self = Self(10);
    /// Unseal refused: no rollback witness could be reached (DECISIONS N40).
    pub const NO_WITNESS: Self = Self(11);
    /// The admin already has the most pending operations the vault allows
    /// (`MAX_PENDING_PER_ADMIN`): approve, cancel or let some expire first.
    pub const TOO_MANY_PENDING: Self = Self(12);
    /// The signed request is stale: outside the clock window, already
    /// submitted, or (for a policy) not newer than the policy in force.
    pub const STALE: Self = Self(13);
}

/// Trust tiers (spec § Trust tiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Hardware root of trust, boot state verified.
    T1,
    /// Virtual root of trust on an attested host, or a confidential VM.
    T2,
    /// Hardware-bound key, posture not verifiable.
    T3,
}

impl Tier {
    /// Wire code (1, 2, 3).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::T1 => 1,
            Self::T2 => 2,
            Self::T3 => 3,
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        match r.u8()? {
            1 => Ok(Self::T1),
            2 => Ok(Self::T2),
            3 => Ok(Self::T3),
            _ => Err(ProtoError::BadValue),
        }
    }
}

/// Kind of attestation evidence in an `ATTEST_RESPONSE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    /// TPM 2.0 quote plus event log.
    TpmQuote,
    /// Reference to an Apple MDM managed device attestation.
    MdmAttestation,
    /// Proof of key possession only (T3).
    Possession,
}

impl EvidenceKind {
    fn code(self) -> u8 {
        match self {
            Self::TpmQuote => 1,
            Self::MdmAttestation => 2,
            Self::Possession => 3,
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        match r.u8()? {
            1 => Ok(Self::TpmQuote),
            2 => Ok(Self::MdmAttestation),
            3 => Ok(Self::Possession),
            _ => Err(ProtoError::BadValue),
        }
    }
}

/// What an `ADMIN_UNSEAL` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsealKind {
    /// One Shamir share (quorum mode).
    Share,
    /// The HSM operator PIN (`hsm-pin` mode).
    HsmPin,
}

impl UnsealKind {
    fn code(self) -> u8 {
        match self {
            Self::Share => 1,
            Self::HsmPin => 2,
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        match r.u8()? {
            1 => Ok(Self::Share),
            2 => Ok(Self::HsmPin),
            _ => Err(ProtoError::BadValue),
        }
    }
}

/// A vault node's replication role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Serves reads and writes.
    Primary,
    /// Accepts replication; serves nothing until promoted.
    Standby,
}

impl NodeRole {
    fn code(self) -> u8 {
        match self {
            Self::Primary => 1,
            Self::Standby => 2,
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        match r.u8()? {
            1 => Ok(Self::Primary),
            2 => Ok(Self::Standby),
            _ => Err(ProtoError::BadValue),
        }
    }
}

fn read_rid(r: &mut Reader<'_>) -> Result<RequestId, ProtoError> {
    r.array()
}

fn read_opt_id(r: &mut Reader<'_>) -> Result<Option<[u8; 16]>, ProtoError> {
    if r.option_tag()? {
        Ok(Some(r.array()?))
    } else {
        Ok(None)
    }
}

fn put_opt_id(out: &mut Vec<u8>, v: Option<&[u8; 16]>) {
    match v {
        Some(id) => {
            put_bool(out, true);
            out.extend_from_slice(id);
        }
        None => put_bool(out, false),
    }
}

// ---------------------------------------------------------------------------
// Agent traffic
// ---------------------------------------------------------------------------

/// `HELLO`, agent to vault: protocol versions, agent version, enrollment ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub request_id: RequestId,
    /// Protocol versions the agent speaks.
    pub versions: Vec<u8>,
    pub agent_version: String,
    /// Absent while the host is enrolling.
    pub enrollment_id: Option<[u8; 16]>,
}

impl Message for Hello {
    const TYPE: MsgType = MsgType::Hello;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.versions.len())?;
        out.extend_from_slice(&self.versions);
        put_string(out, &self.agent_version)?;
        put_opt_id(out, self.enrollment_id.as_ref());
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let versions = r.take(n)?.to_vec();
        Ok(Self {
            request_id,
            versions,
            agent_version: r.string()?,
            enrollment_id: read_opt_id(r)?,
        })
    }
}

/// `ATTEST_CHALLENGE`, vault to agent: a fresh nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestChallenge {
    pub request_id: RequestId,
    pub nonce: [u8; 32],
}

impl Message for AttestChallenge {
    const TYPE: MsgType = MsgType::AttestChallenge;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.nonce);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            nonce: r.array()?,
        })
    }
}

/// `ATTEST_RESPONSE`, agent to vault: evidence answering a challenge.
///
/// During enrollment it also carries the identity and KEM public keys and the
/// enrollment code; on renewal those are empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestResponse {
    pub request_id: RequestId,
    pub nonce: [u8; 32],
    pub kind: EvidenceKind,
    /// TPM quote (`TPMS_ATTEST` plus signature), or MDM reference.
    pub quote: Vec<u8>,
    /// TCG event log; empty when not applicable.
    pub event_log: Vec<u8>,
    /// EK certificate or EK public key, AK public key, and credential
    /// activation material, as the attest process defines; empty on renewal.
    pub enrollment_evidence: Vec<u8>,
    /// The credential recovered with `TPM2_ActivateCredential`, answering
    /// an [`AttestCredential`]; empty otherwise.
    pub activation: Vec<u8>,
}

/// Largest [`AttestResponse::activation`].
pub const MAX_ACTIVATION: usize = 64;
/// Largest [`AttestCredential::blob`].
pub const MAX_CREDENTIAL_BLOB: usize = 1024;

/// `ATTEST_CREDENTIAL`, vault to agent during TPM enrollment: a credential
/// only the TPM holding the presented EK can recover, and only for the
/// presented AK (`TPM2_MakeCredential`). The agent answers with the same
/// `ATTEST_RESPONSE`, `activation` set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestCredential {
    pub request_id: RequestId,
    pub nonce: [u8; 32],
    /// `TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET` (`proto::tpm::CredentialBlob`).
    pub blob: Vec<u8>,
}

impl Message for AttestCredential {
    const TYPE: MsgType = MsgType::AttestCredential;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.nonce);
        put_blob(out, &self.blob, MAX_CREDENTIAL_BLOB)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            nonce: r.array()?,
            blob: r.blob(MAX_CREDENTIAL_BLOB)?.to_vec(),
        })
    }
}

impl Message for AttestResponse {
    const TYPE: MsgType = MsgType::AttestResponse;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.nonce);
        put_u8(out, self.kind.code());
        put_blob(out, &self.quote, MAX_PAYLOAD)?;
        put_blob(out, &self.event_log, MAX_PAYLOAD)?;
        put_blob(out, &self.enrollment_evidence, MAX_PAYLOAD)?;
        put_blob(out, &self.activation, MAX_ACTIVATION)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            nonce: r.array()?,
            kind: EvidenceKind::read(r)?,
            quote: r.blob_vec()?,
            event_log: r.blob_vec()?,
            enrollment_evidence: r.blob_vec()?,
            activation: r.blob(MAX_ACTIVATION)?.to_vec(),
        })
    }
}

/// `CERT_ISSUE`, vault to agent: a new 1-hour client certificate (DER).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertIssue {
    pub request_id: RequestId,
    pub cert_der: Vec<u8>,
}

impl Message for CertIssue {
    const TYPE: MsgType = MsgType::CertIssue;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_blob(out, &self.cert_der, MAX_PAYLOAD)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            cert_der: r.blob_vec()?,
        })
    }
}

/// The local caller's identity as the agent observed it from the OS.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CallerClaims {
    /// Unix user name, or Windows account name or SID.
    pub account: String,
    pub app_name: String,
    pub exe_path: String,
    /// Hash of the executable; empty if the agent could not compute it.
    pub exe_hash: Vec<u8>,
}

impl CallerClaims {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        put_string(out, &self.account)?;
        put_string(out, &self.app_name)?;
        put_string(out, &self.exe_path)?;
        put_blob(out, &self.exe_hash, 64)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            account: r.string()?,
            app_name: r.string()?,
            exe_path: r.string()?,
            exe_hash: r.blob(64)?.to_vec(),
        })
    }
}

/// `FETCH`, agent to vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetch {
    pub request_id: RequestId,
    pub name: SecretName,
    /// Absent means the latest version.
    pub version: Option<u64>,
    pub claims: CallerClaims,
}

impl Message for Fetch {
    const TYPE: MsgType = MsgType::Fetch;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_opt_u64(out, self.version);
        self.claims.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            version: r.opt_u64()?,
            claims: CallerClaims::read(r)?,
        })
    }
}

/// `SECRET`, vault to agent: the secret encrypted end to end to the agent's
/// KEM key. The E2E AAD binds the request ID, enrollment ID and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    pub request_id: RequestId,
    pub name: SecretName,
    pub version: u64,
    /// Hybrid KEM ciphertext plus AEAD ciphertext, as the crypto crate
    /// defines. Ciphertext, not plaintext.
    pub wrapped: Vec<u8>,
    /// Lease soft expiry, Unix seconds.
    pub soft_expiry: u64,
    /// Lease hard expiry, Unix seconds.
    pub hard_expiry: u64,
}

impl Message for Secret {
    const TYPE: MsgType = MsgType::Secret;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_u64(out, self.version);
        put_blob(out, &self.wrapped, MAX_PAYLOAD)?;
        put_u64(out, self.soft_expiry);
        put_u64(out, self.hard_expiry);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            version: r.u64()?,
            wrapped: r.blob_vec()?,
            soft_expiry: r.u64()?,
            hard_expiry: r.u64()?,
        })
    }
}

/// One entry of an `INVALIDATE`: a name, and a version or all versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidateEntry {
    pub name: SecretName,
    /// Absent means every cached version of the name.
    pub version: Option<u64>,
}

/// `INVALIDATE`, vault to agent: purge these from the cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalidate {
    pub request_id: RequestId,
    pub entries: Vec<InvalidateEntry>,
}

impl Message for Invalidate {
    const TYPE: MsgType = MsgType::Invalidate;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            e.name.write(out)?;
            put_opt_u64(out, e.version);
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(InvalidateEntry {
                name: SecretName::read(r)?,
                version: r.opt_u64()?,
            });
        }
        Ok(Self {
            request_id,
            entries,
        })
    }
}

/// A message whose body is only a request ID.
fn encode_rid_only(rid: &RequestId, out: &mut Vec<u8>) {
    out.extend_from_slice(rid);
}

/// `REVOKED`, vault to agent: this identity is revoked; purge everything and
/// stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked {
    pub request_id: RequestId,
}

impl Message for Revoked {
    const TYPE: MsgType = MsgType::Revoked;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        encode_rid_only(&self.request_id, out);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
        })
    }
}

/// `ERROR`, vault to agent or vaultctl: a numeric code and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub request_id: RequestId,
    pub code: ErrorCode,
}

impl Message for Error {
    const TYPE: MsgType = MsgType::Error;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u16(out, self.code.0);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            code: ErrorCode(r.u16()?),
        })
    }
}

// ---------------------------------------------------------------------------
// Admin requests (vaultctl to vault)
// ---------------------------------------------------------------------------

/// An admin request with no fields beyond its request ID.
///
/// Used for `status`, `enroll pending`, `audit verify`, `backup now`,
/// `backup verify`, `rotate-master` and `promote`; the frame type says which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminSimple {
    pub request_id: RequestId,
}

impl AdminSimple {
    fn encode_body(&self, out: &mut Vec<u8>) {
        encode_rid_only(&self.request_id, out);
    }

    fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(payload);
        let request_id = read_rid(&mut r)?;
        r.finish()?;
        Ok(Self { request_id })
    }
}

/// `ADMIN_UNSEAL`: one Shamir share or the HSM PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminUnseal {
    pub request_id: RequestId,
    pub kind: UnsealKind,
    /// The share or PIN, sealed to the keeper's unseal key with its current
    /// unseal nonce (vaultd `adminseal`).
    pub material: SecretBytes,
}

/// Largest sealed unseal material: a 1 KiB share or PIN, sealed.
pub const MAX_UNSEAL: usize = 1024 + crate::SEAL_OVERHEAD;

/// Largest sealed `put` or `rotate` value.
pub const MAX_SEALED_SECRET: usize = MAX_SECRET + crate::SEAL_OVERHEAD;

impl Message for AdminUnseal {
    const TYPE: MsgType = MsgType::AdminUnseal;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u8(out, self.kind.code());
        put_blob(out, self.material.expose(), MAX_UNSEAL)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            kind: UnsealKind::read(r)?,
            material: r.secret(MAX_UNSEAL)?,
        })
    }
}

/// `ADMIN_PUT` and `ADMIN_ROTATE`: store a new version (rotate also
/// invalidates cached copies everywhere). The frame type says which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPut {
    pub request_id: RequestId,
    pub name: SecretName,
    /// The value (at most 64 KiB) sealed to the keeper's admin seal key.
    pub value: SecretBytes,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the request (vaultd `adminseal`).
    pub auth: AdminAuth,
}

impl AdminPut {
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_blob(out, self.value.expose(), MAX_SEALED_SECRET)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            value: r.secret(MAX_SEALED_SECRET)?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }

    fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(payload);
        let m = Self::decode_body(&mut r)?;
        r.finish()?;
        Ok(m)
    }
}

/// `ADMIN_DELETE`: tombstone a secret (needs a second approval).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminDelete {
    pub request_id: RequestId,
    pub name: SecretName,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the operation (two-person, M3 step 6).
    pub auth: AdminAuth,
}

impl Message for AdminDelete {
    const TYPE: MsgType = MsgType::AdminDelete;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_LIST`: names and versions under a prefix (empty for all), in name
/// order, one page at a time: `after` is the last name of the previous page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminList {
    pub request_id: RequestId,
    pub prefix: String,
    pub after: Option<SecretName>,
}

impl Message for AdminList {
    const TYPE: MsgType = MsgType::AdminList;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_string(out, &self.prefix)?;
        put_bool(out, self.after.is_some());
        if let Some(a) = &self.after {
            a.write(out)?;
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let prefix = r.string()?;
        let after = if r.bool()? {
            Some(SecretName::read(r)?)
        } else {
            None
        };
        Ok(Self {
            request_id,
            prefix,
            after,
        })
    }
}

/// `ADMIN_GET`: break-glass admin read (off by default; second approval).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminGet {
    pub request_id: RequestId,
    pub name: SecretName,
    pub version: Option<u64>,
    /// Absent: ask for a break-glass read (two-person). Present: collect
    /// the approved read with this operation ID (the asking admin, once).
    pub op_id: Option<[u8; 16]>,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    pub auth: AdminAuth,
    /// Collect only: a one-time X-Wing public key the value is sealed to,
    /// covered by the collect signature. Empty when asking.
    pub reply_key: Vec<u8>,
}

impl Message for AdminGet {
    const TYPE: MsgType = MsgType::AdminGet;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_opt_u64(out, self.version);
        match &self.op_id {
            Some(id) => {
                put_bool(out, true);
                out.extend_from_slice(id);
            }
            None => put_bool(out, false),
        }
        put_u64(out, self.issued_at);
        self.auth.write(out)?;
        put_blob(out, &self.reply_key, crate::KEM_PUBLIC_LEN)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            version: r.opt_u64()?,
            op_id: if r.bool()? { Some(r.array()?) } else { None },
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
            reply_key: r.blob(crate::KEM_PUBLIC_LEN)?.to_vec(),
        })
    }
}

/// `ADMIN_POLICY_PUSH`: a policy file and the admin's signature over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPolicyPush {
    pub request_id: RequestId,
    /// The policy file text, as bytes (validated by the policy process).
    pub policy: Vec<u8>,
    /// When the admin signed it (Unix seconds); must exceed the stored
    /// policy's, so an old signed policy can't be replayed.
    pub issued_at: u64,
    /// The admin's signature over `issued_at` and the policy's hash.
    pub auth: AdminAuth,
}

/// An admin's own signature on a request, checked by the keeper itself (the
/// network-facing process can't forge it): the admin's certificate and an
/// ECDSA P-256 signature by its key over the operation's signing input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuth {
    /// DER admin certificate issued by the vault's CA.
    pub cert_der: Vec<u8>,
    /// DER ECDSA signature.
    pub signature: Vec<u8>,
}

/// Largest admin certificate accepted in [`AdminAuth`].
pub const MAX_ADMIN_CERT: usize = 4096;
/// Largest signature accepted in [`AdminAuth`].
pub const MAX_ADMIN_SIG: usize = 256;

impl AdminAuth {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        put_blob(out, &self.cert_der, MAX_ADMIN_CERT)?;
        put_blob(out, &self.signature, MAX_ADMIN_SIG)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            cert_der: r.blob(MAX_ADMIN_CERT)?.to_vec(),
            signature: r.blob(MAX_ADMIN_SIG)?.to_vec(),
        })
    }
}

/// `enroll approve`: approves one specific host key, by fingerprint, with
/// the admin's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEnrollApproval {
    pub request_id: RequestId,
    /// Enrollment ID.
    pub id: [u8; 16],
    /// Fingerprint of the host identity key being approved.
    pub key_fingerprint: [u8; 32],
    /// The admin's signature over `id` and `key_fingerprint`.
    pub auth: AdminAuth,
}

impl Message for AdminEnrollApproval {
    const TYPE: MsgType = MsgType::AdminEnrollApprove;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.key_fingerprint);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            id: r.array()?,
            key_fingerprint: r.array()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

impl Message for AdminPolicyPush {
    const TYPE: MsgType = MsgType::AdminPolicyPush;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_blob(out, &self.policy, MAX_PAYLOAD)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            policy: r.blob_vec()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_EKCA_PUSH`: replace the trusted EK CA bundle (PEM), signed like a
/// policy push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEkcaPush {
    pub request_id: RequestId,
    /// PEM certificates of the CAs whose EK certificates mark hardware TPMs.
    pub bundle: Vec<u8>,
    /// When the admin signed it (Unix seconds); must exceed the stored one's.
    pub issued_at: u64,
    /// The admin's signature over `issued_at` and the bundle's hash.
    pub auth: AdminAuth,
}

impl Message for AdminEkcaPush {
    const TYPE: MsgType = MsgType::AdminEkcaPush;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_blob(out, &self.bundle, MAX_PAYLOAD)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            bundle: r.blob_vec()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_ENROLL_BEGIN`: start enrolling a host, capped at a tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEnrollBegin {
    pub request_id: RequestId,
    pub hostname: String,
    pub max_tier: Tier,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the request.
    pub auth: AdminAuth,
}

impl Message for AdminEnrollBegin {
    const TYPE: MsgType = MsgType::AdminEnrollBegin;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_string(out, &self.hostname)?;
        put_u8(out, self.max_tier.code());
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            hostname: r.string()?,
            max_tier: Tier::read(r)?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// An admin request naming an enrollment or a pending operation by ID.
///
/// Used for `enroll approve`, `enroll revoke` and `approve`; the frame type
/// says which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminById {
    pub request_id: RequestId,
    pub id: [u8; 16],
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the request.
    pub auth: AdminAuth,
}

/// `ADMIN_UNSEAL_WITHOUT`: one admin's approval of one unseal with no
/// rollback witness reachable (N40). Two different admins' approvals of
/// the same root counter let the next unseal proceed without witnesses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminUnsealWithout {
    pub request_id: RequestId,
    /// The root counter the sealed vault reports (`status`): the approval
    /// is for that database only.
    pub counter: u64,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the request.
    pub auth: AdminAuth,
}

impl Message for AdminUnsealWithout {
    const TYPE: MsgType = MsgType::AdminUnsealWithout;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u64(out, self.counter);
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            counter: r.u64()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

impl AdminById {
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.id);
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(payload);
        let m = Self {
            request_id: read_rid(&mut r)?,
            id: r.array()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(&mut r)?,
        };
        r.finish()?;
        Ok(m)
    }
}

/// `ADMIN_ENROLL_MIGRATE`: pre-authorize re-enrollment of a moving host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEnrollMigrate {
    pub request_id: RequestId,
    pub old_host: String,
}

impl Message for AdminEnrollMigrate {
    const TYPE: MsgType = MsgType::AdminEnrollMigrate;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_string(out, &self.old_host)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            old_host: r.string()?,
        })
    }
}

/// `ADMIN_AUDIT_TAIL`: the last `count` audit entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuditTail {
    pub request_id: RequestId,
    pub count: u32,
}

impl Message for AdminAuditTail {
    const TYPE: MsgType = MsgType::AdminAuditTail;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u32(out, self.count);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            count: r.u32()?,
        })
    }
}

/// `ADMIN_RESTORE`: restore an older database (`--allow-rollback`; the
/// first admin's signed request, approved by a second).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminRestore {
    pub request_id: RequestId,
    /// Which backup to restore: its root counter.
    pub counter: u64,
    /// Must be set: a restore always rolls the database back.
    pub allow_rollback: bool,
    /// When the admin signed it (Unix seconds).
    pub issued_at: u64,
    /// The admin's signature over the operation.
    pub auth: AdminAuth,
}

impl Message for AdminRestore {
    const TYPE: MsgType = MsgType::AdminRestore;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u64(out, self.counter);
        put_bool(out, self.allow_rollback);
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            counter: r.u64()?,
            allow_rollback: r.bool()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_REKEY_SHARES`: change the Shamir threshold and share count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminRekeyShares {
    pub request_id: RequestId,
    pub threshold: u8,
    pub shares: u8,
}

impl Message for AdminRekeyShares {
    const TYPE: MsgType = MsgType::AdminRekeyShares;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u8(out, self.threshold);
        put_u8(out, self.shares);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            threshold: r.u8()?,
            shares: r.u8()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Admin responses (vault to vaultctl)
// ---------------------------------------------------------------------------

/// `ADMIN_OK`: the request succeeded and has nothing to return.
///
/// Its `receipt`, like those on `ADMIN_PENDING_OP`, `ADMIN_STATUS_INFO` and
/// `ADMIN_SECRET_VALUE`, is the keeper's signature over the request and this
/// reply (vaultd `adminseal::receipt_message`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminOk {
    pub request_id: RequestId,
    /// The keeper's signature over the request it carried out (vaultd
    /// `adminseal::receipt_message`); empty only from a sealed vault.
    pub receipt: Vec<u8>,
}

impl Message for AdminOk {
    const TYPE: MsgType = MsgType::AdminOk;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        encode_rid_only(&self.request_id, out);
        put_blob(out, &self.receipt, crate::RECEIPT_LEN)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            receipt: r.blob(crate::RECEIPT_LEN)?.to_vec(),
        })
    }
}

/// `ADMIN_PENDING_OP`: a second admin must run `vaultctl approve <op_id>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPendingOp {
    pub request_id: RequestId,
    pub op_id: [u8; 16],
    /// Unix seconds after which the operation lapses (24 hours).
    pub expires_at: u64,
    /// The keeper's receipt (see `AdminOk::receipt`).
    pub receipt: Vec<u8>,
}

impl Message for AdminPendingOp {
    const TYPE: MsgType = MsgType::AdminPendingOp;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.op_id);
        put_u64(out, self.expires_at);
        put_blob(out, &self.receipt, crate::RECEIPT_LEN)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            op_id: r.array()?,
            expires_at: r.u64()?,
            receipt: r.blob(crate::RECEIPT_LEN)?.to_vec(),
        })
    }
}

/// `ADMIN_APPROVE`: the second admin's signed approval of a pending
/// operation, over its ID and the review hash `ops` showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminApproveOp {
    pub request_id: RequestId,
    pub op_id: [u8; 16],
    /// Hash of the pending record being approved.
    pub review: [u8; 32],
    pub auth: AdminAuth,
}

impl Message for AdminApproveOp {
    const TYPE: MsgType = MsgType::AdminApprove;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.op_id);
        out.extend_from_slice(&self.review);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            op_id: r.array()?,
            review: r.array()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_CANCEL_OP`: the requesting admin withdraws their own pending
/// operation (freeing one of their `MAX_PENDING_PER_ADMIN` slots), signed
/// over its ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminCancelOp {
    pub request_id: RequestId,
    pub op_id: [u8; 16],
    pub auth: AdminAuth,
}

impl Message for AdminCancelOp {
    const TYPE: MsgType = MsgType::AdminCancelOp;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.op_id);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            op_id: r.array()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// One pending two-person operation, as `vaultctl ops` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOp {
    pub op_id: [u8; 16],
    /// Operation kind (1 delete, 2 policy push).
    pub kind: u8,
    /// Human-readable summary for review.
    pub summary: String,
    /// The requesting admin's name.
    pub requested_by: String,
    /// Unix seconds after which it lapses.
    pub expires_at: u64,
    /// Hash of the record under review; the approval signs it.
    pub review: [u8; 32],
}

/// `ADMIN_OP_LIST`: pending two-person operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminOpList {
    pub request_id: RequestId,
    pub entries: Vec<PendingOp>,
}

impl Message for AdminOpList {
    const TYPE: MsgType = MsgType::AdminOpList;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            out.extend_from_slice(&e.op_id);
            put_u8(out, e.kind);
            put_string(out, &e.summary)?;
            put_string(out, &e.requested_by)?;
            put_u64(out, e.expires_at);
            out.extend_from_slice(&e.review);
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(PendingOp {
                op_id: r.array()?,
                kind: r.u8()?,
                summary: r.string()?,
                requested_by: r.string()?,
                expires_at: r.u64()?,
                review: r.array()?,
            });
        }
        Ok(Self {
            request_id,
            entries,
        })
    }
}

/// `ADMIN_ADMIN_ADD`: ask to add an admin (two-person). Once approved, the
/// vault issues the certificate for `spki` and lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAdminAdd {
    pub request_id: RequestId,
    pub name: String,
    /// The new admin's P-256 public key (SPKI DER).
    pub spki: Vec<u8>,
    pub issued_at: u64,
    pub auth: AdminAuth,
}

/// Largest SPKI accepted in [`AdminAdminAdd`].
pub const MAX_ADMIN_SPKI: usize = 512;

impl Message for AdminAdminAdd {
    const TYPE: MsgType = MsgType::AdminAdminAdd;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_string(out, &self.name)?;
        put_blob(out, &self.spki, MAX_ADMIN_SPKI)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: r.string()?,
            spki: r.blob(MAX_ADMIN_SPKI)?.to_vec(),
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// `ADMIN_ADMIN_REMOVE`: ask to remove an admin (two-person).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAdminRemove {
    pub request_id: RequestId,
    pub name: String,
    pub issued_at: u64,
    pub auth: AdminAuth,
}

impl Message for AdminAdminRemove {
    const TYPE: MsgType = MsgType::AdminAdminRemove;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_string(out, &self.name)?;
        put_u64(out, self.issued_at);
        self.auth.write(out)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: r.string()?,
            issued_at: r.u64()?,
            auth: AdminAuth::read(r)?,
        })
    }
}

/// One listed admin certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEntry {
    pub name: String,
    /// SHA-256 of the certificate DER.
    pub fingerprint: [u8; 32],
    /// The certificate (public).
    pub cert_der: Vec<u8>,
}

/// `ADMIN_ADMINS`: the admin allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAdmins {
    pub request_id: RequestId,
    pub entries: Vec<AdminEntry>,
}

impl Message for AdminAdmins {
    const TYPE: MsgType = MsgType::AdminAdmins;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            put_string(out, &e.name)?;
            out.extend_from_slice(&e.fingerprint);
            put_blob(out, &e.cert_der, MAX_ADMIN_CERT)?;
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(AdminEntry {
                name: r.string()?,
                fingerprint: r.array()?,
                cert_der: r.blob(MAX_ADMIN_CERT)?.to_vec(),
            });
        }
        Ok(Self {
            request_id,
            entries,
        })
    }
}

/// `ADMIN_OP_GET`: fetch one pending operation's record, to review it
/// before approving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminOpGet {
    pub request_id: RequestId,
    pub op_id: [u8; 16],
}

impl Message for AdminOpGet {
    const TYPE: MsgType = MsgType::AdminOpGet;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.op_id);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            op_id: r.array()?,
        })
    }
}

/// `ADMIN_OP_RECORD`: a pending operation's stored record, which the
/// approver decodes and hashes itself, and the vault's summary of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminOpRecord {
    pub request_id: RequestId,
    pub record: Vec<u8>,
    pub summary: String,
}

impl Message for AdminOpRecord {
    const TYPE: MsgType = MsgType::AdminOpRecord;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_blob(out, &self.record, MAX_PAYLOAD)?;
        put_string(out, &self.summary)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            record: r.blob(MAX_PAYLOAD)?.to_vec(),
            summary: r.string()?,
        })
    }
}

/// Largest record a replication message carries (a 64 KiB secret, sealed,
/// with its header; vaultd checks its own record limit fits).
pub const MAX_REPL_RECORD: usize = 72 * 1024;
/// Largest signed root a replication message carries.
pub const MAX_REPL_ROOT: usize = 8192;

/// `REPL_HELLO`: the primary asks where the standby stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplHello {
    pub request_id: RequestId,
}

impl Message for ReplHello {
    const TYPE: MsgType = MsgType::ReplHello;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
        })
    }
}

/// `REPL_APPEND`: one record for the standby, at `index` (its tree size).
/// `catchup` marks a record of a catch-up begun by `REPL_ROOT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplAppend {
    pub request_id: RequestId,
    pub index: u64,
    pub catchup: bool,
    /// The encoded record (ciphertext).
    pub record: Vec<u8>,
}

impl Message for ReplAppend {
    const TYPE: MsgType = MsgType::ReplAppend;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u64(out, self.index);
        put_bool(out, self.catchup);
        put_blob(out, &self.record, MAX_REPL_RECORD)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            index: r.u64()?,
            catchup: r.bool()?,
            record: r.blob(MAX_REPL_RECORD)?.to_vec(),
        })
    }
}

/// What a `REPL_ROOT` asks of the standby.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplPhase {
    /// Commit this root over the record just appended (counter + 1).
    Commit,
    /// Begin a catch-up to this root; its records follow.
    CatchupBegin,
    /// Finish the catch-up begun with this root.
    CatchupFinish,
}

impl ReplPhase {
    const fn code(self) -> u8 {
        match self {
            Self::Commit => 1,
            Self::CatchupBegin => 2,
            Self::CatchupFinish => 3,
        }
    }

    const fn from_code(c: u8) -> Result<Self, ProtoError> {
        match c {
            1 => Ok(Self::Commit),
            2 => Ok(Self::CatchupBegin),
            3 => Ok(Self::CatchupFinish),
            _ => Err(ProtoError::BadValue),
        }
    }
}

/// `REPL_ROOT`: a signed root for the standby, as `phase` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplRoot {
    pub request_id: RequestId,
    pub phase: ReplPhase,
    /// The encoded signed root.
    pub root: Vec<u8>,
}

impl Message for ReplRoot {
    const TYPE: MsgType = MsgType::ReplRoot;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u8(out, self.phase.code());
        put_blob(out, &self.root, MAX_REPL_ROOT)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            phase: ReplPhase::from_code(r.u8()?)?,
            root: r.blob(MAX_REPL_ROOT)?.to_vec(),
        })
    }
}

/// `REPL_STATE`: where the standby stands: its tree (pending records
/// included) and its committed signed root (empty if none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplState {
    pub request_id: RequestId,
    pub tree_size: u64,
    pub merkle_root: [u8; 32],
    pub root: Vec<u8>,
}

impl Message for ReplState {
    const TYPE: MsgType = MsgType::ReplState;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_u64(out, self.tree_size);
        out.extend_from_slice(&self.merkle_root);
        put_blob(out, &self.root, MAX_REPL_ROOT)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            tree_size: r.u64()?,
            merkle_root: r.array::<32>()?,
            root: r.blob(MAX_REPL_ROOT)?.to_vec(),
        })
    }
}

/// `ADMIN_STATUS_INFO`: sealed state, role, counter, last scrub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminStatusInfo {
    pub request_id: RequestId,
    pub sealed: bool,
    pub role: NodeRole,
    /// The signed database root's monotonic counter.
    pub counter: u64,
    /// Unix seconds of the last completed scrub; 0 if never.
    pub last_scrub: u64,
    /// While sealed: the nonce unseal shares must be sealed with (new at
    /// each keeper start). Zero when unsealed.
    pub unseal_nonce: [u8; 16],
    /// The keeper's receipt; empty while sealed (no signing key yet).
    pub receipt: Vec<u8>,
    /// A primary's standby: `None` without one; `Some(true)` when it is
    /// known to hold the primary's root, `Some(false)` when it is behind
    /// or unreachable (the next write catches it up or is refused).
    pub standby_current: Option<bool>,
}

impl Message for AdminStatusInfo {
    const TYPE: MsgType = MsgType::AdminStatusInfo;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_bool(out, self.sealed);
        put_u8(out, self.role.code());
        put_u64(out, self.counter);
        put_u64(out, self.last_scrub);
        out.extend_from_slice(&self.unseal_nonce);
        put_blob(out, &self.receipt, crate::RECEIPT_LEN)?;
        put_u8(
            out,
            match self.standby_current {
                None => 0,
                Some(true) => 1,
                Some(false) => 2,
            },
        );
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            sealed: r.bool()?,
            role: NodeRole::read(r)?,
            counter: r.u64()?,
            last_scrub: r.u64()?,
            unseal_nonce: r.array()?,
            receipt: r.blob(crate::RECEIPT_LEN)?.to_vec(),
            standby_current: match r.u8()? {
                0 => None,
                1 => Some(true),
                2 => Some(false),
                _ => return Err(ProtoError::BadValue),
            },
        })
    }
}

/// One entry of an `ADMIN_LIST_RESULT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    pub name: SecretName,
    pub latest_version: u64,
}

/// `ADMIN_LIST_RESULT`: names and versions only, never values. `more` says
/// another page follows (ask again with `after` = the last name here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminListResult {
    pub request_id: RequestId,
    pub entries: Vec<ListEntry>,
    pub more: bool,
}

impl Message for AdminListResult {
    const TYPE: MsgType = MsgType::AdminListResult;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            e.name.write(out)?;
            put_u64(out, e.latest_version);
        }
        put_bool(out, self.more);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(ListEntry {
                name: SecretName::read(r)?,
                latest_version: r.u64()?,
            });
        }
        let more = r.bool()?;
        Ok(Self {
            request_id,
            entries,
            more,
        })
    }
}

/// `ADMIN_SECRET_VALUE`: the answer to a break-glass `ADMIN_GET`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminSecretValue {
    pub request_id: RequestId,
    pub name: SecretName,
    pub version: u64,
    /// The value, sealed to the collect request's reply key.
    pub value: SecretBytes,
    /// The keeper's receipt (see `AdminOk::receipt`).
    pub receipt: Vec<u8>,
}

impl Message for AdminSecretValue {
    const TYPE: MsgType = MsgType::AdminSecretValue;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        self.name.write(out)?;
        put_u64(out, self.version);
        put_blob(out, self.value.expose(), MAX_SEALED_SECRET)?;
        put_blob(out, &self.receipt, crate::RECEIPT_LEN)
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            name: SecretName::read(r)?,
            version: r.u64()?,
            value: r.secret(MAX_SEALED_SECRET)?,
            receipt: r.blob(crate::RECEIPT_LEN)?.to_vec(),
        })
    }
}

/// `ADMIN_ENROLL_CODE`: the one-time enrollment code (valid 15 minutes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEnrollCode {
    pub request_id: RequestId,
    pub enrollment_id: [u8; 16],
    /// The one-time code. Treated as secret.
    pub code: SecretBytes,
    pub expires_at: u64,
}

impl Message for AdminEnrollCode {
    const TYPE: MsgType = MsgType::AdminEnrollCode;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.enrollment_id);
        put_blob(out, self.code.expose(), 256)?;
        put_u64(out, self.expires_at);
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        Ok(Self {
            request_id: read_rid(r)?,
            enrollment_id: r.array()?,
            code: r.secret(256)?,
            expires_at: r.u64()?,
        })
    }
}

/// One host awaiting enrollment approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEnrollment {
    pub enrollment_id: [u8; 16],
    pub hostname: String,
    /// Fingerprint of the submitted host identity key; the admin checks it
    /// against what the host printed before approving.
    pub key_fingerprint: [u8; 32],
    pub max_tier: Tier,
    /// The tier the evidence supports; absent if it supports none.
    pub evidence_tier: Option<Tier>,
    /// Human-readable evidence summary for review (EK, AK, PCRs, OS).
    pub summary: String,
    /// Hash of the record under review; the admin's approval signs it.
    pub review: [u8; 32],
}

/// `ADMIN_ENROLL_LIST`: hosts awaiting approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminEnrollList {
    pub request_id: RequestId,
    pub entries: Vec<PendingEnrollment>,
}

impl Message for AdminEnrollList {
    const TYPE: MsgType = MsgType::AdminEnrollList;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            out.extend_from_slice(&e.enrollment_id);
            put_string(out, &e.hostname)?;
            out.extend_from_slice(&e.key_fingerprint);
            put_u8(out, e.max_tier.code());
            match e.evidence_tier {
                Some(t) => {
                    put_bool(out, true);
                    put_u8(out, t.code());
                }
                None => put_bool(out, false),
            }
            put_string(out, &e.summary)?;
            out.extend_from_slice(&e.review);
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            let enrollment_id = r.array()?;
            let hostname = r.string()?;
            let key_fingerprint = r.array()?;
            let max_tier = Tier::read(r)?;
            let evidence_tier = if r.option_tag()? {
                Some(Tier::read(r)?)
            } else {
                None
            };
            entries.push(PendingEnrollment {
                enrollment_id,
                hostname,
                key_fingerprint,
                max_tier,
                evidence_tier,
                summary: r.string()?,
                review: r.array()?,
            });
        }
        Ok(Self {
            request_id,
            entries,
        })
    }
}

/// `ADMIN_AUDIT_ENTRIES`: serialized, signed audit entries (format owned by
/// the logger), or the result of `audit verify` as a single entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuditEntries {
    pub request_id: RequestId,
    pub entries: Vec<Vec<u8>>,
}

impl Message for AdminAuditEntries {
    const TYPE: MsgType = MsgType::AdminAuditEntries;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        out.extend_from_slice(&self.request_id);
        put_count(out, self.entries.len())?;
        for e in &self.entries {
            put_blob(out, e, MAX_PAYLOAD)?;
        }
        Ok(())
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, ProtoError> {
        let request_id = read_rid(r)?;
        let n = r.count()?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(r.blob_vec()?);
        }
        Ok(Self {
            request_id,
            entries,
        })
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Any vault-protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultMsg {
    Hello(Hello),
    AttestChallenge(AttestChallenge),
    AttestResponse(AttestResponse),
    CertIssue(CertIssue),
    Fetch(Fetch),
    Secret(Secret),
    Invalidate(Invalidate),
    Revoked(Revoked),
    Error(Error),
    AttestCredential(AttestCredential),
    AdminStatus(AdminSimple),
    AdminUnseal(AdminUnseal),
    AdminPut(AdminPut),
    AdminRotate(AdminPut),
    AdminDelete(AdminDelete),
    AdminList(AdminList),
    AdminGet(AdminGet),
    AdminPolicyPush(AdminPolicyPush),
    AdminEkcaPush(AdminEkcaPush),
    AdminEnrollBegin(AdminEnrollBegin),
    AdminEnrollPending(AdminSimple),
    AdminEnrollApprove(AdminEnrollApproval),
    AdminEnrollRevoke(AdminById),
    AdminEnrollMigrate(AdminEnrollMigrate),
    AdminApprove(AdminApproveOp),
    AdminCancelOp(AdminCancelOp),
    AdminOpsPending(AdminSimple),
    AdminAdminAdd(AdminAdminAdd),
    AdminAdminRemove(AdminAdminRemove),
    AdminAdminList(AdminSimple),
    AdminAuditTail(AdminAuditTail),
    AdminAuditVerify(AdminSimple),
    AdminBackupNow(AdminSimple),
    AdminBackupVerify(AdminSimple),
    AdminRestore(AdminRestore),
    AdminRekeyShares(AdminRekeyShares),
    AdminRotateMaster(AdminSimple),
    /// Signed by the admin; `id` is zero. Two different admins make a
    /// standby the primary (N44).
    AdminPromote(AdminById),
    AdminUnsealWithout(AdminUnsealWithout),
    AdminOk(AdminOk),
    AdminPendingOp(AdminPendingOp),
    AdminStatusInfo(AdminStatusInfo),
    AdminListResult(AdminListResult),
    AdminSecretValue(AdminSecretValue),
    AdminEnrollCode(AdminEnrollCode),
    AdminEnrollList(AdminEnrollList),
    AdminOpList(AdminOpList),
    AdminAdmins(AdminAdmins),
    AdminOpGet(AdminOpGet),
    AdminOpRecord(AdminOpRecord),
    AdminAuditEntries(AdminAuditEntries),
    ReplHello(ReplHello),
    ReplAppend(ReplAppend),
    ReplRoot(ReplRoot),
    ReplState(ReplState),
}

impl VaultMsg {
    /// The frame type code for this message.
    #[must_use]
    pub fn msg_type(&self) -> MsgType {
        match self {
            Self::Hello(_) => MsgType::Hello,
            Self::AttestChallenge(_) => MsgType::AttestChallenge,
            Self::AttestResponse(_) => MsgType::AttestResponse,
            Self::CertIssue(_) => MsgType::CertIssue,
            Self::Fetch(_) => MsgType::Fetch,
            Self::Secret(_) => MsgType::Secret,
            Self::Invalidate(_) => MsgType::Invalidate,
            Self::Revoked(_) => MsgType::Revoked,
            Self::Error(_) => MsgType::Error,
            Self::AdminStatus(_) => MsgType::AdminStatus,
            Self::AdminUnseal(_) => MsgType::AdminUnseal,
            Self::AdminPut(_) => MsgType::AdminPut,
            Self::AdminRotate(_) => MsgType::AdminRotate,
            Self::AdminDelete(_) => MsgType::AdminDelete,
            Self::AdminList(_) => MsgType::AdminList,
            Self::AdminGet(_) => MsgType::AdminGet,
            Self::AdminPolicyPush(_) => MsgType::AdminPolicyPush,
            Self::AdminEkcaPush(_) => MsgType::AdminEkcaPush,
            Self::AttestCredential(_) => MsgType::AttestCredential,
            Self::AdminEnrollBegin(_) => MsgType::AdminEnrollBegin,
            Self::AdminEnrollPending(_) => MsgType::AdminEnrollPending,
            Self::AdminOpsPending(_) => MsgType::AdminOpsPending,
            Self::AdminAdminAdd(_) => MsgType::AdminAdminAdd,
            Self::AdminAdminRemove(_) => MsgType::AdminAdminRemove,
            Self::AdminAdminList(_) => MsgType::AdminAdminList,
            Self::AdminEnrollApprove(_) => MsgType::AdminEnrollApprove,
            Self::AdminEnrollRevoke(_) => MsgType::AdminEnrollRevoke,
            Self::AdminEnrollMigrate(_) => MsgType::AdminEnrollMigrate,
            Self::AdminApprove(_) => MsgType::AdminApprove,
            Self::AdminCancelOp(_) => MsgType::AdminCancelOp,
            Self::AdminAuditTail(_) => MsgType::AdminAuditTail,
            Self::AdminAuditVerify(_) => MsgType::AdminAuditVerify,
            Self::AdminBackupNow(_) => MsgType::AdminBackupNow,
            Self::AdminBackupVerify(_) => MsgType::AdminBackupVerify,
            Self::AdminRestore(_) => MsgType::AdminRestore,
            Self::AdminRekeyShares(_) => MsgType::AdminRekeyShares,
            Self::AdminRotateMaster(_) => MsgType::AdminRotateMaster,
            Self::AdminPromote(_) => MsgType::AdminPromote,
            Self::AdminUnsealWithout(_) => MsgType::AdminUnsealWithout,
            Self::AdminOk(_) => MsgType::AdminOk,
            Self::AdminPendingOp(_) => MsgType::AdminPendingOp,
            Self::AdminStatusInfo(_) => MsgType::AdminStatusInfo,
            Self::AdminListResult(_) => MsgType::AdminListResult,
            Self::AdminSecretValue(_) => MsgType::AdminSecretValue,
            Self::AdminEnrollCode(_) => MsgType::AdminEnrollCode,
            Self::AdminEnrollList(_) => MsgType::AdminEnrollList,
            Self::AdminOpList(_) => MsgType::AdminOpList,
            Self::AdminAdmins(_) => MsgType::AdminAdmins,
            Self::AdminOpGet(_) => MsgType::AdminOpGet,
            Self::AdminOpRecord(_) => MsgType::AdminOpRecord,
            Self::AdminAuditEntries(_) => MsgType::AdminAuditEntries,
            Self::ReplHello(_) => MsgType::ReplHello,
            Self::ReplAppend(_) => MsgType::ReplAppend,
            Self::ReplRoot(_) => MsgType::ReplRoot,
            Self::ReplState(_) => MsgType::ReplState,
        }
    }

    /// The request ID the message carries.
    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        match self {
            Self::Hello(m) => &m.request_id,
            Self::AttestChallenge(m) => &m.request_id,
            Self::AttestResponse(m) => &m.request_id,
            Self::CertIssue(m) => &m.request_id,
            Self::Fetch(m) => &m.request_id,
            Self::Secret(m) => &m.request_id,
            Self::Invalidate(m) => &m.request_id,
            Self::Revoked(m) => &m.request_id,
            Self::Error(m) => &m.request_id,
            Self::AdminStatus(m)
            | Self::AdminEnrollPending(m)
            | Self::AdminOpsPending(m)
            | Self::AdminAdminList(m)
            | Self::AdminAuditVerify(m)
            | Self::AdminBackupNow(m)
            | Self::AdminBackupVerify(m)
            | Self::AdminRotateMaster(m) => &m.request_id,
            Self::AdminUnseal(m) => &m.request_id,
            Self::AdminPut(m) | Self::AdminRotate(m) => &m.request_id,
            Self::AdminDelete(m) => &m.request_id,
            Self::AdminList(m) => &m.request_id,
            Self::AdminGet(m) => &m.request_id,
            Self::AdminPolicyPush(m) => &m.request_id,
            Self::AdminEkcaPush(m) => &m.request_id,
            Self::AttestCredential(m) => &m.request_id,
            Self::AdminEnrollBegin(m) => &m.request_id,
            Self::AdminEnrollApprove(m) => &m.request_id,
            Self::AdminEnrollRevoke(m) | Self::AdminPromote(m) => &m.request_id,
            Self::AdminApprove(m) => &m.request_id,
            Self::AdminCancelOp(m) => &m.request_id,
            Self::AdminEnrollMigrate(m) => &m.request_id,
            Self::AdminAuditTail(m) => &m.request_id,
            Self::AdminRestore(m) => &m.request_id,
            Self::AdminUnsealWithout(m) => &m.request_id,
            Self::AdminRekeyShares(m) => &m.request_id,
            Self::AdminOk(m) => &m.request_id,
            Self::AdminPendingOp(m) => &m.request_id,
            Self::AdminStatusInfo(m) => &m.request_id,
            Self::AdminListResult(m) => &m.request_id,
            Self::AdminSecretValue(m) => &m.request_id,
            Self::AdminEnrollCode(m) => &m.request_id,
            Self::AdminEnrollList(m) => &m.request_id,
            Self::AdminOpList(m) => &m.request_id,
            Self::AdminAdmins(m) => &m.request_id,
            Self::AdminOpGet(m) => &m.request_id,
            Self::AdminOpRecord(m) => &m.request_id,
            Self::AdminAdminAdd(m) => &m.request_id,
            Self::AdminAdminRemove(m) => &m.request_id,
            Self::AdminAuditEntries(m) => &m.request_id,
            Self::ReplHello(m) => &m.request_id,
            Self::ReplAppend(m) => &m.request_id,
            Self::ReplRoot(m) => &m.request_id,
            Self::ReplState(m) => &m.request_id,
        }
    }

    /// Appends the message body (no frame header) to `out`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field exceeds its limit.
    pub fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        match self {
            Self::Hello(m) => m.encode_body(out),
            Self::AttestChallenge(m) => m.encode_body(out),
            Self::AttestResponse(m) => m.encode_body(out),
            Self::CertIssue(m) => m.encode_body(out),
            Self::Fetch(m) => m.encode_body(out),
            Self::Secret(m) => m.encode_body(out),
            Self::Invalidate(m) => m.encode_body(out),
            Self::Revoked(m) => m.encode_body(out),
            Self::Error(m) => m.encode_body(out),
            Self::AdminStatus(m)
            | Self::AdminEnrollPending(m)
            | Self::AdminOpsPending(m)
            | Self::AdminAdminList(m)
            | Self::AdminAuditVerify(m)
            | Self::AdminBackupNow(m)
            | Self::AdminBackupVerify(m)
            | Self::AdminRotateMaster(m) => {
                m.encode_body(out);
                Ok(())
            }
            Self::AdminUnseal(m) => m.encode_body(out),
            Self::AdminPut(m) | Self::AdminRotate(m) => m.encode_body(out),
            Self::AdminDelete(m) => m.encode_body(out),
            Self::AdminList(m) => m.encode_body(out),
            Self::AdminGet(m) => m.encode_body(out),
            Self::AdminPolicyPush(m) => m.encode_body(out),
            Self::AdminEkcaPush(m) => m.encode_body(out),
            Self::AttestCredential(m) => m.encode_body(out),
            Self::AdminEnrollBegin(m) => m.encode_body(out),
            Self::AdminEnrollApprove(m) => m.encode_body(out),
            Self::AdminEnrollRevoke(m) | Self::AdminPromote(m) => m.encode_body(out),
            Self::AdminUnsealWithout(m) => m.encode_body(out),
            Self::AdminApprove(m) => m.encode_body(out),
            Self::AdminCancelOp(m) => m.encode_body(out),
            Self::AdminEnrollMigrate(m) => m.encode_body(out),
            Self::AdminAuditTail(m) => m.encode_body(out),
            Self::AdminRestore(m) => m.encode_body(out),
            Self::AdminRekeyShares(m) => m.encode_body(out),
            Self::AdminOk(m) => m.encode_body(out),
            Self::AdminPendingOp(m) => m.encode_body(out),
            Self::AdminStatusInfo(m) => m.encode_body(out),
            Self::AdminListResult(m) => m.encode_body(out),
            Self::AdminSecretValue(m) => m.encode_body(out),
            Self::AdminEnrollCode(m) => m.encode_body(out),
            Self::AdminEnrollList(m) => m.encode_body(out),
            Self::AdminOpList(m) => m.encode_body(out),
            Self::AdminAdmins(m) => m.encode_body(out),
            Self::AdminOpGet(m) => m.encode_body(out),
            Self::AdminOpRecord(m) => m.encode_body(out),
            Self::AdminAdminAdd(m) => m.encode_body(out),
            Self::AdminAdminRemove(m) => m.encode_body(out),
            Self::AdminAuditEntries(m) => m.encode_body(out),
            Self::ReplHello(m) => m.encode_body(out),
            Self::ReplAppend(m) => m.encode_body(out),
            Self::ReplRoot(m) => m.encode_body(out),
            Self::ReplState(m) => m.encode_body(out),
        }
    }

    /// Encodes the message as a complete frame.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] if a field or the payload exceeds its limit.
    pub fn encode_frame(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        frame::encode_with(self.msg_type(), |out| self.encode_body(out))
    }

    /// Decodes a payload of the given type, rejecting trailing bytes.
    ///
    /// # Errors
    ///
    /// [`ProtoError::WrongProtocol`] for a local-protocol type, or any error
    /// from the message's decoder.
    pub fn decode(msg_type: MsgType, payload: &[u8]) -> Result<Self, ProtoError> {
        if msg_type.protocol() != Protocol::Vault {
            return Err(ProtoError::WrongProtocol);
        }
        Ok(match msg_type {
            MsgType::Hello => Self::Hello(Hello::decode(payload)?),
            MsgType::AttestChallenge => Self::AttestChallenge(AttestChallenge::decode(payload)?),
            MsgType::AttestResponse => Self::AttestResponse(AttestResponse::decode(payload)?),
            MsgType::CertIssue => Self::CertIssue(CertIssue::decode(payload)?),
            MsgType::Fetch => Self::Fetch(Fetch::decode(payload)?),
            MsgType::Secret => Self::Secret(Secret::decode(payload)?),
            MsgType::Invalidate => Self::Invalidate(Invalidate::decode(payload)?),
            MsgType::Revoked => Self::Revoked(Revoked::decode(payload)?),
            MsgType::Error => Self::Error(Error::decode(payload)?),
            MsgType::AdminStatus => Self::AdminStatus(AdminSimple::decode(payload)?),
            MsgType::AdminUnseal => Self::AdminUnseal(AdminUnseal::decode(payload)?),
            MsgType::AdminPut => Self::AdminPut(AdminPut::decode(payload)?),
            MsgType::AdminRotate => Self::AdminRotate(AdminPut::decode(payload)?),
            MsgType::AdminDelete => Self::AdminDelete(AdminDelete::decode(payload)?),
            MsgType::AdminList => Self::AdminList(AdminList::decode(payload)?),
            MsgType::AdminGet => Self::AdminGet(AdminGet::decode(payload)?),
            MsgType::AdminPolicyPush => Self::AdminPolicyPush(AdminPolicyPush::decode(payload)?),
            MsgType::AdminEkcaPush => Self::AdminEkcaPush(AdminEkcaPush::decode(payload)?),
            MsgType::AttestCredential => Self::AttestCredential(AttestCredential::decode(payload)?),
            MsgType::AdminEnrollBegin => Self::AdminEnrollBegin(AdminEnrollBegin::decode(payload)?),
            MsgType::AdminEnrollPending => Self::AdminEnrollPending(AdminSimple::decode(payload)?),
            MsgType::AdminEnrollApprove => {
                Self::AdminEnrollApprove(AdminEnrollApproval::decode(payload)?)
            }
            MsgType::AdminEnrollRevoke => Self::AdminEnrollRevoke(AdminById::decode(payload)?),
            MsgType::AdminEnrollMigrate => {
                Self::AdminEnrollMigrate(AdminEnrollMigrate::decode(payload)?)
            }
            MsgType::AdminApprove => Self::AdminApprove(AdminApproveOp::decode(payload)?),
            MsgType::AdminCancelOp => Self::AdminCancelOp(AdminCancelOp::decode(payload)?),
            MsgType::AdminOpsPending => Self::AdminOpsPending(AdminSimple::decode(payload)?),
            MsgType::AdminAdminList => Self::AdminAdminList(AdminSimple::decode(payload)?),
            MsgType::AdminAdminAdd => Self::AdminAdminAdd(AdminAdminAdd::decode(payload)?),
            MsgType::AdminAdminRemove => Self::AdminAdminRemove(AdminAdminRemove::decode(payload)?),
            MsgType::AdminAuditTail => Self::AdminAuditTail(AdminAuditTail::decode(payload)?),
            MsgType::AdminAuditVerify => Self::AdminAuditVerify(AdminSimple::decode(payload)?),
            MsgType::AdminBackupNow => Self::AdminBackupNow(AdminSimple::decode(payload)?),
            MsgType::AdminBackupVerify => Self::AdminBackupVerify(AdminSimple::decode(payload)?),
            MsgType::AdminRestore => Self::AdminRestore(AdminRestore::decode(payload)?),
            MsgType::AdminRekeyShares => Self::AdminRekeyShares(AdminRekeyShares::decode(payload)?),
            MsgType::AdminRotateMaster => Self::AdminRotateMaster(AdminSimple::decode(payload)?),
            MsgType::AdminPromote => Self::AdminPromote(AdminById::decode(payload)?),
            MsgType::AdminUnsealWithout => {
                Self::AdminUnsealWithout(AdminUnsealWithout::decode(payload)?)
            }
            MsgType::AdminOk => Self::AdminOk(AdminOk::decode(payload)?),
            MsgType::AdminPendingOp => Self::AdminPendingOp(AdminPendingOp::decode(payload)?),
            MsgType::AdminStatusInfo => Self::AdminStatusInfo(AdminStatusInfo::decode(payload)?),
            MsgType::AdminListResult => Self::AdminListResult(AdminListResult::decode(payload)?),
            MsgType::AdminSecretValue => Self::AdminSecretValue(AdminSecretValue::decode(payload)?),
            MsgType::AdminEnrollCode => Self::AdminEnrollCode(AdminEnrollCode::decode(payload)?),
            MsgType::AdminEnrollList => Self::AdminEnrollList(AdminEnrollList::decode(payload)?),
            MsgType::AdminOpList => Self::AdminOpList(AdminOpList::decode(payload)?),
            MsgType::AdminAdmins => Self::AdminAdmins(AdminAdmins::decode(payload)?),
            MsgType::AdminOpGet => Self::AdminOpGet(AdminOpGet::decode(payload)?),
            MsgType::AdminOpRecord => Self::AdminOpRecord(AdminOpRecord::decode(payload)?),
            MsgType::AdminAuditEntries => {
                Self::AdminAuditEntries(AdminAuditEntries::decode(payload)?)
            }
            MsgType::ReplHello => Self::ReplHello(ReplHello::decode(payload)?),
            MsgType::ReplAppend => Self::ReplAppend(ReplAppend::decode(payload)?),
            MsgType::ReplRoot => Self::ReplRoot(ReplRoot::decode(payload)?),
            MsgType::ReplState => Self::ReplState(ReplState::decode(payload)?),
            MsgType::LocalFetch | MsgType::LocalPing | MsgType::LocalOk | MsgType::LocalErr => {
                return Err(ProtoError::WrongProtocol);
            }
        })
    }

    /// Decodes exactly one complete frame.
    ///
    /// # Errors
    ///
    /// Any frame error from [`frame::decode`] or message error from
    /// [`VaultMsg::decode`].
    pub fn decode_frame(buf: &[u8]) -> Result<Self, ProtoError> {
        let f = frame::decode(buf)?;
        Self::decode(f.msg_type, f.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RID: RequestId = [7; 16];

    fn name(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "fixture: one sample per message type"
    )]
    fn samples() -> Vec<VaultMsg> {
        let simple = AdminSimple { request_id: RID };
        let by_id = AdminById {
            request_id: RID,
            id: [9; 16],
            issued_at: 7,
            auth: AdminAuth {
                cert_der: vec![2; 30],
                signature: vec![1; 64],
            },
        };
        let put = AdminPut {
            request_id: RID,
            name: name("db/prod/password"),
            value: SecretBytes::from_slice(b"hunter2"),
            issued_at: 7,
            auth: AdminAuth {
                cert_der: vec![2; 30],
                signature: vec![1; 64],
            },
        };
        vec![
            VaultMsg::Hello(Hello {
                request_id: RID,
                versions: vec![1],
                agent_version: "0.0.1".into(),
                enrollment_id: Some([3; 16]),
            }),
            VaultMsg::Hello(Hello {
                request_id: RID,
                versions: vec![],
                agent_version: String::new(),
                enrollment_id: None,
            }),
            VaultMsg::AttestChallenge(AttestChallenge {
                request_id: RID,
                nonce: [1; 32],
            }),
            VaultMsg::AttestResponse(AttestResponse {
                request_id: RID,
                nonce: [1; 32],
                kind: EvidenceKind::TpmQuote,
                quote: vec![1, 2, 3],
                event_log: vec![4],
                enrollment_evidence: vec![],
                activation: vec![7; 32],
            }),
            VaultMsg::AttestCredential(AttestCredential {
                request_id: RID,
                nonce: [2; 32],
                blob: vec![0, 1, 9, 0, 0],
            }),
            VaultMsg::AdminEkcaPush(AdminEkcaPush {
                request_id: RID,
                bundle: b"-----BEGIN CERTIFICATE-----".to_vec(),
                issued_at: 1_800_000_001,
                auth: AdminAuth {
                    cert_der: vec![2; 30],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::CertIssue(CertIssue {
                request_id: RID,
                cert_der: vec![0x30, 0x82],
            }),
            VaultMsg::Fetch(Fetch {
                request_id: RID,
                name: name("db/prod/password"),
                version: Some(3),
                claims: CallerClaims {
                    account: "billing".into(),
                    app_name: "billing-api".into(),
                    exe_path: "/usr/bin/billing-api".into(),
                    exe_hash: vec![0xaa; 32],
                },
            }),
            VaultMsg::Secret(Secret {
                request_id: RID,
                name: name("api/stripe/key"),
                version: 2,
                wrapped: vec![5; 100],
                soft_expiry: 10,
                hard_expiry: 20,
            }),
            VaultMsg::Invalidate(Invalidate {
                request_id: RID,
                entries: vec![
                    InvalidateEntry {
                        name: name("a"),
                        version: None,
                    },
                    InvalidateEntry {
                        name: name("b"),
                        version: Some(1),
                    },
                ],
            }),
            VaultMsg::Revoked(Revoked { request_id: RID }),
            VaultMsg::Error(Error {
                request_id: RID,
                code: ErrorCode::DENIED,
            }),
            VaultMsg::AdminStatus(simple.clone()),
            VaultMsg::AdminUnseal(AdminUnseal {
                request_id: RID,
                kind: UnsealKind::Share,
                material: SecretBytes::from_slice(&[1; 33]),
            }),
            VaultMsg::AdminPut(put.clone()),
            VaultMsg::AdminRotate(put),
            VaultMsg::AdminDelete(AdminDelete {
                request_id: RID,
                name: name("x"),
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::AdminList(AdminList {
                request_id: RID,
                prefix: "db/".into(),
                after: Some(name("db/a")),
            }),
            VaultMsg::AdminGet(AdminGet {
                request_id: RID,
                name: name("x"),
                version: None,
                op_id: Some([3; 16]),
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 64],
                },
                reply_key: vec![4; crate::KEM_PUBLIC_LEN],
            }),
            VaultMsg::AdminPolicyPush(AdminPolicyPush {
                request_id: RID,
                policy: b"secret \"x\" {}".to_vec(),
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::AdminEnrollBegin(AdminEnrollBegin {
                request_id: RID,
                hostname: "web01".into(),
                max_tier: Tier::T1,
                issued_at: 7,
                auth: AdminAuth {
                    cert_der: vec![2; 30],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::AdminEnrollPending(simple.clone()),
            VaultMsg::AdminEnrollApprove(AdminEnrollApproval {
                request_id: RID,
                id: [4; 16],
                key_fingerprint: [5; 32],
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 70],
                },
            }),
            VaultMsg::AdminEnrollRevoke(by_id.clone()),
            VaultMsg::AdminEnrollMigrate(AdminEnrollMigrate {
                request_id: RID,
                old_host: "oci-web03".into(),
            }),
            VaultMsg::AdminApprove(AdminApproveOp {
                request_id: RID,
                op_id: [3; 16],
                review: [8; 32],
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 71],
                },
            }),
            VaultMsg::AdminCancelOp(AdminCancelOp {
                request_id: RID,
                op_id: [6; 16],
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 72],
                },
            }),
            VaultMsg::AdminOpsPending(simple.clone()),
            VaultMsg::AdminAdminAdd(AdminAdminAdd {
                request_id: RID,
                name: "carol".into(),
                spki: vec![4; 91],
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 70],
                },
            }),
            VaultMsg::AdminAdminRemove(AdminAdminRemove {
                request_id: RID,
                name: "carol".into(),
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 70],
                },
            }),
            VaultMsg::AdminAdminList(simple.clone()),
            VaultMsg::AdminAuditTail(AdminAuditTail {
                request_id: RID,
                count: 50,
            }),
            VaultMsg::AdminAuditVerify(simple.clone()),
            VaultMsg::AdminBackupNow(simple.clone()),
            VaultMsg::AdminBackupVerify(simple.clone()),
            VaultMsg::AdminRestore(AdminRestore {
                request_id: RID,
                counter: 41,
                allow_rollback: true,
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::AdminRekeyShares(AdminRekeyShares {
                request_id: RID,
                threshold: 3,
                shares: 5,
            }),
            VaultMsg::AdminRotateMaster(simple),
            VaultMsg::AdminPromote(by_id),
            VaultMsg::AdminUnsealWithout(AdminUnsealWithout {
                request_id: RID,
                counter: 41,
                issued_at: 1_800_000_000,
                auth: AdminAuth {
                    cert_der: vec![2; 300],
                    signature: vec![1; 64],
                },
            }),
            VaultMsg::AdminOk(AdminOk {
                request_id: RID,
                receipt: vec![5; crate::RECEIPT_LEN],
            }),
            VaultMsg::AdminPendingOp(AdminPendingOp {
                request_id: RID,
                op_id: [2; 16],
                expires_at: 99,
                receipt: vec![5; crate::RECEIPT_LEN],
            }),
            VaultMsg::AdminStatusInfo(AdminStatusInfo {
                request_id: RID,
                sealed: false,
                role: NodeRole::Primary,
                counter: 12,
                last_scrub: 0,
                unseal_nonce: [7; 16],
                receipt: Vec::new(),
                standby_current: Some(false),
            }),
            VaultMsg::AdminListResult(AdminListResult {
                request_id: RID,
                entries: vec![ListEntry {
                    name: name("a"),
                    latest_version: 4,
                }],
                more: true,
            }),
            VaultMsg::AdminSecretValue(AdminSecretValue {
                request_id: RID,
                name: name("a"),
                version: 4,
                value: SecretBytes::from_slice(b"v"),
                receipt: vec![5; crate::RECEIPT_LEN],
            }),
            VaultMsg::AdminEnrollCode(AdminEnrollCode {
                request_id: RID,
                enrollment_id: [4; 16],
                code: SecretBytes::from_slice(b"ABCD-EFGH"),
                expires_at: 900,
            }),
            VaultMsg::AdminEnrollList(AdminEnrollList {
                request_id: RID,
                entries: vec![PendingEnrollment {
                    enrollment_id: [4; 16],
                    hostname: "web01".into(),
                    key_fingerprint: [6; 32],
                    max_tier: Tier::T1,
                    evidence_tier: Some(Tier::T2),
                    summary: "EK ok; PCR7 differs".into(),
                    review: [9; 32],
                }],
            }),
            VaultMsg::AdminAuditEntries(AdminAuditEntries {
                request_id: RID,
                entries: vec![vec![1, 2], vec![]],
            }),
            VaultMsg::AdminOpList(AdminOpList {
                request_id: RID,
                entries: vec![PendingOp {
                    op_id: [3; 16],
                    kind: 1,
                    summary: "delete db/pw".into(),
                    requested_by: "alice".into(),
                    expires_at: 1_800_086_400,
                    review: [8; 32],
                }],
            }),
            VaultMsg::AdminAdmins(AdminAdmins {
                request_id: RID,
                entries: vec![AdminEntry {
                    name: "alice".into(),
                    fingerprint: [5; 32],
                    cert_der: vec![2; 300],
                }],
            }),
            VaultMsg::AdminOpGet(AdminOpGet {
                request_id: RID,
                op_id: [4; 16],
            }),
            VaultMsg::AdminOpRecord(AdminOpRecord {
                request_id: RID,
                record: vec![2, 3, 4],
                summary: "delete db/pw".into(),
            }),
            VaultMsg::ReplHello(ReplHello { request_id: RID }),
            VaultMsg::ReplAppend(ReplAppend {
                request_id: RID,
                index: 41,
                catchup: true,
                record: vec![7; 500],
            }),
            VaultMsg::ReplRoot(ReplRoot {
                request_id: RID,
                phase: ReplPhase::CatchupFinish,
                root: vec![8; 3500],
            }),
            VaultMsg::ReplState(ReplState {
                request_id: RID,
                tree_size: 42,
                merkle_root: [9; 32],
                root: Vec::new(),
            }),
        ]
    }

    #[test]
    fn every_type_has_a_sample() {
        let mut seen: Vec<u8> = samples().iter().map(|m| m.msg_type().code()).collect();
        seen.sort_unstable();
        seen.dedup();
        let expected = MsgType::ALL
            .iter()
            .filter(|t| t.protocol() == Protocol::Vault)
            .count();
        assert_eq!(seen.len(), expected);
    }

    #[test]
    fn samples_round_trip_canonically() {
        for m in samples() {
            let f = m.encode_frame().unwrap();
            let d = VaultMsg::decode_frame(&f).unwrap();
            assert_eq!(d, m);
            assert_eq!(d.encode_frame().unwrap(), f);
            assert_eq!(d.request_id(), &RID);
        }
    }

    #[test]
    fn every_truncation_is_rejected() {
        for m in samples() {
            let mut body = Vec::new();
            m.encode_body(&mut body).unwrap();
            for cut in 0..body.len() {
                assert!(
                    VaultMsg::decode(m.msg_type(), &body[..cut]).is_err(),
                    "{:?} cut at {cut}",
                    m.msg_type()
                );
            }
        }
    }

    #[test]
    fn trailing_byte_is_rejected() {
        for m in samples() {
            let mut body = Vec::new();
            m.encode_body(&mut body).unwrap();
            body.push(0);
            assert_eq!(
                VaultMsg::decode(m.msg_type(), &body),
                Err(ProtoError::TrailingBytes),
                "{:?}",
                m.msg_type()
            );
        }
    }

    #[test]
    fn local_types_are_wrong_protocol() {
        assert_eq!(
            VaultMsg::decode(MsgType::LocalPing, &[]),
            Err(ProtoError::WrongProtocol)
        );
    }

    #[test]
    fn oversize_secret_value_rejected() {
        let put = AdminPut {
            request_id: RID,
            name: name("x"),
            value: SecretBytes::from_slice(&vec![0; MAX_SEALED_SECRET + 1]),
            issued_at: 7,
            auth: AdminAuth {
                cert_der: vec![2; 30],
                signature: vec![1; 64],
            },
        };
        assert_eq!(
            VaultMsg::AdminPut(put).encode_frame(),
            Err(ProtoError::TooLarge)
        );
        let mut body = RID.to_vec();
        put_string(&mut body, "x").unwrap();
        put_u32(&mut body, u32::try_from(MAX_SEALED_SECRET + 1).unwrap());
        body.extend(vec![0; MAX_SEALED_SECRET + 1]);
        assert_eq!(
            VaultMsg::decode(MsgType::AdminPut, &body),
            Err(ProtoError::TooLarge)
        );
    }

    #[test]
    fn whole_frame_over_limit_rejected() {
        let m = VaultMsg::AdminAuditEntries(AdminAuditEntries {
            request_id: RID,
            entries: vec![vec![0; MAX_PAYLOAD / 2], vec![0; MAX_PAYLOAD / 2]],
        });
        assert_eq!(m.encode_frame(), Err(ProtoError::TooLarge));
    }

    #[test]
    fn bad_enum_values_rejected() {
        let mut body = RID.to_vec();
        put_string(&mut body, "web01").unwrap();
        put_u8(&mut body, 4);
        assert_eq!(
            VaultMsg::decode(MsgType::AdminEnrollBegin, &body),
            Err(ProtoError::BadValue)
        );
        assert_eq!(
            VaultMsg::decode(MsgType::Hello, &[RID.as_slice(), &[0, 0, 0, 0, 2]].concat()),
            Err(ProtoError::BadValue)
        );
    }

    #[test]
    fn bad_name_rejected_in_message() {
        let mut body = RID.to_vec();
        put_string(&mut body, "UPPER").unwrap();
        assert_eq!(
            VaultMsg::decode(MsgType::AdminDelete, &body),
            Err(ProtoError::BadName)
        );
    }

    #[test]
    fn secrets_redacted_in_debug() {
        for m in samples() {
            let shown = format!("{m:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("ABCD-EFGH"), "{shown}");
        }
    }
}
