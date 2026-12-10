//! Agents: enrollment, certificate renewal and `FETCH` (docs/m2-plan.md,
//! "Protocol details"). Runs in the keeper, on top of [`Vault`].
//!
//! Enrollment records and the policy are ordinary store records under the
//! reserved `sys/` prefix, sealed under MK and covered by the signed root.
//! Evidence is possession only in M2, so every host is at most tier T3.

use crate::adminsig;
use crate::pki::hex16;
use crate::policy::{self, Location, Policy, Requester, Tier as PTier};
use crate::service::{ServiceError, Vault};
use crate::storage::Storage;
use crate::store::StoreError;
use crypto::hash::{Hash, sha512_256};
use crypto::{e2e, ident};
use proto::codec::{put_blob, put_string, put_u8, put_u64};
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
const RECORD_VERSION: u8 = 1;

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
}

impl State {
    fn code(self) -> u8 {
        match self {
            Self::Waiting => 1,
            Self::Pending => 2,
            Self::Active => 3,
            Self::Revoked => 4,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::Waiting,
            2 => Self::Pending,
            3 => Self::Active,
            4 => Self::Revoked,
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
            if r.u8()? != RECORD_VERSION {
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
            })
        })()
        .map_err(|_| corrupt())?;
        r.finish().map_err(|_| corrupt())?;
        Ok(p)
    }

    /// The tier this host has now: possession-only evidence supports T3, and
    /// never more than the admin's ceiling.
    #[must_use]
    pub fn tier(&self) -> PTier {
        // T3 is the weakest; the ceiling can only lower trust, and every
        // ceiling is at least as strong as T3, so M2 hosts are T3.
        PTier::T3
    }
}

fn record_name(id: &[u8; 16]) -> Result<SecretName, ServiceError> {
    SecretName::new(&format!("{ENROLL_PREFIX}{}", hex16(id)))
        .map_err(|_| ServiceError::Store(StoreError::Invalid))
}

/// How far ahead of the vault's clock a policy's issue time may be.
pub const POLICY_CLOCK_SKEW: u64 = 300;

/// Names whose grants differ between two policies (all names in either if
/// the host groups changed, since rules refer to groups).
fn changed_names(old: Option<&Policy>, new: &Policy) -> Vec<SecretName> {
    let empty = Policy::default();
    let old = old.unwrap_or(&empty);
    let groups_changed = old.groups != new.groups;
    let mut out: Vec<SecretName> = old
        .secrets
        .keys()
        .chain(new.secrets.keys())
        .filter(|n| groups_changed || old.secrets.get(*n) != new.secrets.get(*n))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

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

/// Keeper-side agent state that is not stored: outstanding challenges and
/// the parsed policy.
pub struct Agents {
    /// Per-process key for stateless challenge nonces.
    nonce_key: Zeroizing<[u8; 32]>,
    /// Parsed policy, its record version and its signed issue time.
    policy: Option<(u64, u64, Policy)>,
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
    /// Fresh state with a new nonce key.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nonce_key: Zeroizing::new(crypto::rng::array()),
            policy: None,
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
        (crypto::ct_eq(want.get(..12)?, tag) && u64::from(exp) > now).then_some(*id)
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
        };
        save(v, &e, now)?;
        Ok(NewEnrollment { id, code, expires })
    }

    /// All enrollments awaiting approval (admin).
    ///
    /// # Errors
    /// Vault errors.
    pub fn pending<S: Storage>(v: &mut Vault<S>) -> Result<Vec<PendingEnrollment>, ServiceError> {
        let mut out = Vec::new();
        for e in all(v)? {
            if e.state == State::Pending {
                out.push(PendingEnrollment {
                    enrollment_id: e.id,
                    hostname: e.hostname.clone(),
                    key_fingerprint: adminsig::key_fingerprint(&e.identity),
                    max_tier: e.max_tier,
                    evidence_tier: Some(Tier::T3),
                    summary: "possession of a P-256 identity key (software key, T3)".to_owned(),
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
        if e.state != State::Pending {
            return Err(ServiceError::NotFound);
        }
        if !crypto::ct_eq(&adminsig::key_fingerprint(&e.identity), fingerprint) {
            return Err(ServiceError::AdminAuth);
        }
        v.verify_admin(
            auth,
            adminsig::APPROVE_LABEL,
            &adminsig::approve_message(id, fingerprint, &e.hostname, e.max_tier),
            now,
        )?;
        e.state = State::Active;
        save(v, &e, now)
    }

    /// Revoke an enrollment (admin, or clone detection). Idempotent.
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

    /// Handle `ATTEST_RESPONSE`: first enrollment or renewal.
    ///
    /// # Errors
    /// Vault errors (store, keeper); protocol problems are [`Attest::Denied`].
    pub fn attest<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        nonce: &[u8; 32],
        kind: EvidenceKind,
        sig: &[u8],
        evidence: &[u8],
        now: u64,
    ) -> Result<Attest, ServiceError> {
        let Some(id) = self.check_nonce(nonce, now) else {
            return Ok(Attest::Denied);
        };
        if kind != EvidenceKind::Possession {
            // TPM and MDM evidence arrive in M3.
            return Ok(Attest::Denied);
        }
        let Some(mut e) = load(v, &id)? else {
            return Ok(Attest::Denied);
        };
        let mut transcript = Vec::with_capacity(16 + 32 + 32);
        transcript.extend_from_slice(&id);
        transcript.extend_from_slice(nonce);
        transcript.extend_from_slice(&sha512_256(&[evidence]));
        match e.state {
            State::Revoked => Ok(Attest::Revoked),
            State::Pending => {
                // Only the key that enrolled learns the state; anyone else
                // racing the same code gets nothing.
                if ident::verify(&e.identity, ATTEST_LABEL, &transcript, sig).is_err() {
                    return Ok(Attest::Denied);
                }
                Ok(Attest::NeedsApproval)
            }
            State::Waiting => {
                // evidence = code(32) | identity(65) | kem(1216)
                let (Some(code), Some(identity), Some(kem)) = (
                    evidence.get(..CODE_LEN),
                    evidence.get(CODE_LEN..CODE_LEN + ident::PUBLIC_LEN),
                    evidence.get(CODE_LEN + ident::PUBLIC_LEN..),
                ) else {
                    return Ok(Attest::Denied);
                };
                let code_ok = crypto::ct_eq(
                    &sha512_256(&[b"openvault/enroll-code/v1", code]),
                    &e.code_hash,
                );
                if !code_ok
                    || now >= e.code_expires
                    || kem.len() != e2e::PUBLIC_KEY_LEN
                    || ident::verify(identity, ATTEST_LABEL, &transcript, sig).is_err()
                {
                    return Ok(Attest::Denied);
                }
                e.identity = identity.to_vec();
                e.kem = kem.to_vec();
                e.code_hash = [0; 32];
                e.state = State::Pending;
                save(v, &e, now)?;
                Ok(Attest::NeedsApproval)
            }
            State::Active => {
                if !evidence.is_empty()
                    || ident::verify(&e.identity, ATTEST_LABEL, &transcript, sig).is_err()
                {
                    return Ok(Attest::Denied);
                }
                Ok(Attest::Cert(v.issue_agent(&e.id, &e.identity, now)?))
            }
        }
    }

    /// Store a new policy (admin). It must parse, secrets under `sys/` can't
    /// be granted, and the admin's signature must cover its hash and an
    /// issue time later than the stored policy's (no replay of an older
    /// signed policy) and not more than [`POLICY_CLOCK_SKEW`] ahead.
    /// Returns the names whose grants changed, so agents can drop them.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] for a bad policy or issue time;
    /// [`ServiceError::AdminAuth`]; vault errors.
    pub fn push_policy<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
        text: &[u8],
        issued_at: u64,
        auth: &AdminAuth,
        now: u64,
    ) -> Result<Vec<SecretName>, ServiceError> {
        let src = core::str::from_utf8(text).map_err(|_| ServiceError::Policy)?;
        let parsed = policy::parse(src).map_err(|_| ServiceError::Policy)?;
        if parsed.secrets.keys().any(|n| is_reserved(n.as_str())) {
            return Err(ServiceError::Policy);
        }
        v.verify_admin(
            auth,
            adminsig::POLICY_LABEL,
            &adminsig::policy_message(issued_at, text),
            now,
        )?;
        let old = self.current_policy_full(v)?;
        let last = old.as_ref().map_or(0, |(t, _)| *t);
        // Not older than the stored policy (rollback), not far in the future,
        // and fresh: a frontend can't hold a signed policy back and apply it
        // later.
        if issued_at <= last
            || issued_at > now.saturating_add(POLICY_CLOCK_SKEW)
            || issued_at < now.saturating_sub(POLICY_CLOCK_SKEW)
        {
            return Err(ServiceError::Policy);
        }
        let changed = changed_names(old.as_ref().map(|(_, p)| p), &parsed);
        let name = SecretName::new(POLICY_NAME).map_err(|_| ServiceError::Policy)?;
        let mut rec = issued_at.to_be_bytes().to_vec();
        rec.extend_from_slice(text);
        let version = v.put(&name, &rec, [0; 32], now)?;
        self.policy = Some((version, issued_at, parsed));
        Ok(changed)
    }

    fn current_policy<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
    ) -> Result<Option<&Policy>, ServiceError> {
        self.load_policy(v)?;
        Ok(self.policy.as_ref().map(|(_, _, p)| p))
    }

    fn current_policy_full<S: Storage>(
        &mut self,
        v: &mut Vault<S>,
    ) -> Result<Option<(u64, Policy)>, ServiceError> {
        self.load_policy(v)?;
        Ok(self.policy.as_ref().map(|(_, t, p)| (*t, p.clone())))
    }

    /// Bring the cached policy up to the stored record: `issued_at | text`.
    fn load_policy<S: Storage>(&mut self, v: &mut Vault<S>) -> Result<(), ServiceError> {
        let name = SecretName::new(POLICY_NAME).map_err(|_| ServiceError::Policy)?;
        let Some(latest) = v.latest_version(&name) else {
            self.policy = None;
            return Ok(());
        };
        if self
            .policy
            .as_ref()
            .is_some_and(|(ver, _, _)| *ver == latest)
        {
            return Ok(());
        }
        let s = v.get(&name, Some(latest))?;
        let (t, text) = s
            .value
            .as_slice()
            .split_at_checked(8)
            .ok_or(ServiceError::Policy)?;
        let issued_at = u64::from_be_bytes(t.try_into().map_err(|_| ServiceError::Policy)?);
        let src = core::str::from_utf8(text).map_err(|_| ServiceError::Policy)?;
        let parsed = policy::parse(src).map_err(|_| ServiceError::Policy)?;
        self.policy = Some((latest, issued_at, parsed));
        Ok(())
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
            State::Waiting | State::Pending => return Ok(Fetched::Denied),
        }
        if is_reserved(name.as_str()) {
            return Ok(Fetched::Denied);
        }
        let who = Requester {
            host: &e.hostname,
            tier: e.tier(),
            location: e.location,
            account,
            app: (!exe_path.is_empty()).then_some(exe_path),
        };
        let lease = match self.current_policy(v)? {
            Some(p) => p.authorize(name, &who),
            None => None,
        };
        let Some(lease) = lease else {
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
