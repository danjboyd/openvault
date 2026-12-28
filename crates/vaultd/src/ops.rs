//! Two-person operations (docs/m3-plan.md step 6, DECISIONS N23).
//!
//! The first admin's signed request becomes a pending record,
//! `sys/pending/<op id>`, sealed like any other. A second, different admin
//! approves it within 24 hours by signing its ID and the hash of the
//! record. The keeper verifies both signatures itself (N13), so a
//! compromised frontend can neither start nor approve an operation. The
//! record is deleted before the operation runs, so one approval runs it at
//! most once.
//!
//! A break-glass read is the exception: approval marks the record, and the
//! admin who asked collects the value once with a signed request, which
//! deletes it.
//!
//! The approver reviews the record itself: `vaultctl approve` fetches it
//! ([`record`]), shows the operation from its own decoding, recomputes the
//! review hash, and signs only after the admin confirms. "A different
//! admin" means a different name, certificate and key, and the requester
//! must still be listed. Operation IDs are derived from the signed request,
//! so a replayed request is refused, and each admin may have at most
//! [`MAX_PENDING_PER_ADMIN`] pending (DECISIONS N23.7).

use crate::admins;
use crate::agents::{Agents, POLICY_CLOCK_SKEW, is_reserved};
use crate::pki::hex16;
use crate::service::{AdminId, ServiceError, Vault};
use crate::storage::Storage;
use crypto::hash::sha512_256;
use proto::codec::{put_blob, put_bool, put_opt_u64, put_string, put_u64};
use proto::vault::{AdminAuth, PendingOp};
use proto::{Reader, SecretName};

/// Pending operations live under this prefix.
pub const PENDING_PREFIX: &str = "sys/pending/";
/// A pending operation lapses after this (spec: 24 hours).
pub const OP_SECS: u64 = 24 * 3600;

/// Whether an operation has lapsed: its 24 hours are up, or the clock
/// went back since it was made ([`crate::clock`], N81).
const fn lapsed(p: &Pending, now: u64) -> bool {
    crate::clock::lapsed(p.expires_at, now, OP_SECS)
}
/// Label for the first admin's signature on an operation.
pub const OP_LABEL: &str = "admin-op";
/// Label for the second admin's approval.
pub const APPROVE_OP_LABEL: &str = "admin-approve-op";
/// Signing label for the requesting admin's withdrawal of their own op.
pub const CANCEL_OP_LABEL: &str = "admin-cancel-op";
/// Label for collecting an approved break-glass read.
pub const COLLECT_LABEL: &str = "admin-collect";
/// Pending operations one admin may have at a time, so no admin can flood
/// the list.
pub const MAX_PENDING_PER_ADMIN: usize = 8;
/// Longest summary in a listing; the approver sees the full record.
pub const MAX_SUMMARY: usize = 300;
/// Most entries in a listing.
pub const MAX_LISTED: usize = 256;
const RECORD_VERSION: u8 = 2;
const KIND_DELETE: u8 = 1;
const KIND_POLICY: u8 = 2;
const KIND_GET: u8 = 3;
const KIND_ADMIN_ADD: u8 = 4;
const KIND_ADMIN_REMOVE: u8 = 5;
const KIND_RESTORE: u8 = 6;

/// An operation that needs a second admin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Tombstone a secret.
    Delete(SecretName),
    /// Replace the policy (the text and the time its admin signed it).
    Policy {
        /// Policy file text.
        text: Vec<u8>,
        /// The signed issue time.
        issued_at: u64,
    },
    /// Break-glass read of a secret (latest version when `None`), only
    /// when vaultd runs with `-g`.
    Get {
        /// Secret.
        name: SecretName,
        /// Version.
        version: Option<u64>,
    },
    /// Issue an admin certificate and list it ([`crate::admins`]).
    AdminAdd {
        /// The new admin's name.
        name: String,
        /// Their P-256 public key (SPKI DER).
        spki: Vec<u8>,
    },
    /// Take every certificate of an admin off the list.
    AdminRemove(String),
    /// Restore the database from the backup bundle with this root counter
    /// (`restore --allow-rollback`, M6 piece 5).
    Restore(u64),
}

impl Op {
    fn kind(&self) -> u8 {
        match self {
            Self::Delete(_) => KIND_DELETE,
            Self::Policy { .. } => KIND_POLICY,
            Self::Get { .. } => KIND_GET,
            Self::AdminAdd { .. } => KIND_ADMIN_ADD,
            Self::AdminRemove(_) => KIND_ADMIN_REMOVE,
            Self::Restore(_) => KIND_RESTORE,
        }
    }

    /// `kind | fields`: what the first admin signs (delete) and what the
    /// pending record holds.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] if a field is too large.
    pub fn encode(&self) -> Result<Vec<u8>, ServiceError> {
        let mut out = vec![self.kind()];
        let r = match self {
            Self::Delete(name) => name.write(&mut out),
            Self::Policy { text, issued_at } => {
                put_u64(&mut out, *issued_at);
                put_blob(&mut out, text, crate::policy::MAX_POLICY_LEN)
            }
            Self::Get { name, version } => {
                put_opt_u64(&mut out, *version);
                name.write(&mut out)
            }
            Self::AdminAdd { name, spki } => put_string(&mut out, name)
                .and_then(|()| put_blob(&mut out, spki, proto::vault::MAX_ADMIN_SPKI)),
            Self::AdminRemove(name) => put_string(&mut out, name),
            Self::Restore(counter) => {
                put_u64(&mut out, *counter);
                Ok(())
            }
        };
        r.map_err(|_| ServiceError::Policy)?;
        Ok(out)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, proto::ProtoError> {
        Ok(match r.u8()? {
            KIND_DELETE => Self::Delete(SecretName::read(r)?),
            KIND_POLICY => {
                let issued_at = r.u64()?;
                Self::Policy {
                    text: r.blob(crate::policy::MAX_POLICY_LEN)?.to_vec(),
                    issued_at,
                }
            }
            KIND_GET => {
                let version = r.opt_u64()?;
                Self::Get {
                    name: SecretName::read(r)?,
                    version,
                }
            }
            KIND_ADMIN_ADD => Self::AdminAdd {
                name: r.string()?,
                spki: r.blob(proto::vault::MAX_ADMIN_SPKI)?.to_vec(),
            },
            KIND_ADMIN_REMOVE => Self::AdminRemove(r.string()?),
            KIND_RESTORE => Self::Restore(r.u64()?),
            _ => return Err(proto::ProtoError::BadValue),
        })
    }
}

/// What the first admin signs for an operation other than a policy push
/// (which keeps its own signature, `adminsig::policy_message`).
#[must_use]
pub fn op_message(issued_at: u64, op: &[u8]) -> Vec<u8> {
    let mut m = issued_at.to_be_bytes().to_vec();
    m.extend_from_slice(&sha512_256(&[b"openvault/op/v1", op]));
    m
}

/// What the second admin signs.
#[must_use]
pub fn approve_op_message(op_id: &[u8; 16], review: &[u8; 32]) -> Vec<u8> {
    let mut m = b"openvault/approve-op/v1".to_vec();
    m.extend_from_slice(op_id);
    m.extend_from_slice(review);
    m
}

/// What the requesting admin signs to withdraw their own operation.
#[must_use]
pub fn cancel_op_message(op_id: &[u8; 16]) -> Vec<u8> {
    let mut m = b"openvault/cancel-op/v1".to_vec();
    m.extend_from_slice(op_id);
    m
}

/// What the asking admin signs to collect an approved read: the operation,
/// the time, and the SHA-512/256 of the one-time key the value is sealed to
/// (so the frontend can't substitute its own, N26).
#[must_use]
pub fn collect_message(op_id: &[u8; 16], issued_at: u64, reply_key: &[u8]) -> Vec<u8> {
    let mut m = b"openvault/collect/v2".to_vec();
    m.extend_from_slice(op_id);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m.extend_from_slice(&crypto::hash::sha512_256(&[reply_key]));
    m
}

/// A stored pending operation. `vaultctl approve` decodes it to show the
/// admin what they are approving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// Operation ID.
    pub op_id: [u8; 16],
    /// The requesting admin's name.
    pub requested_by: String,
    /// Their certificate's fingerprint: they must still be listed.
    pub requester_cert: [u8; 32],
    /// Their key ID: the approver's must differ.
    pub requester_key: [u8; 32],
    /// Unix seconds after which it lapses.
    pub expires_at: u64,
    /// Set when a break-glass read has been approved, waiting to be
    /// collected.
    pub approved_by: Option<String>,
    /// The operation.
    pub op: Op,
}

impl Pending {
    fn encode(&self) -> Result<Vec<u8>, ServiceError> {
        let mut out = vec![RECORD_VERSION];
        out.extend_from_slice(&self.op_id);
        put_string(&mut out, &self.requested_by).map_err(|_| ServiceError::Policy)?;
        out.extend_from_slice(&self.requester_cert);
        out.extend_from_slice(&self.requester_key);
        put_u64(&mut out, self.expires_at);
        match &self.approved_by {
            Some(a) => {
                put_bool(&mut out, true);
                put_string(&mut out, a).map_err(|_| ServiceError::Policy)?;
            }
            None => put_bool(&mut out, false),
        }
        out.extend_from_slice(&self.op.encode()?);
        Ok(out)
    }

    /// Decode a stored record.
    ///
    /// # Errors
    /// [`ServiceError::Store`] (corrupt) for anything malformed.
    pub fn decode(b: &[u8]) -> Result<Self, ServiceError> {
        let bad = |_| ServiceError::Store(crate::store::StoreError::Corrupt);
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != RECORD_VERSION {
            return Err(ServiceError::Store(crate::store::StoreError::Corrupt));
        }
        let p = Self {
            op_id: r.array().map_err(bad)?,
            requested_by: r.string().map_err(bad)?,
            requester_cert: r.array().map_err(bad)?,
            requester_key: r.array().map_err(bad)?,
            expires_at: r.u64().map_err(bad)?,
            approved_by: if r.bool().map_err(bad)? {
                Some(r.string().map_err(bad)?)
            } else {
                None
            },
            op: Op::read(&mut r).map_err(bad)?,
        };
        r.finish().map_err(bad)?;
        Ok(p)
    }

    /// The hash the approval signs: the whole record as stored.
    ///
    /// # Errors
    /// [`ServiceError::Policy`] if it can't be encoded.
    pub fn review(&self) -> Result<[u8; 32], ServiceError> {
        Ok(review_of(&self.encode()?))
    }
}

/// The review hash of an encoded record (what `vaultctl approve` checks
/// against the record it was sent).
#[must_use]
pub fn review_of(record: &[u8]) -> [u8; 32] {
    sha512_256(&[b"openvault/op-review/v1", record])
}

/// The operation ID: derived from the signed request, so a replay of the
/// same request maps to the same record and is refused.
fn op_id_of(requester_cert: &[u8; 32], issued_at: u64, op: &[u8]) -> [u8; 16] {
    let h = sha512_256(&[
        b"openvault/op-id/v1",
        requester_cert,
        &issued_at.to_be_bytes(),
        op,
    ]);
    let mut id = [0; 16];
    id.copy_from_slice(&h[..16]);
    id
}

fn record_name(op_id: &[u8; 16]) -> Result<SecretName, ServiceError> {
    SecretName::new(&format!("{PENDING_PREFIX}{}", hex16(op_id))).map_err(|_| ServiceError::Policy)
}

fn fresh(issued_at: u64, now: u64) -> bool {
    issued_at <= now.saturating_add(POLICY_CLOCK_SKEW)
        && issued_at >= now.saturating_sub(POLICY_CLOCK_SKEW)
}

/// The first admin's request: verify it, check that the operation could
/// run now, and store it pending. Returns the operation ID and expiry.
///
/// A policy push's `auth` signs `adminsig::policy_message`; any other
/// operation's signs [`op_message`] over [`Op::encode`].
///
/// # Errors
/// [`ServiceError::AdminAuth`]; [`ServiceError::Stale`] for a stale or
/// replayed request; [`ServiceError::TooManyPending`] past
/// [`MAX_PENDING_PER_ADMIN`]; [`ServiceError::Policy`] for a bad policy;
/// [`ServiceError::NotFound`] for a delete of a secret that doesn't exist;
/// vault errors.
pub fn request<S: Storage>(
    a: &mut Agents,
    v: &mut Vault<S>,
    op: Op,
    issued_at: u64,
    auth: &AdminAuth,
    now: u64,
) -> Result<([u8; 16], u64), ServiceError> {
    let who = if let Op::Policy { text, issued_at } = &op {
        a.policy_request(v, text, *issued_at, auth, now)?.0
    } else {
        let admin =
            v.verify_admin_id(auth, OP_LABEL, &op_message(issued_at, &op.encode()?), now)?;
        if !fresh(issued_at, now) {
            return Err(ServiceError::Stale);
        }
        runnable(v, &op)?;
        admin
    };
    let op_id = op_id_of(&who.cert, issued_at, &op.encode()?);
    let name = record_name(&op_id)?;
    // A replay, pending or already approved, finds its record.
    if v.ever_written(&name) {
        return Err(ServiceError::Stale);
    }
    let mine = load_all(v)?
        .iter()
        .filter(|(_, p)| p.requester_key == who.key && !lapsed(p, now))
        .count();
    if mine >= MAX_PENDING_PER_ADMIN {
        return Err(ServiceError::TooManyPending);
    }
    let op = match op {
        // The approver sees, and the requester gets, one fixed version.
        Op::Get {
            name,
            version: None,
        } => {
            let version = Some(v.get(&name, None)?.version);
            Op::Get { name, version }
        }
        other => other,
    };
    let p = Pending {
        op_id,
        requested_by: who.name,
        requester_cert: who.cert,
        requester_key: who.key,
        expires_at: now.saturating_add(OP_SECS),
        approved_by: None,
        op,
    };
    v.put(&name, &p.encode()?, [0; 32], now)?;
    Ok((p.op_id, p.expires_at))
}

/// Whether `op` (other than a policy push) could run now.
fn runnable<S: Storage>(v: &mut Vault<S>, op: &Op) -> Result<(), ServiceError> {
    match op {
        Op::Delete(name) | Op::Get { name, .. } if is_reserved(name.as_str()) => {
            Err(ServiceError::NotFound)
        }
        // Only a live secret can be deleted or read (a tombstone reads as
        // gone).
        Op::Delete(name) => v.get(name, None).map(drop),
        Op::Get { name, version } => v.get(name, *version).map(drop),
        Op::AdminAdd { name, spki } => admins::check_add(v, name, spki),
        Op::AdminRemove(name) => admins::check_remove(v, name),
        Op::Restore(counter) => v.restore_check(*counter).map(drop),
        Op::Policy { .. } => Ok(()),
    }
}

fn load_all<S: Storage>(v: &mut Vault<S>) -> Result<Vec<(SecretName, Pending)>, ServiceError> {
    let mut out = Vec::new();
    for (name, _) in v.list(PENDING_PREFIX)? {
        match v.get(&name, None) {
            Ok(s) => out.push((name, Pending::decode(s.value.as_slice())?)),
            // Approved or lapsed: a tombstone.
            Err(ServiceError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// The pending operations, for review. Lapsed ones are removed. The
/// summary of a policy push lists the names whose grants would change.
///
/// # Errors
/// Vault errors.
pub fn pending<S: Storage>(
    a: &mut Agents,
    v: &mut Vault<S>,
    now: u64,
) -> Result<Vec<PendingOp>, ServiceError> {
    let mut out = Vec::new();
    for (name, p) in load_all(v)? {
        if lapsed(&p, now) {
            v.delete(&name, now)?;
            continue;
        }
        if out.len() >= MAX_LISTED {
            continue;
        }
        let summary = truncate(summarize(a, v, &p), MAX_SUMMARY);
        out.push(PendingOp {
            op_id: p.op_id,
            kind: p.op.kind(),
            summary,
            requested_by: p.requested_by.clone(),
            expires_at: p.expires_at,
            review: p.review()?,
        });
    }
    Ok(out)
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max.saturating_sub(3);
        while !s.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

/// One pending record, encoded, with the vault's summary (for a policy
/// push, the names whose grants would change), for the approver to check.
///
/// # Errors
/// [`ServiceError::NotFound`] for an unknown or lapsed operation; vault
/// errors.
pub fn record<S: Storage>(
    a: &mut Agents,
    v: &mut Vault<S>,
    op_id: &[u8; 16],
    now: u64,
) -> Result<(Vec<u8>, String), ServiceError> {
    let p = Pending::decode(v.get(&record_name(op_id)?, None)?.value.as_slice())?;
    if lapsed(&p, now) {
        return Err(ServiceError::NotFound);
    }
    let summary = truncate(summarize(a, v, &p), MAX_SUMMARY);
    Ok((p.encode()?, summary))
}

fn summarize<S: Storage>(a: &mut Agents, v: &mut Vault<S>, p: &Pending) -> String {
    match &p.op {
        Op::Delete(n) => format!("delete {}", n.as_str()),
        Op::AdminAdd { name, spki } => format!(
            "add admin {name} with key sha256 {}",
            hex32(&crypto::hash::sha256(spki))
        ),
        Op::AdminRemove(name) => format!("remove admin {name}"),
        Op::Restore(c) => {
            format!("restore the database from backup {c} (a rollback: later writes are lost)")
        }
        Op::Get { name, version } => {
            let v = version.map_or_else(|| "latest".to_owned(), |x| format!("version {x}"));
            match &p.approved_by {
                None => format!("break-glass read of {} ({v})", name.as_str()),
                Some(by) => format!(
                    "break-glass read of {} ({v}), approved by {by}; waiting for {} to read it",
                    name.as_str(),
                    p.requested_by
                ),
            }
        }
        Op::Policy { text, issued_at } => {
            let changes = match a.check_policy(v, text) {
                Ok(names) => names
                    .iter()
                    .map(SecretName::as_str)
                    .collect::<Vec<_>>()
                    .join(" "),
                Err(_) => "(cannot be checked now)".to_owned(),
            };
            format!(
                "policy push signed at {issued_at}, sha512/256 {}; grants change for: {changes}",
                hex32(&sha512_256(&[text]))
            )
        }
    }
}

/// Lowercase hex of 32 bytes.
#[must_use]
pub fn hex32(b: &[u8; 32]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(String::with_capacity(64), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// What an approved operation did.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    /// The secret was deleted.
    Deleted(SecretName),
    /// The policy was replaced; these names' grants changed.
    Policy(Vec<SecretName>),
    /// A break-glass read may now be collected by the admin who asked.
    Released,
    /// The admin list changed.
    Admins,
    /// The database was restored; every name it held before (agents drop
    /// what they cached: versions may be issued again).
    Restored(Vec<SecretName>),
}

/// The second admin's approval: verify it, remove the pending record, and
/// run the operation.
///
/// # Errors
/// [`ServiceError::NotFound`] for an unknown or lapsed operation;
/// [`ServiceError::AdminAuth`] for a bad signature, the requesting admin
/// approving their own operation, or a review hash that doesn't match;
/// then the operation's own errors (the operation is gone either way).
pub fn approve<S: Storage>(
    a: &mut Agents,
    v: &mut Vault<S>,
    op_id: &[u8; 16],
    review: &[u8; 32],
    auth: &AdminAuth,
    now: u64,
) -> Result<Done, ServiceError> {
    let name = record_name(op_id)?;
    let p = Pending::decode(v.get(&name, None)?.value.as_slice())?;
    // Gone, lapsed, or a read already approved.
    if lapsed(&p, now) || p.approved_by.is_some() {
        return Err(ServiceError::NotFound);
    }
    let approver = v.verify_admin_id(
        auth,
        APPROVE_OP_LABEL,
        &approve_op_message(op_id, review),
        now,
    )?;
    if !different(&approver, &p)
        || p.review()? != *review
        // A removed admin's request can't be approved, even if someone
        // else now holds the name.
        || !admins::listed(v, &p.requester_cert)?
    {
        return Err(ServiceError::AdminAuth);
    }
    if matches!(p.op, Op::Get { .. }) {
        // Released to the asking admin, who collects it once.
        let released = Pending {
            approved_by: Some(approver.name),
            ..p
        };
        v.put(&name, &released.encode()?, [0; 32], now)?;
        return Ok(Done::Released);
    }
    // Consumed before it runs: a repeated approval finds nothing.
    v.delete(&name, now)?;
    match p.op {
        Op::Delete(n) => {
            v.delete(&n, now)?;
            Ok(Done::Deleted(n))
        }
        Op::Policy { text, issued_at } => {
            a.apply_policy(v, &text, issued_at, now).map(Done::Policy)
        }
        Op::Get { .. } => Ok(Done::Released),
        Op::AdminAdd { name, spki } => admins::add(v, &name, &spki, now).map(|()| Done::Admins),
        Op::AdminRemove(name) => admins::remove(v, &name, now).map(|()| Done::Admins),
        Op::Restore(counter) => {
            let before: Vec<SecretName> = v.list("")?.into_iter().map(|(n, _)| n).collect();
            v.restore(counter, now)?;
            // The restored policy may reuse a version number with other
            // text: load it afresh.
            a.forget_policy_sync();
            Ok(Done::Restored(before))
        }
    }
}

/// The requesting admin withdraws their own pending operation (an approved
/// read not yet collected included): the record is deleted, which frees
/// one of their [`MAX_PENDING_PER_ADMIN`] slots. Nothing runs.
///
/// # Errors
/// [`ServiceError::NotFound`] for an unknown or lapsed operation;
/// [`ServiceError::AdminAuth`] for a bad signature or anyone but the
/// admin who asked (same name, certificate and key).
pub fn cancel<S: Storage>(
    v: &mut Vault<S>,
    op_id: &[u8; 16],
    auth: &AdminAuth,
    now: u64,
) -> Result<(), ServiceError> {
    let name = record_name(op_id)?;
    let p = Pending::decode(v.get(&name, None)?.value.as_slice())?;
    if lapsed(&p, now) {
        return Err(ServiceError::NotFound);
    }
    let who = v.verify_admin_id(auth, CANCEL_OP_LABEL, &cancel_op_message(op_id), now)?;
    if who.name != p.requested_by || who.cert != p.requester_cert || who.key != p.requester_key {
        return Err(ServiceError::AdminAuth);
    }
    v.delete(&name, now)?;
    Ok(())
}

/// A second admin: a different name, certificate and key.
fn different(approver: &AdminId, p: &Pending) -> bool {
    approver.name != p.requested_by
        && approver.cert != p.requester_cert
        && approver.key != p.requester_key
}

/// The asking admin collects an approved break-glass read, once.
///
/// # Errors
/// [`ServiceError::NotFound`] for an unknown, lapsed, unapproved or
/// already collected read, or one for another secret;
/// [`ServiceError::AdminAuth`] for a bad signature or another admin;
/// [`ServiceError::Policy`] for a stale request; vault errors.
pub fn collect<S: Storage>(
    v: &mut Vault<S>,
    op_id: &[u8; 16],
    name: &SecretName,
    issued_at: u64,
    auth: &AdminAuth,
    reply_key: &[u8],
    now: u64,
) -> Result<crate::service::Secret, ServiceError> {
    let msg = collect_message(op_id, issued_at, reply_key);
    let who = v.verify_admin_id(auth, COLLECT_LABEL, &msg, now)?;
    // Checked before the read is consumed, so sealing the reply can't fail.
    crypto::e2e::check_public_key(reply_key).map_err(|_| ServiceError::Policy)?;
    if !fresh(issued_at, now) {
        return Err(ServiceError::Policy);
    }
    let rec = record_name(op_id)?;
    let p = Pending::decode(v.get(&rec, None)?.value.as_slice())?;
    let Op::Get {
        name: want,
        version,
    } = &p.op
    else {
        return Err(ServiceError::NotFound);
    };
    if lapsed(&p, now) || p.approved_by.is_none() || want != name {
        return Err(ServiceError::NotFound);
    }
    if who.cert != p.requester_cert || who.name != p.requested_by {
        return Err(ServiceError::AdminAuth);
    }
    // Read first, so a failed read doesn't consume the approval; then
    // consumed before the value leaves (once).
    let s = v.get(want, *version)?;
    if s.value.is_empty() {
        return Err(ServiceError::NotFound);
    }
    v.delete(&rec, now)?;
    Ok(s)
}

/// See `crate::fuzzing::pending_record`: true unless a record decodes but
/// does not re-encode to the same bytes.
#[doc(hidden)]
#[must_use]
pub fn fuzz_round_trip(data: &[u8]) -> bool {
    Pending::decode(data).map_or(true, |p| p.encode().ok().as_deref() == Some(data))
}

#[cfg(test)]
mod tests;
