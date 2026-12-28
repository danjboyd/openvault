//! Admin request dispatch (spec § Admin interface), independent of transport.
//!
//! The TLS frontend authenticates the admin from the client certificate and
//! passes the decoded request here; the response goes back on the same
//! connection. Every authenticated admin may do every admin operation;
//! delete and policy push need a second admin (two-person operations,
//! [`crate::ops`]), and both admins sign.

use crate::agents::{Agents, Attest, Fetched, is_reserved};
use crate::keeper::{KeeperError, Progress};
use crate::ops::{self, Done, Op};
use crate::service::{SealedVault, ServiceError, Vault};
use crate::session::{MAX_PUSHES, Principal, Push, Target};
use crate::storage::Storage;
use crate::store::Store;
use crate::store::StoreError;
use proto::vault::{
    AdminAdmins, AdminAuditEntries, AdminEnrollCode, AdminEnrollList, AdminListResult, AdminOk,
    AdminOpList, AdminPendingOp, AdminSecretValue, AdminStatusInfo, AttestChallenge,
    AttestCredential, CertIssue, Error as ErrMsg, ErrorCode, Invalidate, InvalidateEntry,
    ListEntry, NodeRole, Revoked, UnsealKind, VaultMsg,
};
use proto::{SecretBytes, SecretName};

/// Names per `ADMIN_LIST` page. The largest entry is 2 + 255 + 8 bytes, so a
/// full page stays under the 128 KiB frame limit.
pub const LIST_PAGE: usize = 400;

/// Policy hash recorded on secrets until the policy engine exists (M2).
pub const NO_POLICY: [u8; 32] = [0u8; 32];

/// The vault's state as the admin interface sees it.
#[allow(
    clippy::large_enum_variant,
    reason = "one long-lived value per process"
)]
#[derive(Debug)]
pub enum State<S: Storage = Store> {
    /// Waiting for unseal shares; the agent state waits too, so the keeper
    /// can wire its attest process in at start.
    Sealed(SealedVault<S>, Agents),
    /// Serving, with the keeper's agent state.
    Unsealed(Vault<S>, Agents),
    /// Transitional placeholder while ownership moves; never observed.
    Poisoned,
    /// A sealed vault whose store failed (a standby's replication, or the
    /// scrub): it serves only status, and restarts (sealed).
    Halted,
}

/// `ADMIN_OK`; [`State::admin`] adds the receipt.
fn ok_reply(request_id: [u8; 16]) -> VaultMsg {
    VaultMsg::AdminOk(AdminOk {
        request_id,
        receipt: Vec::new(),
    })
}

fn err(request_id: [u8; 16], code: ErrorCode) -> VaultMsg {
    VaultMsg::Error(ErrMsg { request_id, code })
}

fn code_for(e: ServiceError) -> ErrorCode {
    match e {
        ServiceError::NotFound | ServiceError::Store(StoreError::NotFound) => ErrorCode::NOT_FOUND,
        ServiceError::Keeper(
            KeeperError::BadShare
            | KeeperError::WrongKey
            | KeeperError::Hsm(crate::hsm::HsmError::WrongPin | crate::hsm::HsmError::Locked),
        )
        | ServiceError::AdminAuth => ErrorCode::DENIED,
        ServiceError::Store(StoreError::Conflict | StoreError::Invalid) | ServiceError::Policy => {
            ErrorCode::BAD_REQUEST
        }
        ServiceError::NotInitialised => ErrorCode::SEALED,
        ServiceError::RolledBack => ErrorCode::ROLLED_BACK,
        ServiceError::NoWitness => ErrorCode::NO_WITNESS,
        ServiceError::TooManyPending => ErrorCode::TOO_MANY_PENDING,
        ServiceError::Stale => ErrorCode::STALE,
        // (Any other HSM error: no HSM here, or none answering.)
        ServiceError::StandbyUnavailable
        | ServiceError::StandbyDiverged
        | ServiceError::NotReplicated
        | ServiceError::Keeper(KeeperError::Hsm(_)) => ErrorCode::UNAVAILABLE,
        _ => ErrorCode::INTERNAL,
    }
}

impl<S: Storage> State<S> {
    /// Whether the vault is serving.
    #[must_use]
    pub fn is_unsealed(&self) -> bool {
        matches!(self, Self::Unsealed(..))
    }

    /// Whether a write failed after its append and the vault must restart.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        matches!(self, Self::Halted) || matches!(self, Self::Unsealed(v, _) if v.is_halted())
    }

    /// The unsealed vault, if any (tests and in-process callers).
    pub fn vault_mut(&mut self) -> Option<&mut Vault<S>> {
        match self {
            Self::Unsealed(v, _) => Some(v),
            _ => None,
        }
    }

    /// Handle one admin request (no pushes) from an admin with no
    /// certificate fingerprint: for tests and vaults without an allowlist.
    pub fn handle(&mut self, admin: &str, req: VaultMsg, now: u64) -> VaultMsg {
        let who = Principal::Admin {
            name: admin.to_owned(),
            cert: [0; 32],
        };
        self.dispatch(&who, req, now).0
    }

    /// Whether this keeper is a standby.
    #[must_use]
    pub fn is_standby(&self) -> bool {
        match self {
            Self::Sealed(sv, _) => sv.is_standby(),
            Self::Unsealed(v, _) => v.is_standby(),
            Self::Poisoned | Self::Halted => false,
        }
    }

    /// A standby applies the primary's replication, sealed or not.
    fn replicate(&mut self, req: &VaultMsg) -> VaultMsg {
        use crate::replica::{Applied, apply};
        match self {
            Self::Sealed(sv, _) if sv.is_standby() => {
                let (reply, applied) = apply(sv.storage_mut(), req);
                // A failed store refuses everything until reopened: restart
                // rather than refuse the primary's every write.
                if applied == Applied::Failed {
                    *self = Self::Halted;
                }
                reply
            }
            Self::Unsealed(v, _) if v.is_standby() => {
                let (reply, applied) = apply(v.storage_mut(), req);
                // The ledger follows the store; if it can't, the standby
                // restarts (sealed) rather than serve a stale view.
                if applied == Applied::Failed
                    || (applied == Applied::Root && v.follow_ledger().is_err())
                {
                    v.halt();
                }
                reply
            }
            _ => err(*req.request_id(), ErrorCode::DENIED),
        }
    }

    /// Run the integrity scrub if one is due (every [`service::SCRUB_EVERY`];
    /// the first at the first request after start). A failure halts.
    fn scrub_if_due(&mut self, now: u64) {
        let due = |last: u64| last == 0 || now.saturating_sub(last) >= crate::service::SCRUB_EVERY;
        match self {
            Self::Unsealed(v, _) if !v.is_halted() => {
                // A failure halts the vault; the error is logged there.
                if due(v.last_scrub()) {
                    let _ = v.scrub(now);
                }
                v.witness_recheck_if_due(now);
                v.backups_if_due(now);
            }
            Self::Sealed(sv, _) if due(sv.last_scrub()) => {
                if sv.scrub(now).is_err() {
                    *self = Self::Halted;
                }
            }
            _ => {}
        }
    }

    /// The keeper had no request for a while: run what is due (scrub,
    /// witness recheck, backups). `true` when the daily restart is due
    /// (N60): the keeper then exits and the parent restarts the set.
    pub fn tick(&mut self, now: u64) -> bool {
        self.scrub_if_due(now);
        matches!(self, Self::Unsealed(v, _) if v.restart_due(now))
    }

    /// Handle one request from `who`; returns the reply and any pushes.
    pub fn dispatch(&mut self, who: &Principal, req: VaultMsg, now: u64) -> (VaultMsg, Vec<Push>) {
        self.scrub_if_due(now);
        if matches!(self, Self::Halted) && !matches!(req, VaultMsg::AdminStatus(_)) {
            return (err(*req.request_id(), ErrorCode::UNAVAILABLE), Vec::new());
        }
        if matches!(who, Principal::Node) {
            if crate::replica::is_repl_msg(&req) {
                return (self.replicate(&req), Vec::new());
            }
            return (err(*req.request_id(), ErrorCode::DENIED), Vec::new());
        }
        // A standby serves no secrets and takes no writes: only status
        // and unseal (and promote, M6 piece 3d) until it is promoted.
        if self.is_standby()
            && !matches!(
                req,
                VaultMsg::AdminStatus(_)
                    | VaultMsg::AdminUnseal(_)
                    | VaultMsg::AdminPromote(_)
                    | VaultMsg::AdminUnsealWithout(_)
            )
        {
            return (err(*req.request_id(), ErrorCode::UNAVAILABLE), Vec::new());
        }
        match who {
            Principal::Admin { cert, .. } if is_admin_msg(&req) => {
                // A removed admin is refused at once (the list is sealed, so
                // it is checked once unsealed; sealed, only status and
                // unseal are served).
                if let Self::Unsealed(v, _) = self
                    && !crate::admins::listed(v, cert).unwrap_or(false)
                {
                    return (err(*req.request_id(), ErrorCode::DENIED), Vec::new());
                }
                self.admin(req, now)
            }
            Principal::Agent(id) => (self.agent(Some(*id), req, now), Vec::new()),
            Principal::Anonymous => (self.agent(None, req, now), Vec::new()),
            Principal::Admin { .. } | Principal::Node => {
                (err(*req.request_id(), ErrorCode::BAD_REQUEST), Vec::new())
            }
        }
    }

    /// The frontend saw one enrollment keep moving between addresses:
    /// suspend it (N61, not the spec's revoke: the keeper can't check the
    /// claim) and tell its sessions to purge their caches. The push is the
    /// `REVOKED` frame, so a current agent stops serving until restarted.
    pub fn clone_detected(&mut self, id: &[u8; 16], now: u64) -> Vec<Push> {
        let Self::Unsealed(v, _) = self else {
            return Vec::new();
        };
        match Agents::suspend(v, id, now) {
            Ok(_) => revoked_push(*id).into_iter().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// [`Self::admin_inner`], then the keeper signs a receipt into every
    /// `ADMIN_OK` while unsealed (N26).
    fn admin(&mut self, req: VaultMsg, now: u64) -> (VaultMsg, Vec<Push>) {
        let mut copy = req.clone();
        // One-admin requests that act at once carry the admin's own
        // signature, so the frontend can't make them up (N26.8).
        let mut signer = None;
        if crate::adminseal::auth_mut(&mut copy).is_some()
            && let Self::Unsealed(v, _) = self
        {
            match v.check_signed_request(&req, now) {
                Ok(who) => signer = Some(who),
                Err(e) => return (err(*req.request_id(), code_for(e)), Vec::new()),
            }
        }
        let (mut reply, pushes) = match &req {
            VaultMsg::AdminPromote(m) => (self.promote(m, signer.as_ref(), now), Vec::new()),
            VaultMsg::AdminUnsealWithout(_) => (self.approve_without(&req, now), Vec::new()),
            VaultMsg::AdminBackupNow(_) | VaultMsg::AdminBackupVerify(_) => {
                (self.backup(&req, now), Vec::new())
            }
            _ => self.admin_inner(req, now),
        };
        if let Self::Unsealed(v, _) = &*self
            && crate::adminseal::receipt_mut(&mut reply).is_some()
        {
            // A signing failure leaves the receipt empty: vaultctl then
            // reports the outcome as unconfirmed, not as a failure.
            let sig = v.sign_receipt(&copy, &reply).unwrap_or_default();
            if let Some(slot) = crate::adminseal::receipt_mut(&mut reply) {
                *slot = sig;
            }
        }
        (reply, pushes)
    }

    /// `vaultctl promote` on a standby: two different admins (N44), each
    /// signing their own request; the vault must be unsealed (a quorum
    /// unseal, the spec's step before promotion).
    fn promote(
        &mut self,
        m: &proto::vault::AdminById,
        signer: Option<&crate::service::AdminId>,
        now: u64,
    ) -> VaultMsg {
        let rid = m.request_id;
        if m.id != [0; 16] {
            return err(rid, ErrorCode::BAD_REQUEST);
        }
        let (Self::Unsealed(v, _), Some(who)) = (&mut *self, signer) else {
            return err(rid, ErrorCode::SEALED);
        };
        match v.promote(who, now) {
            Ok(true) => {
                eprintln!("vaultd: promoted to primary (second admin: {})", who.name);
                ok_reply(rid)
            }
            Ok(false) => err(rid, ErrorCode::NEEDS_APPROVAL),
            Err(e) => err(rid, code_for(e)),
        }
    }

    fn admin_inner(&mut self, req: VaultMsg, now: u64) -> (VaultMsg, Vec<Push>) {
        let rid = *req.request_id();
        if let Some(name) = admin_target_name(&req)
            && is_reserved(name)
        {
            return (err(rid, ErrorCode::DENIED), Vec::new());
        }
        let mut pushes = Vec::new();
        if matches!(
            req,
            VaultMsg::AdminDelete(_)
                | VaultMsg::AdminPolicyPush(_)
                | VaultMsg::AdminOpsPending(_)
                | VaultMsg::AdminOpGet(_)
                | VaultMsg::AdminApprove(_)
                | VaultMsg::AdminCancelOp(_)
                | VaultMsg::AdminAdminAdd(_)
                | VaultMsg::AdminAdminRemove(_)
                | VaultMsg::AdminRestore(_)
        ) {
            let reply = self.two_person(req, now, &mut pushes);
            return (reply, pushes);
        }
        let reply = match req {
            VaultMsg::AdminStatus(m) => self.status(m.request_id),
            VaultMsg::AdminUnseal(m) => self.unseal(m.request_id, m.kind, m.material.expose(), now),
            VaultMsg::AdminPut(m) => self.with_vault(rid, |v, _| {
                let value = v.open_put(&rid, &m.name, m.value.expose(), false)?;
                v.put(&m.name, value.as_slice(), NO_POLICY, now)
                    .map(|_| ok_reply(rid))
            }),
            VaultMsg::AdminRotate(m) => {
                let r = self.with_vault(rid, |v, _| {
                    let value = v.open_put(&rid, &m.name, m.value.expose(), true)?;
                    v.put(&m.name, value.as_slice(), NO_POLICY, now)
                        .map(|_| ok_reply(rid))
                });
                if matches!(r, VaultMsg::AdminOk(_)) {
                    pushes.extend(invalidate_pushes(core::slice::from_ref(&m.name)));
                }
                r
            }
            VaultMsg::AdminGet(m) if !matches!(self, Self::Unsealed(v, _) if v.admin_get_allowed()) =>
            {
                // Break-glass reads are off unless vaultd runs with -g.
                match self {
                    Self::Unsealed(..) => err(m.request_id, ErrorCode::DENIED),
                    _ => err(m.request_id, ErrorCode::SEALED),
                }
            }
            // Break-glass reads are two-person too.
            VaultMsg::AdminGet(m) => self.two_person(VaultMsg::AdminGet(m), now, &mut pushes),
            VaultMsg::AdminList(m) if is_reserved(&m.prefix) => {
                VaultMsg::AdminListResult(AdminListResult {
                    request_id: rid,
                    entries: Vec::new(),
                    more: false,
                })
            }
            VaultMsg::AdminList(m) => self.list(&m),
            VaultMsg::AdminAdminList(_) => self.with_vault(rid, |v, _| {
                Ok(VaultMsg::AdminAdmins(AdminAdmins {
                    request_id: rid,
                    entries: crate::admins::load(v)?.unwrap_or_default(),
                }))
            }),
            VaultMsg::AdminEkcaPush(m) => self.with_vault(rid, |v, _| {
                Agents::push_ekca(v, &m.bundle, m.issued_at, &m.auth, now).map(|()| ok_reply(rid))
            }),
            VaultMsg::AdminEnrollBegin(m) => self.with_vault(rid, |v, a| {
                a.begin(v, &m.hostname, m.max_tier, now).map(|e| {
                    VaultMsg::AdminEnrollCode(AdminEnrollCode {
                        request_id: rid,
                        enrollment_id: e.id,
                        code: SecretBytes::from_slice(e.code.as_slice()),
                        expires_at: e.expires,
                    })
                })
            }),
            VaultMsg::AdminEnrollPending(_) => self.with_vault(rid, |v, a| {
                a.pending(v, now).map(|entries| {
                    VaultMsg::AdminEnrollList(AdminEnrollList {
                        request_id: rid,
                        entries,
                    })
                })
            }),
            VaultMsg::AdminEnrollApprove(m) => self.with_vault(rid, |v, _| {
                Agents::approve(v, &m.id, &m.key_fingerprint, &m.auth, now).map(|()| ok_reply(rid))
            }),
            VaultMsg::AdminEnrollRevoke(m) => {
                let r = self.with_vault(rid, |v, _| {
                    Agents::revoke(v, &m.id, now).map(|()| ok_reply(rid))
                });
                if matches!(r, VaultMsg::AdminOk(_)) {
                    pushes.extend(revoked_push(m.id));
                }
                r
            }
            VaultMsg::AdminAuditTail(_) | VaultMsg::AdminAuditVerify(_) => self.audit_reply(rid),
            // Recognised admin operations from later milestones.
            _ => err(rid, ErrorCode::UNAVAILABLE),
        };
        (reply, pushes)
    }

    /// `audit tail` and `audit verify`: authorized here like any admin
    /// request; the keeper loop fills the entries from the logger
    /// (`ipc::serve_keeper`, `audit::recorder`).
    fn audit_reply(&mut self, rid: [u8; 16]) -> VaultMsg {
        self.with_vault(rid, |_, _| {
            Ok(VaultMsg::AdminAuditEntries(AdminAuditEntries {
                request_id: rid,
                entries: Vec::new(),
            }))
        })
    }

    /// Operations that need a second admin ([`crate::ops`]).
    fn two_person(&mut self, req: VaultMsg, now: u64, pushes: &mut Vec<Push>) -> VaultMsg {
        let rid = *req.request_id();
        match req {
            // Two-person: the first admin's signed request becomes pending.
            VaultMsg::AdminDelete(m) => self.with_vault(rid, |v, a| {
                let op = Op::Delete(m.name.clone());
                ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
            }),
            VaultMsg::AdminPolicyPush(m) => self.with_vault(rid, |v, a| {
                // The keeper checks the admin's own signature (N13).
                let op = Op::Policy {
                    text: m.policy.clone(),
                    issued_at: m.issued_at,
                };
                ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
            }),
            VaultMsg::AdminGet(m) => self.with_vault(rid, |v, a| match m.op_id {
                None => {
                    let op = Op::Get {
                        name: m.name.clone(),
                        version: m.version,
                    };
                    ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
                }
                Some(id) => {
                    let s = ops::collect(v, &id, &m.name, m.issued_at, &m.auth, &m.reply_key, now)?;
                    // Sealed to the admin's one-time key: the frontend
                    // never sees the value (N26).
                    let info = crate::adminseal::get_info(&rid, &id, &m.name, s.version)?;
                    let sealed = crate::adminseal::seal(&m.reply_key, &info, s.value.as_slice())?;
                    Ok(VaultMsg::AdminSecretValue(AdminSecretValue {
                        request_id: rid,
                        name: m.name.clone(),
                        version: s.version,
                        value: SecretBytes::from_slice(&sealed),
                        receipt: Vec::new(),
                    }))
                }
            }),
            VaultMsg::AdminAdminAdd(m) => self.with_vault(rid, |v, a| {
                let op = Op::AdminAdd {
                    name: m.name.clone(),
                    spki: m.spki.clone(),
                };
                ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
            }),
            VaultMsg::AdminAdminRemove(m) => self.with_vault(rid, |v, a| {
                let op = Op::AdminRemove(m.name.clone());
                ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
            }),
            // A restore is always a rollback: the flag says the admin knows.
            VaultMsg::AdminRestore(m) if !m.allow_rollback => err(rid, ErrorCode::BAD_REQUEST),
            VaultMsg::AdminRestore(m) => self.with_vault(rid, |v, a| {
                let op = Op::Restore(m.counter);
                ops::request(a, v, op, m.issued_at, &m.auth, now).map(|p| pending_op(rid, p))
            }),
            VaultMsg::AdminOpsPending(_) => self.with_vault(rid, |v, a| {
                ops::pending(a, v, now).map(|entries| {
                    VaultMsg::AdminOpList(AdminOpList {
                        request_id: rid,
                        entries,
                    })
                })
            }),
            VaultMsg::AdminOpGet(m) => self.with_vault(rid, |v, a| {
                ops::record(a, v, &m.op_id, now).map(|(record, summary)| {
                    VaultMsg::AdminOpRecord(proto::vault::AdminOpRecord {
                        request_id: rid,
                        record,
                        summary,
                    })
                })
            }),
            VaultMsg::AdminApprove(m) => {
                let mut done = None;
                let r = self.with_vault(rid, |v, a| {
                    done = Some(ops::approve(a, v, &m.op_id, &m.review, &m.auth, now)?);
                    Ok(ok_reply(rid))
                });
                // Agents drop what changed at once.
                match done {
                    Some(Done::Deleted(name)) => {
                        pushes.extend(invalidate_pushes(core::slice::from_ref(&name)));
                    }
                    Some(Done::Policy(changed) | Done::Restored(changed)) => {
                        pushes.extend(invalidate_pushes(&changed));
                    }
                    Some(Done::Released | Done::Admins) | None => {}
                }
                r
            }
            VaultMsg::AdminCancelOp(m) => self.with_vault(rid, |v, _| {
                ops::cancel(v, &m.op_id, &m.auth, now).map(|()| ok_reply(rid))
            }),
            _ => err(rid, ErrorCode::UNAVAILABLE),
        }
    }

    fn agent(&mut self, cert_id: Option<[u8; 16]>, req: VaultMsg, now: u64) -> VaultMsg {
        let rid = *req.request_id();
        let Self::Unsealed(v, a) = self else {
            return err(rid, ErrorCode::SEALED);
        };
        match req {
            VaultMsg::Hello(m) => {
                let Some(id) = m.enrollment_id else {
                    return err(rid, ErrorCode::BAD_REQUEST);
                };
                // An agent certificate may only renew its own enrollment.
                if cert_id.is_some_and(|c| c != id) {
                    return err(rid, ErrorCode::DENIED);
                }
                VaultMsg::AttestChallenge(AttestChallenge {
                    request_id: rid,
                    nonce: a.challenge(id, now),
                })
            }
            VaultMsg::AttestResponse(m) => {
                match a.attest(
                    v,
                    &m.nonce,
                    m.kind,
                    &m.quote,
                    &m.enrollment_evidence,
                    &m.activation,
                    now,
                ) {
                    Ok(Attest::Credential(blob)) => VaultMsg::AttestCredential(AttestCredential {
                        request_id: rid,
                        nonce: m.nonce,
                        blob,
                    }),
                    Ok(Attest::Cert(cert_der)) => VaultMsg::CertIssue(CertIssue {
                        request_id: rid,
                        cert_der,
                    }),
                    Ok(Attest::NeedsApproval) => err(rid, ErrorCode::NEEDS_APPROVAL),
                    Ok(Attest::Revoked) => err(rid, ErrorCode::REVOKED),
                    Ok(Attest::Denied | Attest::Suspended) => {
                        err(rid, ErrorCode::ATTESTATION_FAILED)
                    }
                    Err(e) => err(rid, code_for(e)),
                }
            }
            VaultMsg::Fetch(m) => {
                let Some(id) = cert_id else {
                    return err(rid, ErrorCode::DENIED);
                };
                match a.fetch(
                    v,
                    &id,
                    &rid,
                    &m.name,
                    m.version,
                    &m.claims.account,
                    &m.claims.exe_path,
                    now,
                ) {
                    Ok(Fetched::Secret {
                        version,
                        wrapped,
                        soft_expiry,
                        hard_expiry,
                    }) => VaultMsg::Secret(proto::vault::Secret {
                        request_id: rid,
                        name: m.name,
                        version,
                        wrapped,
                        soft_expiry,
                        hard_expiry,
                    }),
                    Ok(Fetched::Denied) => err(rid, ErrorCode::DENIED),
                    Ok(Fetched::Revoked) => err(rid, ErrorCode::REVOKED),
                    Err(e) => err(rid, code_for(e)),
                }
            }
            _ => err(rid, ErrorCode::BAD_REQUEST),
        }
    }

    fn list(&mut self, m: &proto::vault::AdminList) -> VaultMsg {
        self.with_vault(m.request_id, |v, _| {
            // One extra entry tells us whether another page follows.
            v.list_page(&m.prefix, m.after.as_ref(), LIST_PAGE.saturating_add(1))
                .map(|mut entries| {
                    let more = entries.len() > LIST_PAGE;
                    entries.truncate(LIST_PAGE);
                    VaultMsg::AdminListResult(AdminListResult {
                        request_id: m.request_id,
                        entries: entries
                            .into_iter()
                            .map(|(name, latest_version)| ListEntry {
                                name,
                                latest_version,
                            })
                            .collect(),
                        more,
                    })
                })
        })
    }

    /// `backup now` and `backup verify` (M6 piece 5).
    fn backup(&mut self, req: &VaultMsg, now: u64) -> VaultMsg {
        let rid = *req.request_id();
        let write = matches!(req, VaultMsg::AdminBackupNow(_));
        self.with_vault(rid, |v, _| {
            if write {
                v.backup_now(now)
            } else {
                v.backup_verify(now)
            }
            .map(|_| ok_reply(rid))
        })
    }

    fn with_vault(
        &mut self,
        rid: [u8; 16],
        f: impl FnOnce(&mut Vault<S>, &mut Agents) -> Result<VaultMsg, ServiceError>,
    ) -> VaultMsg {
        match self {
            Self::Unsealed(v, a) => f(v, a).unwrap_or_else(|e| err(rid, code_for(e))),
            _ => err(rid, ErrorCode::SEALED),
        }
    }

    fn status(&mut self, request_id: [u8; 16]) -> VaultMsg {
        let role = if self.is_standby() {
            NodeRole::Standby
        } else {
            NodeRole::Primary
        };
        let (sealed, counter, unseal_nonce, standby_current) = match self {
            Self::Unsealed(v, _) => (
                false,
                v.root().ok().flatten().map_or(0, |r| r.body.counter),
                [0; 16],
                v.standby_current(),
            ),
            // Sealed, the store's counter as it stands (not yet checked
            // against the root key): how far a standby has replicated.
            Self::Sealed(sv, _) => (
                true,
                sv.storage_mut()
                    .root()
                    .ok()
                    .flatten()
                    .map_or(0, |r| r.body.counter),
                sv.unseal_nonce(),
                None,
            ),
            Self::Poisoned | Self::Halted => (true, 0, [0; 16], None),
        };
        let last_scrub = match self {
            Self::Unsealed(v, _) => v.last_scrub(),
            Self::Sealed(sv, _) => sv.last_scrub(),
            Self::Poisoned | Self::Halted => 0,
        };
        VaultMsg::AdminStatusInfo(AdminStatusInfo {
            request_id,
            sealed,
            role,
            counter,
            last_scrub,
            unseal_nonce,
            receipt: Vec::new(),
            standby_current,
        })
    }

    /// One admin's approval of an unseal without witnesses (N40): only
    /// while sealed.
    fn approve_without(&mut self, req: &VaultMsg, now: u64) -> VaultMsg {
        let rid = *req.request_id();
        match self {
            // The status, as for unseal: sealed, there is no key to sign
            // an ADMIN_OK's receipt.
            Self::Sealed(sv, _) => match sv.approve_without(req, now) {
                Ok(_) => self.status(rid),
                Err(e) => err(rid, code_for(e)),
            },
            _ => err(rid, ErrorCode::BAD_REQUEST),
        }
    }

    fn unseal(&mut self, rid: [u8; 16], kind: UnsealKind, material: &[u8], now: u64) -> VaultMsg {
        let Self::Sealed(sv, _) = self else {
            return ok_reply(rid);
        };
        if kind == UnsealKind::HsmPin {
            let pin = match sv.open_pin(&rid, material) {
                Ok(p) => p,
                Err(e) => return err(rid, code_for(e)),
            };
            return self.finish_unseal(rid, now, Some(pin.as_slice()));
        }
        let share = match sv.open_share(&rid, material) {
            Ok(s) => s,
            Err(e) => return err(rid, code_for(e)),
        };
        match sv.submit(share.as_slice()) {
            Err(e) => {
                sv.renew_nonce();
                return err(rid, code_for(e));
            }
            Ok(Progress::NeedMore { .. }) => return self.status(rid),
            Ok(Progress::Ready) => {}
        }
        self.finish_unseal(rid, now, None)
    }

    /// The shares are all in, or a PIN came: unseal.
    fn finish_unseal(&mut self, rid: [u8; 16], now: u64, pin: Option<&[u8]>) -> VaultMsg {
        let Self::Sealed(sv, agents) = core::mem::replace(self, Self::Poisoned) else {
            return err(rid, ErrorCode::INTERNAL);
        };
        let opened = match pin {
            Some(p) => sv.unseal_pin(p),
            None => sv.unseal(),
        };
        match opened {
            Ok(mut v) => {
                // Unsealed without witnesses: both approvals must hold up
                // against the CA key and the allowlist, before anything
                // is served (N40).
                if v.confirm_without(now).is_err() {
                    *self = Self::Halted;
                    return err(rid, ErrorCode::DENIED);
                }
                v.mark_unsealed(now);
                *self = Self::Unsealed(v, agents);
                self.status(rid)
            }
            Err(b) => {
                let (mut sv, e) = *b;
                sv.renew_nonce();
                *self = Self::Sealed(sv, agents);
                err(rid, code_for(e))
            }
        }
    }
}

/// Names per `INVALIDATE` frame: 300 × (2 + 255) bytes stays under the
/// 128 KiB frame limit.
const INVALIDATE_CHUNK: usize = 300;

/// `INVALIDATE` frames for `names`, at most [`MAX_PUSHES`] of them. Names
/// beyond that (a policy change touching thousands of secrets) are dropped
/// by agents when their refresh is refused, at soft expiry at the latest.
fn invalidate_pushes(names: &[SecretName]) -> Vec<Push> {
    names
        .chunks(INVALIDATE_CHUNK)
        .take(MAX_PUSHES)
        .filter_map(|chunk| {
            let msg = VaultMsg::Invalidate(Invalidate {
                request_id: crypto::rng::array(),
                entries: chunk
                    .iter()
                    .map(|n| InvalidateEntry {
                        name: n.clone(),
                        version: None,
                    })
                    .collect(),
            });
            Some(Push {
                target: Target::AllAgents,
                frame: msg.encode_frame().ok()?.to_vec(),
            })
        })
        .collect()
}

fn revoked_push(id: [u8; 16]) -> Option<Push> {
    let msg = VaultMsg::Revoked(Revoked {
        request_id: crypto::rng::array(),
    });
    Some(Push {
        target: Target::Agent(id),
        frame: msg.encode_frame().ok()?.to_vec(),
    })
}

/// The secret name an admin request targets, if any.
fn pending_op(request_id: [u8; 16], (op_id, expires_at): ([u8; 16], u64)) -> VaultMsg {
    VaultMsg::AdminPendingOp(AdminPendingOp {
        request_id,
        op_id,
        expires_at,
        receipt: Vec::new(),
    })
}

fn admin_target_name(m: &VaultMsg) -> Option<&str> {
    Some(match m {
        VaultMsg::AdminPut(x) | VaultMsg::AdminRotate(x) => x.name.as_str(),
        VaultMsg::AdminDelete(x) => x.name.as_str(),
        VaultMsg::AdminGet(x) => x.name.as_str(),
        _ => return None,
    })
}

/// Whether `m` is an admin-protocol request.
fn is_admin_msg(m: &VaultMsg) -> bool {
    matches!(
        m,
        VaultMsg::AdminStatus(_)
            | VaultMsg::AdminUnseal(_)
            | VaultMsg::AdminPut(_)
            | VaultMsg::AdminRotate(_)
            | VaultMsg::AdminDelete(_)
            | VaultMsg::AdminList(_)
            | VaultMsg::AdminGet(_)
    ) || request_id_of(m).is_some()
}

fn request_id_of(m: &VaultMsg) -> Option<[u8; 16]> {
    Some(match m {
        VaultMsg::AdminPolicyPush(x) => x.request_id,
        VaultMsg::AdminEkcaPush(x) => x.request_id,
        VaultMsg::AdminEnrollBegin(x) => x.request_id,
        VaultMsg::AdminEnrollPending(x)
        | VaultMsg::AdminOpsPending(x)
        | VaultMsg::AdminAdminList(x)
        | VaultMsg::AdminAuditVerify(x)
        | VaultMsg::AdminBackupNow(x)
        | VaultMsg::AdminBackupVerify(x)
        | VaultMsg::AdminRotateMaster(x) => x.request_id,
        VaultMsg::AdminEnrollApprove(x) => x.request_id,
        VaultMsg::AdminEnrollRevoke(x) | VaultMsg::AdminPromote(x) => x.request_id,
        VaultMsg::AdminUnsealWithout(x) => x.request_id,
        VaultMsg::AdminApprove(x) => x.request_id,
        VaultMsg::AdminCancelOp(x) => x.request_id,
        VaultMsg::AdminOpGet(x) => x.request_id,
        VaultMsg::AdminAdminAdd(x) => x.request_id,
        VaultMsg::AdminAdminRemove(x) => x.request_id,
        VaultMsg::AdminEnrollMigrate(x) => x.request_id,
        VaultMsg::AdminAuditTail(x) => x.request_id,
        VaultMsg::AdminRestore(x) => x.request_id,
        VaultMsg::AdminRekeyShares(x) => x.request_id,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service;
    use proto::SecretName;
    use proto::vault::{AdminGet, AdminSimple, AdminUnseal};

    fn tmp() -> std::path::PathBuf {
        let r: [u8; 8] = crypto::rng::array();
        let d = std::env::temp_dir().join(format!("ov-admin-{}", u64::from_be_bytes(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_standby_applies_replication_sealed_and_serves_nothing_else() {
        use proto::vault::{ReplAppend, ReplHello, ReplPhase, ReplRoot};
        let (a, b) = (tmp(), tmp());
        let (_shares, mut v) =
            service::initialise(&a, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        // The operator copies the initialised directory to the standby.
        for e in std::fs::read_dir(&a).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), b.join(e.file_name())).unwrap();
            }
        }
        let open = |d: &std::path::Path, standby: bool| {
            State::Sealed(
                SealedVault::open(d).unwrap().with_standby(standby),
                Agents::new(),
            )
        };
        let mut sb = open(&b, true);
        let node = Principal::Node;
        let rid = [3; 16];
        let hello = VaultMsg::ReplHello(ReplHello { request_id: rid });
        let VaultMsg::ReplState(before) = sb.dispatch(&node, hello.clone(), 2).0 else {
            panic!("no state");
        };
        // A write on the primary, replicated as the write path will.
        let name = SecretName::new("app/key").unwrap();
        v.put(&name, b"value", NO_POLICY, 3).unwrap();
        let store = v.storage_mut();
        let idx = before.tree_size;
        let rec = store.record(idx).unwrap();
        let root = store.root().unwrap().unwrap();
        let app = VaultMsg::ReplAppend(ReplAppend {
            request_id: rid,
            index: idx,
            catchup: false,
            record: rec.encode(),
        });
        assert!(matches!(
            sb.dispatch(&node, app.clone(), 3).0,
            VaultMsg::ReplState(_)
        ));
        let commit = VaultMsg::ReplRoot(ReplRoot {
            request_id: rid,
            phase: ReplPhase::Commit,
            root: root.encode(),
        });
        let VaultMsg::ReplState(after) = sb.dispatch(&node, commit, 3).0 else {
            panic!("not committed");
        };
        assert_eq!(after.root, root.encode());
        // Only the node may replicate, and only to a standby.
        let admin = Principal::Admin {
            name: "alice".into(),
            cert: [0; 32],
        };
        let denied = |m: VaultMsg| matches!(m, VaultMsg::Error(e) if e.code == ErrorCode::DENIED);
        let mut primary = open(&a, false);
        assert!(denied(primary.dispatch(&node, hello.clone(), 4).0));
        assert!(!matches!(
            sb.dispatch(&admin, hello, 4).0,
            VaultMsg::ReplState(_)
        ));
        // The node certificate can't do anything else on a standby.
        let status = VaultMsg::AdminStatus(AdminSimple { request_id: rid });
        assert!(denied(sb.dispatch(&node, status.clone(), 4).0));
        // A standby serves no secrets and takes no writes; status works.
        let fetch = VaultMsg::Fetch(proto::vault::Fetch {
            request_id: rid,
            name: name.clone(),
            version: None,
            claims: proto::vault::CallerClaims::default(),
        });
        let unavailable =
            |m: VaultMsg| matches!(m, VaultMsg::Error(e) if e.code == ErrorCode::UNAVAILABLE);
        assert!(unavailable(
            sb.dispatch(&Principal::Agent([1; 16]), fetch, 4).0
        ));
        assert!(matches!(
            sb.dispatch(&admin, status, 4).0,
            VaultMsg::AdminStatusInfo(_)
        ));
        std::fs::remove_dir_all(a).unwrap();
        std::fs::remove_dir_all(b).unwrap();
    }

    /// Records reach the standby; roots never do. Captures the appends.
    #[derive(Debug)]
    struct LoseRoots(crate::store::Store, Vec<VaultMsg>);

    impl crate::replica::Link for LoseRoots {
        fn call(&mut self, req: &VaultMsg) -> Result<VaultMsg, crate::replica::LinkDown> {
            match req {
                VaultMsg::ReplRoot(_) => Err(crate::replica::LinkDown),
                VaultMsg::ReplAppend(_) => {
                    self.1.push(req.clone());
                    Ok(crate::replica::apply(&mut self.0, req).0)
                }
                _ => Ok(crate::replica::apply(&mut self.0, req).0),
            }
        }
    }

    /// The vault in `a` writes `secret` with its standby in `b`, which
    /// gets the record but not the root; the write isn't confirmed.
    /// Returns the replication message that carried the record.
    fn write_unrooted(
        a: &std::path::Path,
        b: &std::path::Path,
        shares: &[memlock::LockedBuf],
        secret: &SecretName,
    ) -> VaultMsg {
        let mut sv = SealedVault::open(a).unwrap();
        sv.submit(shares[0].as_slice()).unwrap();
        sv.submit(shares[1].as_slice()).unwrap();
        let mut pv = sv.unseal().map_err(|e| e.1).unwrap();
        let link = std::sync::Arc::new(std::sync::Mutex::new(None));
        let sb = crate::store::Store::open(b, pv.root_public()).unwrap();
        pv.set_link(Box::new(Shared(link.clone())));
        *link.lock().unwrap() = Some(LoseRoots(sb, Vec::new()));
        assert!(matches!(
            pv.put(secret, b"confirmed?", [0; 32], 50),
            Err(ServiceError::NotReplicated)
        ));
        let got = link.lock().unwrap().take().unwrap();
        got.1.into_iter().last().unwrap()
    }

    #[derive(Debug)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Option<LoseRoots>>>);

    impl crate::replica::Link for Shared {
        fn call(&mut self, req: &VaultMsg) -> Result<VaultMsg, crate::replica::LinkDown> {
            self.0.lock().unwrap().as_mut().unwrap().call(req)
        }
    }

    #[test]
    fn two_admins_promote_an_unsealed_standby_for_good() {
        use proto::vault::{AdminById, ReplHello};
        let (a, b) = (tmp(), tmp());
        let (shares, mut v) =
            service::initialise(&a, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let mut admin = |name: &str| {
            let (key, spki) = crate::pki::generate_admin_key().unwrap();
            (v.issue_admin(name, &spki, 1).unwrap(), key)
        };
        let (acert, akey) = admin("alice");
        let (bcert, bkey) = admin("bob");
        crate::admins::create(
            &mut v,
            &[
                ("alice".into(), acert.clone()),
                ("bob".into(), bcert.clone()),
            ],
            2,
        )
        .unwrap();
        drop(v);
        for e in std::fs::read_dir(&a).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), b.join(e.file_name())).unwrap();
            }
        }
        let unsealed = |d: &std::path::Path, standby: bool| {
            let mut sv = SealedVault::open(d).unwrap().with_standby(standby);
            sv.submit(shares[0].as_slice()).unwrap();
            sv.submit(shares[1].as_slice()).unwrap();
            State::Unsealed(sv.unseal().map_err(|e| e.1).unwrap(), Agents::new())
        };
        let vote = |st: &mut State, cert: &[u8], key: &[u8], rid: u8, t: u64| {
            let mut m = VaultMsg::AdminPromote(AdminById {
                request_id: [rid; 16],
                id: [0; 16],
                issued_at: t,
                auth: crate::adminseal::unsigned(),
            });
            crate::adminseal::sign_request(&mut m, |label, msg| {
                crate::adminsig::sign(key, cert, label, msg)
            })
            .unwrap();
            let who = Principal::Admin {
                name: "x".into(),
                cert: crate::admins::fingerprint(cert),
            };
            st.dispatch(&who, m, t).0
        };
        let code = |m: &VaultMsg| match m {
            VaultMsg::Error(e) => Some(e.code),
            _ => None,
        };
        // A primary is never promoted.
        let mut pri = unsealed(&a, false);
        assert_eq!(
            code(&vote(&mut pri, &acert, &akey, 1, 100)),
            Some(ErrorCode::BAD_REQUEST)
        );
        drop(pri);
        // The primary writes; its standby gets the record, never the root
        // (the primary dies): not confirmed, but kept at promotion.
        let secret = SecretName::new("app/last").unwrap();
        let append = write_unrooted(&a, &b, &shares, &secret);
        let mut st = unsealed(&b, true);
        assert!(st.is_standby());
        // The standby restarted since (dropping the record); it arrives
        // again, and the primary dies for good.
        let (reply, _) = st.dispatch(&Principal::Node, append, 99);
        assert!(matches!(reply, VaultMsg::ReplState(_)), "{reply:?}");
        // One admin twice is one vote; a vote expires.
        let n = Some(ErrorCode::NEEDS_APPROVAL);
        assert_eq!(code(&vote(&mut st, &acert, &akey, 2, 100)), n);
        assert_eq!(code(&vote(&mut st, &acert, &akey, 3, 101)), n);
        let late = 101 + service::PROMOTE_WINDOW + 1;
        assert_eq!(code(&vote(&mut st, &bcert, &bkey, 4, late)), n);
        assert!(st.is_standby());
        // A second admin in time promotes it.
        assert!(matches!(
            vote(&mut st, &acert, &akey, 5, late + 1),
            VaultMsg::AdminOk(_)
        ));
        assert!(!st.is_standby());
        // The confirmed write survived, and the new primary writes.
        let State::Unsealed(v, _) = &mut st else {
            panic!("sealed")
        };
        assert_eq!(
            v.get(&secret, None).unwrap().value.as_slice(),
            b"confirmed?"
        );
        assert_eq!(v.put(&secret, b"next", [0; 32], late + 1).unwrap(), 2);
        // The old primary's replication is refused from now on.
        let hello = VaultMsg::ReplHello(ReplHello {
            request_id: [6; 16],
        });
        assert_eq!(
            code(&st.dispatch(&Principal::Node, hello, late + 2).0),
            Some(ErrorCode::DENIED)
        );
        drop(st);
        // Restarted with --standby by mistake: still the primary.
        assert!(
            !SealedVault::open(&b)
                .unwrap()
                .with_standby(true)
                .is_standby()
        );
        std::fs::remove_dir_all(a).unwrap();
        std::fs::remove_dir_all(b).unwrap();
    }

    #[test]
    fn unlisted_admin_certificates_are_refused() {
        let dir = tmp();
        let (_shares, mut v) =
            service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let (_k, spki) = crate::pki::generate_admin_key().unwrap();
        let cert = v.issue_admin("alice", &spki, 1).unwrap();
        let mut st = State::Unsealed(v, Agents::new());
        let status = || {
            VaultMsg::AdminStatus(AdminSimple {
                request_id: [1; 16],
            })
        };
        let as_cert = |st: &mut State, fp: [u8; 32]| {
            let who = Principal::Admin {
                name: "alice".into(),
                cert: fp,
            };
            st.dispatch(&who, status(), 2).0
        };
        // No list yet (a vault from before step 8): any CA admin is served.
        assert!(matches!(
            as_cert(&mut st, [9; 32]),
            VaultMsg::AdminStatusInfo(_)
        ));
        if let State::Unsealed(v, _) = &mut st {
            crate::admins::create(v, &[("alice".into(), cert.clone())], 2).unwrap();
        }
        let fp = crate::admins::fingerprint(&cert);
        assert!(matches!(as_cert(&mut st, fp), VaultMsg::AdminStatusInfo(_)));
        assert!(matches!(
            as_cert(&mut st, [9; 32]),
            VaultMsg::Error(e) if e.code == ErrorCode::DENIED
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        clippy::many_single_char_names,
        reason = "one end-to-end scenario"
    )]
    fn sealed_refuses_then_unseals_then_serves() {
        let dir = tmp();
        let (shares, mut v) =
            service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let admin = |v: &mut Vault<Store>, who: &str| {
            let (key, spki) = crate::pki::generate_admin_key().unwrap();
            (v.issue_admin(who, &spki, 1).unwrap(), key)
        };
        let (acert, akey) = admin(&mut v, "alice");
        let (bcert, bkey) = admin(&mut v, "bob");
        drop(v);
        let mut st = State::Sealed(SealedVault::open(&dir).unwrap(), Agents::new());
        let name = SecretName::new("a/b").unwrap();
        let kp = crate::adminseal::KeeperPub::load(&dir).unwrap();
        let put_as = |key: &[u8], cert: &[u8], rotate: bool| {
            let m = crate::adminseal::put_message(
                &kp,
                crypto::rng::array(),
                name.clone(),
                b"v",
                3,
                rotate,
            )
            .unwrap();
            crate::adminseal::signed_with(key, cert, m).unwrap()
        };
        let put = || put_as(&akey, &acert, false);
        assert!(
            matches!(st.handle("alice", put(), 2), VaultMsg::Error(e) if e.code == ErrorCode::SEALED)
        );

        let nonce = |st: &State| match st {
            State::Sealed(sv, _) => sv.unseal_nonce(),
            _ => panic!("not sealed"),
        };
        let unseal_with = |rid: [u8; 16], nonce: [u8; 16], s: &[u8]| {
            VaultMsg::AdminUnseal(crate::adminseal::unseal_message(&kp, rid, &nonce, s).unwrap())
        };
        let n0 = nonce(&st);
        let m = unseal_with(crypto::rng::array(), n0, b"junk");
        assert!(
            matches!(st.handle("alice", m, 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        // A bad share renews the nonce: shares sealed before it are refused.
        assert_ne!(nonce(&st), n0);
        let m = unseal_with(crypto::rng::array(), n0, shares[0].as_slice());
        assert!(
            matches!(st.handle("alice", m, 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        // A share in plaintext, or sealed for another keeper start, is refused.
        let plain = VaultMsg::AdminUnseal(AdminUnseal {
            request_id: [2; 16],
            kind: UnsealKind::Share,
            material: SecretBytes::from_slice(shares[0].as_slice()),
        });
        assert!(
            matches!(st.handle("alice", plain, 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        let stale = VaultMsg::AdminUnseal(
            crate::adminseal::unseal_message(&kp, [2; 16], &[0; 16], shares[0].as_slice()).unwrap(),
        );
        assert!(
            matches!(st.handle("alice", stale, 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        let first = unseal_with([3; 16], nonce(&st), shares[0].as_slice());
        assert!(
            matches!(st.handle("alice", first.clone(), 2), VaultMsg::AdminStatusInfo(s) if s.sealed)
        );
        // The same sealed share again (a frontend replaying it) is refused.
        assert!(
            matches!(st.handle("alice", first, 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        let second = unseal_with([4; 16], nonce(&st), shares[1].as_slice());
        let done = st.handle("alice", second.clone(), 2);
        assert!(matches!(&done, VaultMsg::AdminStatusInfo(s) if !s.sealed));
        assert!(st.is_unsealed());
        // The unseal outcome comes with the keeper's receipt.
        assert!(crate::adminseal::receipt_valid(&kp.root, &second, &done));

        // A put the frontend redirected to another name is refused, even
        // signed: the value is sealed for the name.
        let VaultMsg::AdminPut(mut bad) =
            crate::adminseal::put_message(&kp, [1; 16], name.clone(), b"v", 3, false).unwrap()
        else {
            panic!()
        };
        bad.name = SecretName::new("a/c").unwrap();
        let bad = crate::adminseal::signed_with(&akey, &acert, VaultMsg::AdminPut(bad)).unwrap();
        assert!(
            matches!(st.handle("alice", bad, 3), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        // So is a rotate relabelled as a put (no INVALIDATE would follow).
        let VaultMsg::AdminRotate(r) = put_as(&akey, &acert, true) else {
            panic!()
        };
        let relabelled =
            crate::adminseal::signed_with(&akey, &acert, VaultMsg::AdminPut(r)).unwrap();
        assert!(
            matches!(st.handle("alice", relabelled, 3), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        // An unsigned put (the frontend making one up) is refused.
        let unsigned =
            crate::adminseal::put_message(&kp, [5; 16], name.clone(), b"x", 3, false).unwrap();
        assert!(
            matches!(st.handle("alice", unsigned, 3), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );

        // The keeper signs a receipt for exactly the request it carried out.
        let req = put();
        let ok = st.handle("alice", req.clone(), 3);
        assert!(matches!(ok, VaultMsg::AdminOk(_)));
        assert!(crate::adminseal::receipt_valid(&kp.root, &req, &ok));
        assert!(!crate::adminseal::receipt_valid(&kp.root, &put(), &ok));
        let forged = VaultMsg::AdminOk(AdminOk {
            request_id: *req.request_id(),
            receipt: Vec::new(),
        });
        assert!(!crate::adminseal::receipt_valid(&kp.root, &req, &forged));
        // A replay of the signed put is refused.
        assert!(
            matches!(st.handle("alice", req, 3), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        let op = Op::Get {
            name: name.clone(),
            version: None,
        }
        .encode()
        .unwrap();
        let get = VaultMsg::AdminGet(AdminGet {
            request_id: [3; 16],
            name: name.clone(),
            version: None,
            op_id: None,
            issued_at: 4,
            auth: crate::adminsig::sign(&akey, &acert, ops::OP_LABEL, &ops::op_message(4, &op))
                .unwrap(),
            reply_key: Vec::new(),
        });
        // Off by default: denied until enabled.
        assert!(
            matches!(st.handle("alice", get.clone(), 4), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        if let State::Unsealed(v, _) = &mut st {
            v.set_admin_get(true);
        }
        // Enabled, a read is two-person: alice asks, bob approves, and only
        // alice can collect it, once.
        let VaultMsg::AdminPendingOp(p) = st.handle("alice", get, 4) else {
            panic!("break-glass read is not pending");
        };
        let VaultMsg::AdminOpList(l) = st.handle(
            "bob",
            VaultMsg::AdminOpsPending(AdminSimple {
                request_id: [5; 16],
            }),
            4,
        ) else {
            panic!("no list");
        };
        let review = l.entries[0].review;
        let approve = VaultMsg::AdminApprove(proto::vault::AdminApproveOp {
            request_id: [5; 16],
            op_id: p.op_id,
            review,
            auth: crate::adminsig::sign(
                &bkey,
                &bcert,
                ops::APPROVE_OP_LABEL,
                &ops::approve_op_message(&p.op_id, &review),
            )
            .unwrap(),
        });
        assert!(matches!(st.handle("bob", approve, 4), VaultMsg::AdminOk(_)));
        let reply = crypto::e2e::AgentKemSecret::generate().unwrap();
        let reply_pk = reply.public_key().unwrap();
        let collect = |cert: &[u8], key: &[u8]| {
            VaultMsg::AdminGet(AdminGet {
                request_id: [6; 16],
                name: name.clone(),
                version: None,
                op_id: Some(p.op_id),
                issued_at: 4,
                auth: crate::adminsig::sign(
                    key,
                    cert,
                    ops::COLLECT_LABEL,
                    &ops::collect_message(&p.op_id, 4, &reply_pk),
                )
                .unwrap(),
                reply_key: reply_pk.clone(),
            })
        };
        assert!(matches!(
            st.handle("bob", collect(&bcert, &bkey), 4),
            VaultMsg::Error(e) if e.code == ErrorCode::DENIED
        ));
        let req = collect(&acert, &akey);
        let answer = st.handle("alice", req.clone(), 4);
        // The sealed value comes with the keeper's receipt, so a frontend
        // can't substitute a value of its own sealed to the public reply key.
        assert!(crate::adminseal::receipt_valid(&kp.root, &req, &answer));
        match answer {
            VaultMsg::AdminSecretValue(s) => {
                // Sealed to the one-time key: only the asking vaultctl opens it.
                assert_ne!(s.value.expose(), b"v");
                let info = crate::adminseal::get_info(&[6; 16], &p.op_id, &name, 1).unwrap();
                let v = crypto::e2e::open_with(&reply, &info, s.value.expose()).unwrap();
                assert_eq!((s.version, v.as_slice()), (1, &b"v"[..]));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            st.handle("alice", collect(&acert, &akey), 4),
            VaultMsg::Error(e) if e.code == ErrorCode::NOT_FOUND
        ));
        let backup = VaultMsg::AdminBackupNow(AdminSimple {
            request_id: [4; 16],
        });
        assert!(matches!(
            st.handle("alice", backup, 5),
            VaultMsg::AdminOk(_)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_signed_request_from_before_a_restart_is_refused_after_it() {
        // N67: the replay list is in memory, so a request captured before
        // a restart must not be accepted after the next unseal.
        let dir = tmp();
        let (shares, mut v) =
            service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let (key, spki) = crate::pki::generate_admin_key().unwrap();
        let cert = v.issue_admin("alice", &spki, 1).unwrap();
        drop(v);
        let kp = crate::adminseal::KeeperPub::load(&dir).unwrap();
        let name = SecretName::new("a/b").unwrap();
        let put_at = |at: u64| {
            let m = crate::adminseal::put_message(
                &kp,
                crypto::rng::array(),
                name.clone(),
                b"v",
                at,
                false,
            )
            .unwrap();
            crate::adminseal::signed_with(&key, &cert, m).unwrap()
        };
        let unsealed_at = |now: u64| {
            let mut st = State::Sealed(SealedVault::open(&dir).unwrap(), Agents::new());
            for s in &shares[..2] {
                let State::Sealed(sv, _) = &st else {
                    panic!("not sealed")
                };
                let m = VaultMsg::AdminUnseal(
                    crate::adminseal::unseal_message(
                        &kp,
                        crypto::rng::array(),
                        &sv.unseal_nonce(),
                        s.as_slice(),
                    )
                    .unwrap(),
                );
                st.handle("alice", m, now);
            }
            assert!(st.is_unsealed());
            st
        };
        let mut st = unsealed_at(1000);
        let captured = put_at(1000);
        assert!(matches!(
            st.handle("alice", captured.clone(), 1000),
            VaultMsg::AdminOk(_)
        ));
        drop(st);
        // Restarted and unsealed 100 s later: well inside the clock skew
        // allowed, but the request predates this unseal.
        let mut st = unsealed_at(1100);
        assert!(matches!(
            st.handle("alice", captured, 1100),
            VaultMsg::Error(_)
        ));
        // A request made now is fine.
        assert!(matches!(
            st.handle("alice", put_at(1100), 1100),
            VaultMsg::AdminOk(_)
        ));
    }

    #[test]
    fn the_scrub_runs_daily_and_a_flipped_bit_halts_the_vault() {
        let dir = tmp();
        let (_shares, mut vault) =
            service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let name = SecretName::new("app/db").unwrap();
        vault.put(&name, b"one", [0; 32], 1).unwrap();
        vault.put(&name, b"two", [0; 32], 2).unwrap();
        let mut st = State::Unsealed(vault, Agents::new());
        let status = |st: &mut State, t: u64| match st
            .dispatch(
                &Principal::Admin {
                    name: "x".into(),
                    cert: [0; 32],
                },
                VaultMsg::AdminStatus(AdminSimple {
                    request_id: crypto::rng::array(),
                }),
                t,
            )
            .0
        {
            VaultMsg::AdminStatusInfo(i) => Some(i.last_scrub),
            // A halted vault answers with an error.
            _ => None,
        };
        // The first request scrubs; the next only after a day.
        let t0 = 1_000;
        assert_eq!(status(&mut st, t0), Some(t0));
        assert_eq!(status(&mut st, t0 + service::SCRUB_EVERY - 1), Some(t0));
        // A bit flips on disk under the running vault: the next scrub
        // halts it.
        let log = dir.join(crate::store::log::LOG_FILE);
        let mut b = std::fs::read(&log).unwrap();
        let at = b.len() - 3;
        b[at] ^= 0x01;
        std::fs::write(&log, &b).unwrap();
        assert!(!st.is_halted());
        status(&mut st, t0 + service::SCRUB_EVERY);
        assert!(st.is_halted());
        drop(st);
        // Sealed (the store verified at open, then damaged): the same.
        b[at] ^= 0x01;
        std::fs::write(&log, &b).unwrap();
        let sv = SealedVault::open(&dir).unwrap();
        let mut st = State::Sealed(sv, Agents::new());
        assert_eq!(status(&mut st, t0), Some(t0));
        b[at] ^= 0x01;
        std::fs::write(&log, &b).unwrap();
        status(&mut st, t0 + service::SCRUB_EVERY);
        assert!(st.is_halted());
        // Halted, it serves status only.
        let rid = [9; 16];
        let (reply, _) = st.dispatch(
            &Principal::Admin {
                name: "x".into(),
                cert: [0; 32],
            },
            VaultMsg::AdminList(proto::vault::AdminList {
                request_id: rid,
                prefix: String::new(),
                after: None,
            }),
            t0 + service::SCRUB_EVERY + 1,
        );
        assert!(matches!(reply, VaultMsg::Error(e) if e.code == ErrorCode::UNAVAILABLE));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
