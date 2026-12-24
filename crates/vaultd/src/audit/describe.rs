//! What an audit entry says about a request and its reply.
//!
//! One place maps every request type to an operation name, the secret
//! name and version it touches, and every reply to a decision, so a new
//! message type can't be served without a deliberate line here (the match
//! has no catch-all for requests).

use super::Decision;
use crate::pki::hex16;
use crate::session::Principal;
use proto::vault::{ErrorCode, VaultMsg};

/// The request side of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// Operation name.
    pub op: &'static str,
    /// The secret touched, if any.
    pub name: Option<String>,
    /// Its version, if the request names one.
    pub version: Option<u64>,
}

const fn op(op: &'static str) -> Described {
    Described {
        op,
        name: None,
        version: None,
    }
}

/// Who asked, as the audit log records it.
#[must_use]
pub fn who(p: &Principal) -> String {
    match p {
        Principal::Admin { name, .. } => format!("admin:{name}"),
        Principal::Agent(id) => format!("agent:{}", hex16(id)),
        Principal::Anonymous => "anonymous".to_owned(),
        Principal::Node => "node".to_owned(),
    }
}

/// The operation, secret and version of a request.
#[must_use]
pub fn describe(req: &VaultMsg) -> Described {
    let named = |o, n: &proto::SecretName, v| Described {
        op: o,
        name: Some(n.as_str().to_owned()),
        version: v,
    };
    match req {
        VaultMsg::Fetch(f) => named("fetch", &f.name, f.version),
        VaultMsg::AdminGet(g) => named("get", &g.name, g.version),
        VaultMsg::AdminPut(p) => named("put", &p.name, None),
        VaultMsg::AdminRotate(p) => named("rotate", &p.name, None),
        VaultMsg::AdminDelete(d) => named("delete", &d.name, None),
        VaultMsg::Hello(_) => op("hello"),
        VaultMsg::AttestResponse(_) => op("attest"),
        VaultMsg::CertIssue(_) => op("cert-issue"),
        VaultMsg::AttestCredential(_) => op("attest-credential"),
        VaultMsg::AdminStatus(_) => op("status"),
        VaultMsg::ReplHello(_) => op("repl-hello"),
        VaultMsg::ReplAppend(a) => Described {
            op: "repl-append",
            name: None,
            version: Some(a.index),
        },
        VaultMsg::ReplRoot(_) => op("repl-root"),
        VaultMsg::AdminUnseal(_) => op("unseal"),
        VaultMsg::AdminList(_) => op("list"),
        VaultMsg::AdminPolicyPush(_) => op("policy-push"),
        VaultMsg::AdminEkcaPush(_) => op("ekca-push"),
        VaultMsg::AdminEnrollBegin(_) => op("enroll-begin"),
        VaultMsg::AdminEnrollPending(_) => op("enroll-pending"),
        VaultMsg::AdminEnrollApprove(_) => op("enroll-approve"),
        VaultMsg::AdminEnrollRevoke(_) => op("enroll-revoke"),
        VaultMsg::AdminEnrollMigrate(_) => op("enroll-migrate"),
        VaultMsg::AdminApprove(_) => op("approve"),
        VaultMsg::AdminCancelOp(_) => op("cancel"),
        VaultMsg::AdminOpsPending(_) => op("ops-pending"),
        VaultMsg::AdminOpGet(_) => op("op-get"),
        VaultMsg::AdminAdminAdd(_) => op("admin-add"),
        VaultMsg::AdminAdminRemove(_) => op("admin-remove"),
        VaultMsg::AdminAdminList(_) => op("admin-list"),
        VaultMsg::AdminAuditTail(_) => op("audit-tail"),
        VaultMsg::AdminAuditVerify(_) => op("audit-verify"),
        VaultMsg::AdminBackupNow(_) => op("backup-now"),
        VaultMsg::AdminBackupVerify(_) => op("backup-verify"),
        VaultMsg::AdminRestore(_) => op("restore"),
        VaultMsg::AdminRekeyShares(_) => op("rekey-shares"),
        VaultMsg::AdminRotateMaster(_) => op("rotate-master"),
        VaultMsg::AdminPromote(_) => op("promote"),
        VaultMsg::AdminUnsealWithout(_) => op("unseal-without-witnesses"),
        // Server-to-client messages arriving as requests: refused by
        // dispatch, still logged.
        VaultMsg::AttestChallenge(_)
        | VaultMsg::Secret(_)
        | VaultMsg::Invalidate(_)
        | VaultMsg::Revoked(_)
        | VaultMsg::Error(_)
        | VaultMsg::AdminOk(_)
        | VaultMsg::AdminPendingOp(_)
        | VaultMsg::AdminStatusInfo(_)
        | VaultMsg::AdminListResult(_)
        | VaultMsg::AdminSecretValue(_)
        | VaultMsg::AdminEnrollCode(_)
        | VaultMsg::AdminEnrollList(_)
        | VaultMsg::AdminOpList(_)
        | VaultMsg::AdminAdmins(_)
        | VaultMsg::AdminOpRecord(_)
        | VaultMsg::AdminAuditEntries(_)
        | VaultMsg::ReplState(_) => op("invalid"),
    }
}

/// The decision a reply records. A pending two-person operation is
/// allowed (it was accepted for approval); refusals by authentication,
/// policy, tier or seal state are denials.
#[must_use]
pub fn decision(reply: &VaultMsg) -> Decision {
    match reply {
        VaultMsg::Error(e) => match e.code {
            ErrorCode::DENIED
            | ErrorCode::SEALED
            | ErrorCode::REVOKED
            | ErrorCode::ATTESTATION_FAILED
            | ErrorCode::ROLLED_BACK
            | ErrorCode::NO_WITNESS
            | ErrorCode::NEEDS_APPROVAL => Decision::Deny,
            _ => Decision::Error,
        },
        _ => Decision::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::SecretName;
    use proto::vault::{AdminSimple, CallerClaims, Error, Fetch};

    #[test]
    fn names_and_versions_are_recorded() {
        let g = VaultMsg::Fetch(Fetch {
            request_id: [1; 16],
            name: SecretName::new("app/db").unwrap(),
            version: Some(4),
            claims: CallerClaims {
                account: "app".into(),
                app_name: String::new(),
                exe_path: String::new(),
                exe_hash: Vec::new(),
            },
        });
        assert_eq!(
            describe(&g),
            Described {
                op: "fetch",
                name: Some("app/db".into()),
                version: Some(4)
            }
        );
        let s = VaultMsg::AdminStatus(AdminSimple {
            request_id: [1; 16],
        });
        assert_eq!(describe(&s), op("status"));
    }

    #[test]
    fn decisions_follow_error_codes() {
        let e = |code| {
            VaultMsg::Error(Error {
                request_id: [0; 16],
                code,
            })
        };
        assert_eq!(decision(&e(ErrorCode::DENIED)), Decision::Deny);
        assert_eq!(decision(&e(ErrorCode::SEALED)), Decision::Deny);
        assert_eq!(decision(&e(ErrorCode::INTERNAL)), Decision::Error);
        assert_eq!(decision(&e(ErrorCode::NOT_FOUND)), Decision::Error);
        let ok = VaultMsg::AdminStatus(AdminSimple {
            request_id: [0; 16],
        });
        assert_eq!(decision(&ok), Decision::Allow);
    }

    #[test]
    fn principals_are_named() {
        assert_eq!(who(&Principal::Anonymous), "anonymous");
        assert_eq!(
            who(&Principal::Agent([0xab; 16])),
            format!("agent:{}", "ab".repeat(16))
        );
        let a = Principal::Admin {
            name: "alice".into(),
            cert: [0; 32],
        };
        assert_eq!(who(&a), "admin:alice");
    }
}
