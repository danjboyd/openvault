//! Admin request dispatch (spec § Admin interface), independent of transport.
//!
//! The TLS frontend authenticates the admin from the client certificate and
//! passes the decoded request here; the response goes back on the same
//! connection. In M1 every authenticated admin may do every admin operation;
//! per-admin roles and the multi-admin approval flow (`NEEDS_APPROVAL`) come
//! with the policy engine in M2.

use crate::keeper::{KeeperError, Progress};
use crate::service::{SealedVault, ServiceError, Vault};
use crate::storage::Storage;
use crate::store::Store;
use crate::store::StoreError;
use proto::SecretBytes;
use proto::vault::{
    AdminListResult, AdminOk, AdminSecretValue, AdminStatusInfo, Error as ErrMsg, ErrorCode,
    ListEntry, NodeRole, UnsealKind, VaultMsg,
};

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
    /// Waiting for unseal shares.
    Sealed(SealedVault<S>),
    /// Serving.
    Unsealed(Vault<S>),
    /// Transitional placeholder while ownership moves; never observed.
    Poisoned,
}

fn err(request_id: [u8; 16], code: ErrorCode) -> VaultMsg {
    VaultMsg::Error(ErrMsg { request_id, code })
}

fn code_for(e: ServiceError) -> ErrorCode {
    match e {
        ServiceError::NotFound | ServiceError::Store(StoreError::NotFound) => ErrorCode::NOT_FOUND,
        ServiceError::Keeper(KeeperError::BadShare | KeeperError::WrongKey) => ErrorCode::DENIED,
        ServiceError::Store(StoreError::Conflict | StoreError::Invalid) => ErrorCode::BAD_REQUEST,
        ServiceError::NotInitialised => ErrorCode::SEALED,
        _ => ErrorCode::INTERNAL,
    }
}

impl<S: Storage> State<S> {
    /// Whether the vault is serving.
    #[must_use]
    pub fn is_unsealed(&self) -> bool {
        matches!(self, Self::Unsealed(_))
    }

    /// Whether a write failed after its append and the vault must restart.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        matches!(self, Self::Unsealed(v) if v.is_halted())
    }

    /// Handle one admin request from authenticated admin `_admin`.
    pub fn handle(&mut self, _admin: &str, req: VaultMsg, now: u64) -> VaultMsg {
        match req {
            VaultMsg::AdminStatus(m) => self.status(m.request_id),
            VaultMsg::AdminUnseal(m) => self.unseal(m.request_id, m.kind, m.material.expose()),
            VaultMsg::AdminPut(m) | VaultMsg::AdminRotate(m) => {
                self.with_vault(m.request_id, |v| {
                    v.put(&m.name, m.value.expose(), NO_POLICY, now).map(|_| {
                        VaultMsg::AdminOk(AdminOk {
                            request_id: m.request_id,
                        })
                    })
                })
            }
            VaultMsg::AdminDelete(m) => self.with_vault(m.request_id, |v| {
                v.delete(&m.name, now).map(|_| {
                    VaultMsg::AdminOk(AdminOk {
                        request_id: m.request_id,
                    })
                })
            }),
            VaultMsg::AdminGet(m) if !matches!(self, Self::Unsealed(v) if v.admin_get_allowed()) => {
                // Break-glass reads are off unless vaultd runs with -g.
                match self {
                    Self::Unsealed(_) => err(m.request_id, ErrorCode::DENIED),
                    _ => err(m.request_id, ErrorCode::SEALED),
                }
            }
            VaultMsg::AdminGet(m) => self.with_vault(m.request_id, |v| {
                v.get(&m.name, m.version).map(|s| {
                    VaultMsg::AdminSecretValue(AdminSecretValue {
                        request_id: m.request_id,
                        name: m.name.clone(),
                        version: s.version,
                        value: SecretBytes::from_slice(s.value.as_slice()),
                    })
                })
            }),
            VaultMsg::AdminList(m) => self.with_vault(m.request_id, |v| {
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
            }),
            other => match request_id_of(&other) {
                // Recognised admin operations from later milestones.
                Some(rid) => err(rid, ErrorCode::UNAVAILABLE),
                None => err([0; 16], ErrorCode::BAD_REQUEST),
            },
        }
    }

    fn with_vault(
        &mut self,
        rid: [u8; 16],
        f: impl FnOnce(&mut Vault<S>) -> Result<VaultMsg, ServiceError>,
    ) -> VaultMsg {
        match self {
            Self::Unsealed(v) => f(v).unwrap_or_else(|e| err(rid, code_for(e))),
            _ => err(rid, ErrorCode::SEALED),
        }
    }

    fn status(&mut self, request_id: [u8; 16]) -> VaultMsg {
        let (sealed, counter) = match self {
            Self::Unsealed(v) => (false, v.root().ok().flatten().map_or(0, |r| r.body.counter)),
            _ => (true, 0),
        };
        VaultMsg::AdminStatusInfo(AdminStatusInfo {
            request_id,
            sealed,
            role: NodeRole::Primary,
            counter,
            last_scrub: 0,
        })
    }

    fn unseal(&mut self, rid: [u8; 16], kind: UnsealKind, material: &[u8]) -> VaultMsg {
        if kind != UnsealKind::Share {
            // HSM unseal is decision 2's alternative; not built.
            return err(rid, ErrorCode::UNAVAILABLE);
        }
        let Self::Sealed(sv) = self else {
            return VaultMsg::AdminOk(AdminOk { request_id: rid });
        };
        match sv.submit(material) {
            Err(e) => return err(rid, code_for(e)),
            Ok(Progress::NeedMore { .. }) => return self.status(rid),
            Ok(Progress::Ready) => {}
        }
        let Self::Sealed(sv) = core::mem::replace(self, Self::Poisoned) else {
            return err(rid, ErrorCode::INTERNAL);
        };
        match sv.unseal() {
            Ok(v) => {
                *self = Self::Unsealed(v);
                self.status(rid)
            }
            Err(b) => {
                let (sv, e) = *b;
                *self = Self::Sealed(sv);
                err(rid, code_for(e))
            }
        }
    }
}

fn request_id_of(m: &VaultMsg) -> Option<[u8; 16]> {
    Some(match m {
        VaultMsg::AdminPolicyPush(x) => x.request_id,
        VaultMsg::AdminEnrollBegin(x) => x.request_id,
        VaultMsg::AdminEnrollPending(x)
        | VaultMsg::AdminAuditVerify(x)
        | VaultMsg::AdminBackupNow(x)
        | VaultMsg::AdminBackupVerify(x)
        | VaultMsg::AdminRotateMaster(x)
        | VaultMsg::AdminPromote(x) => x.request_id,
        VaultMsg::AdminEnrollApprove(x)
        | VaultMsg::AdminEnrollRevoke(x)
        | VaultMsg::AdminApprove(x) => x.request_id,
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
    use proto::vault::{AdminGet, AdminPut, AdminSimple, AdminUnseal};

    fn tmp() -> std::path::PathBuf {
        let r: [u8; 8] = crypto::rng::array();
        let d = std::env::temp_dir().join(format!("ov-admin-{}", u64::from_be_bytes(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sealed_refuses_then_unseals_then_serves() {
        let dir = tmp();
        let (shares, v) = service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        drop(v);
        let mut st = State::Sealed(SealedVault::open(&dir).unwrap());
        let name = SecretName::new("a/b").unwrap();
        let put = || {
            VaultMsg::AdminPut(AdminPut {
                request_id: [1; 16],
                name: name.clone(),
                value: SecretBytes::from_slice(b"v"),
            })
        };
        assert!(
            matches!(st.handle("alice", put(), 2), VaultMsg::Error(e) if e.code == ErrorCode::SEALED)
        );

        let unseal = |s: &[u8]| {
            VaultMsg::AdminUnseal(AdminUnseal {
                request_id: [2; 16],
                kind: UnsealKind::Share,
                material: SecretBytes::from_slice(s),
            })
        };
        assert!(
            matches!(st.handle("alice", unseal(b"junk"), 2), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        assert!(
            matches!(st.handle("alice", unseal(shares[0].as_slice()), 2), VaultMsg::AdminStatusInfo(s) if s.sealed)
        );
        assert!(
            matches!(st.handle("alice", unseal(shares[1].as_slice()), 2), VaultMsg::AdminStatusInfo(s) if !s.sealed)
        );
        assert!(st.is_unsealed());

        assert!(matches!(st.handle("alice", put(), 3), VaultMsg::AdminOk(_)));
        let get = VaultMsg::AdminGet(AdminGet {
            request_id: [3; 16],
            name: name.clone(),
            version: None,
        });
        // Off by default: denied until enabled.
        assert!(
            matches!(st.handle("alice", get.clone(), 4), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
        );
        if let State::Unsealed(v) = &mut st {
            v.set_admin_get(true);
        }
        match st.handle("alice", get, 4) {
            VaultMsg::AdminSecretValue(s) => {
                assert_eq!((s.version, s.value.expose()), (1, &b"v"[..]));
            }
            other => panic!("{other:?}"),
        }
        let backup = VaultMsg::AdminBackupNow(AdminSimple {
            request_id: [4; 16],
        });
        assert!(
            matches!(st.handle("alice", backup, 5), VaultMsg::Error(e) if e.code == ErrorCode::UNAVAILABLE)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
