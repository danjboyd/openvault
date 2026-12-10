//! A standby's side of replication (M6 piece 3, docs/m6-plan.md): apply
//! the primary's records and signed roots to the store. Everything here
//! is ciphertext and public signatures, so a sealed standby applies it
//! too; the store checks versions, sizes, the Merkle root and the root
//! key's signature, so a primary (or anyone holding its node certificate)
//! can't make the standby hold a history the root key never signed.

use proto::vault::{ErrorCode, ReplPhase, ReplState, VaultMsg};

use crate::root::SignedRoot;
use crate::storage::Storage;
use crate::store::StoreError;
use crate::store::record::Record;

/// What a replication request did, besides its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Nothing committed (a hello, a record, a catch-up begun).
    Nothing,
    /// A root committed: an unsealed standby refreshes its ledger.
    Root,
}

fn code(e: StoreError) -> ErrorCode {
    match e {
        // Out of step with the primary: it says hello and catches us up.
        StoreError::Conflict | StoreError::NotFound | StoreError::Invalid => ErrorCode::BAD_REQUEST,
        // A bad signature or a damaged record.
        StoreError::Corrupt => ErrorCode::DENIED,
        StoreError::Io => ErrorCode::INTERNAL,
    }
}

/// The standby's state, for `REPL_STATE`.
fn state<S: Storage + ?Sized>(store: &mut S, rid: [u8; 16]) -> Result<VaultMsg, StoreError> {
    let t = store.tree_state()?;
    let root = store.root()?.map(|r| r.encode()).unwrap_or_default();
    Ok(VaultMsg::ReplState(ReplState {
        request_id: rid,
        tree_size: t.tree_size,
        merkle_root: t.merkle_root,
        root,
    }))
}

/// Committed size: the signed root's, or 0 before the first root.
fn committed<S: Storage + ?Sized>(store: &mut S) -> Result<u64, StoreError> {
    Ok(store.root()?.map_or(0, |r| r.body.tree_size))
}

fn apply_inner<S: Storage + ?Sized>(store: &mut S, req: &VaultMsg) -> Result<Applied, StoreError> {
    match req {
        VaultMsg::ReplHello(_) => Ok(Applied::Nothing),
        VaultMsg::ReplAppend(a) => {
            let rec = Record::decode(&a.record)?;
            if a.catchup {
                store.catch_up_record(&rec)?;
                return Ok(Applied::Nothing);
            }
            // A record the primary sent and never signed a root over (it
            // crashed between): it was discarded there, so drop it here
            // when the primary writes at that index again.
            if a.index == committed(store)? {
                store.discard_pending()?;
            }
            if a.index != store.tree_state()?.tree_size {
                return Err(StoreError::Conflict);
            }
            store.append(&rec)?;
            Ok(Applied::Nothing)
        }
        VaultMsg::ReplRoot(m) => {
            let root = SignedRoot::decode(&m.root).map_err(|_| StoreError::Corrupt)?;
            match m.phase {
                ReplPhase::Commit => store.commit_root(&root)?,
                ReplPhase::CatchupBegin => {
                    store.discard_pending()?;
                    store.catch_up_begin(&root)?;
                    return Ok(Applied::Nothing);
                }
                ReplPhase::CatchupFinish => {
                    store.catch_up_finish()?;
                    // The store committed the root it began with: it must
                    // be the one named here.
                    if store.root()?.as_ref() != Some(&root) {
                        return Err(StoreError::Corrupt);
                    }
                }
            }
            Ok(Applied::Root)
        }
        _ => Err(StoreError::Invalid),
    }
}

/// Apply one replication request; the reply is the standby's state, or an
/// error after which the primary says hello and catches it up.
pub fn apply<S: Storage + ?Sized>(store: &mut S, req: &VaultMsg) -> (VaultMsg, Applied) {
    let rid = *req.request_id();
    let fail = |e| {
        VaultMsg::Error(proto::vault::Error {
            request_id: rid,
            code: code(e),
        })
    };
    match apply_inner(store, req) {
        Ok(applied) => match state(store, rid) {
            Ok(s) => (s, applied),
            Err(e) => (fail(e), applied),
        },
        Err(e) => (fail(e), Applied::Nothing),
    }
}

/// Whether `req` is a replication request.
#[must_use]
pub fn is_repl_msg(req: &VaultMsg) -> bool {
    matches!(
        req,
        VaultMsg::ReplHello(_) | VaultMsg::ReplAppend(_) | VaultMsg::ReplRoot(_)
    )
}

#[cfg(test)]
mod tests;
