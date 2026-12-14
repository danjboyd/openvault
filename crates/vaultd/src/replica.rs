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
    /// The store failed (I/O): it refuses everything until reopened, so
    /// the standby restarts.
    Failed,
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
                if a.index != store.tree_state()?.tree_size {
                    return Err(StoreError::Conflict);
                }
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
                    // The store checks the root's signature before it
                    // discards anything pending.
                    store.catch_up_begin(&root)?;
                    return Ok(Applied::Nothing);
                }
                // The store commits the root it began with; if that isn't
                // the one named here, the reply's state says so and the
                // primary catches up again.
                ReplPhase::CatchupFinish => store.catch_up_finish()?,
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
        Err(StoreError::Io) => (fail(StoreError::Io), Applied::Failed),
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

// ---- keeper ↔ replica process ----

/// Keeper to replica: forward this vault frame to the standby.
const R_CALL: u8 = 1;
/// Replica to keeper: the standby's reply frame follows.
const R_OK: u8 = 0;
/// Replica to keeper: the standby couldn't be reached.
const R_DOWN: u8 = 1;

/// The keeper's handle on the replica process (keeper channel 6), which
/// holds the TLS connection to the standby.
#[derive(Debug)]
pub struct ReplicaClient<T> {
    chan: crate::ipc::Channel<T>,
}

impl<T: std::io::Read + std::io::Write> ReplicaClient<T> {
    /// Wrap the keeper's end of the replica channel.
    pub fn new(io: T) -> Self {
        Self {
            chan: crate::ipc::Channel::new(io),
        }
    }
}

impl<T: std::io::Read + std::io::Write + core::fmt::Debug> Link for ReplicaClient<T> {
    fn call(&mut self, req: &VaultMsg) -> Result<VaultMsg, LinkDown> {
        let frame = req.encode_frame().map_err(|_| LinkDown)?;
        match self.chan.call(R_CALL, &frame) {
            Ok((R_OK, body)) => VaultMsg::decode_frame(&body).map_err(|_| LinkDown),
            _ => Err(LinkDown),
        }
    }
}

/// Forward one frame to the standby; its reply, or why it failed.
pub type Forward<'a> = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + 'a;

/// The replica process's loop: forward each frame with `forward` (which
/// reconnects as it needs) and return the reply, or report the standby
/// down. Ends when the keeper closes the channel.
///
/// # Errors
/// [`crate::ipc::IpcError`] when the keeper's channel breaks.
pub fn serve_replica<T: std::io::Read + std::io::Write>(
    chan: &mut crate::ipc::Channel<T>,
    forward: &mut Forward<'_>,
    report: &mut dyn FnMut(&str),
) -> Result<(), crate::ipc::IpcError> {
    while let Some((op, body)) = chan.recv()? {
        if op != R_CALL {
            return Err(crate::ipc::IpcError::Protocol);
        }
        match forward(&body) {
            Ok(reply) => chan.send(R_OK, &reply)?,
            Err(e) => {
                report(&e);
                chan.send(R_DOWN, &[])?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

// ---- the primary's side ----

/// The primary's link to its standby: one replication request, its
/// reply. `Err` when the standby can't be reached (the write then fails:
/// no standby, no write).
pub trait Link: core::fmt::Debug {
    /// Send `req`, return the standby's reply.
    ///
    /// # Errors
    /// The standby can't be reached.
    fn call(&mut self, req: &VaultMsg) -> Result<VaultMsg, LinkDown>;
}

/// A primary's link and whether the standby is known to hold our
/// committed root.
#[derive(Debug)]
pub struct Linked {
    pub link: Box<dyn Link + Send>,
    pub current: bool,
}

/// The standby can't be reached, or answered nonsense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkDown;

/// What the standby said about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub tree_size: u64,
    pub merkle_root: [u8; 32],
    /// Its committed root, verified against the root key (`None` before
    /// the first).
    pub root: Option<SignedRoot>,
}

/// A request id for replication (the standby doesn't keep them).
fn rid() -> [u8; 16] {
    crypto::rng::array()
}

/// Send `req` and read a `REPL_STATE` back; an error reply or any other
/// message is [`LinkDown`].
///
/// # Errors
/// [`LinkDown`].
pub fn call_state(
    link: &mut dyn Link,
    req: &VaultMsg,
    root_pk: &crypto::sign::DualPublicKey,
) -> Result<Seen, LinkDown> {
    match link.call(req)? {
        VaultMsg::ReplState(s) => {
            let root = if s.root.is_empty() {
                None
            } else {
                let r = SignedRoot::decode(&s.root).map_err(|_| LinkDown)?;
                r.verify(root_pk).map_err(|_| LinkDown)?;
                Some(r)
            };
            Ok(Seen {
                tree_size: s.tree_size,
                merkle_root: s.merkle_root,
                root,
            })
        }
        _ => Err(LinkDown),
    }
}

/// `REPL_HELLO`.
#[must_use]
pub fn hello() -> VaultMsg {
    VaultMsg::ReplHello(proto::vault::ReplHello { request_id: rid() })
}

/// `REPL_APPEND`.
#[must_use]
pub fn append_msg(index: u64, rec: &Record, catchup: bool) -> VaultMsg {
    VaultMsg::ReplAppend(proto::vault::ReplAppend {
        request_id: rid(),
        index,
        catchup,
        record: rec.encode(),
    })
}

/// `REPL_ROOT`.
#[must_use]
pub fn root_msg(phase: ReplPhase, root: &SignedRoot) -> VaultMsg {
    VaultMsg::ReplRoot(proto::vault::ReplRoot {
        request_id: rid(),
        phase,
        root: root.encode(),
    })
}

/// Where the standby stands against the primary's committed root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Same root (a pending record there is dropped by the next write).
    Current,
    /// Behind: catch it up from its committed size.
    Behind { from: u64 },
    /// It holds a newer root than ours: we were rolled back.
    Ahead,
    /// Same counter, different root: two histories. Never written over.
    Diverged,
}

/// Compare the standby's root with ours.
#[must_use]
pub fn standing(ours: Option<&SignedRoot>, theirs: Option<&SignedRoot>) -> Standing {
    let (oc, tc) = (
        ours.map_or(0, |r| r.body.counter),
        theirs.map_or(0, |r| r.body.counter),
    );
    if tc > oc {
        return Standing::Ahead;
    }
    if tc == oc {
        return if ours == theirs {
            Standing::Current
        } else {
            Standing::Diverged
        };
    }
    Standing::Behind {
        from: theirs.map_or(0, |r| r.body.tree_size),
    }
}
