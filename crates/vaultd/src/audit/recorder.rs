//! The keeper's audit recorder: turns each request, its reply and any
//! roots it produced into entries, signs them when unsealed, and has the
//! logger write them before the reply is released.
//!
//! A failure here is fatal to the keeper: it withholds the reply and
//! exits, and the parent restarts the set sealed. A write that committed
//! but wasn't logged then shows as a store root newer than the last
//! logged root, which `audit verify` and rollback protection report.

use super::chan::{LogError, LoggerClient};
use super::describe::{decision, who};
use super::{Decision, Entry, Head, OP_ROOT, Stored, entry_hash, root_detail};
use crate::admin::State;
use crate::root::SignedRoot;
use crate::session::Principal;
use crate::storage::Storage;
use proto::vault::VaultMsg;
use std::io::{Read, Write};

/// The `who` of entries the vault writes itself (roots).
pub const VAULTD: &str = "vaultd";

/// The keeper's handle on the logger.
#[derive(Debug)]
pub struct Recorder<T> {
    log: LoggerClient<T>,
    head: Head,
}

impl<T: Read + Write> Recorder<T> {
    /// Ask the logger where its chain ends.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn open(mut log: LoggerClient<T>) -> Result<Self, LogError> {
        let head = log.head()?;
        Ok(Self { log, head })
    }

    /// The chain's head as the keeper sees it.
    #[must_use]
    pub const fn head(&self) -> Head {
        self.head
    }

    fn append<S: Storage>(&mut self, state: &State<S>, mut e: Entry) -> Result<(), LogError> {
        e.seq = self.head.next_seq;
        e.prev = self.head.prev;
        let bytes = e.encode().map_err(|_| LogError::Refused)?;
        let hash = entry_hash(&bytes);
        let sig = match state {
            State::Unsealed(v, _) => Some(v.sign_audit(&hash).map_err(|_| LogError::Io)?),
            _ => None,
        };
        let stored = Stored { entry: bytes, sig };
        self.log.append(&stored)?;
        let mut next = self.head;
        // Cannot fail: the logger just accepted the same bytes.
        next.append(&stored.entry).map_err(|_| LogError::Refused)?;
        self.head = next;
        Ok(())
    }

    /// Log one root.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn root<S: Storage>(
        &mut self,
        state: &State<S>,
        r: &SignedRoot,
        now: u64,
    ) -> Result<(), LogError> {
        let (detail, counter) = root_detail(r);
        self.append(
            state,
            Entry {
                seq: 0,
                prev: super::GENESIS,
                time: now,
                request: [0; 16],
                who: VAULTD.to_owned(),
                op: OP_ROOT.to_owned(),
                name: None,
                version: Some(counter),
                decision: Decision::Info,
                detail,
            },
        )
    }

    /// Log an event the vault raised itself (no request), with the roots
    /// it produced.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn event<S: Storage>(
        &mut self,
        state: &mut State<S>,
        op: &str,
        name: Option<String>,
        now: u64,
    ) -> Result<(), LogError> {
        let roots = state.vault_mut().map(crate::service::Vault::take_new_roots);
        for r in roots.iter().flatten() {
            self.root(state, r, now)?;
        }
        self.append(
            state,
            Entry {
                seq: 0,
                prev: super::GENESIS,
                time: now,
                request: [0; 16],
                who: VAULTD.to_owned(),
                op: op.to_owned(),
                name,
                version: None,
                decision: Decision::Info,
                detail: Vec::new(),
            },
        )
    }

    /// Log the roots a request produced, then the request and its
    /// decision. Call after dispatch, before sending the reply.
    ///
    /// # Errors
    /// [`LogError`]; the caller must not release the reply.
    pub fn request<S: Storage>(
        &mut self,
        state: &mut State<S>,
        from: &Principal,
        req: Option<super::describe::Described>,
        reply: &VaultMsg,
        now: u64,
    ) -> Result<(), LogError> {
        let roots = state.vault_mut().map(crate::service::Vault::take_new_roots);
        for r in roots.iter().flatten() {
            self.root(state, r, now)?;
        }
        let d = req.unwrap_or(super::describe::Described {
            op: "malformed",
            name: None,
            version: None,
        });
        self.append(
            state,
            Entry {
                seq: 0,
                prev: super::GENESIS,
                time: now,
                request: *reply.request_id(),
                who: who(from),
                op: d.op.to_owned(),
                name: d.name,
                version: d.version,
                decision: decision(reply),
                detail: Vec::new(),
            },
        )
    }
}
