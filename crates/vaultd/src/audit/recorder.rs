//! The keeper's audit recorder: turns each request, its reply and any
//! roots it produced into entries, signs them when unsealed, and has the
//! logger write them before the reply is released.
//!
//! A failure here is fatal to the keeper: it withholds the reply and
//! exits, and the parent restarts the set sealed. A write that committed
//! but wasn't logged then shows as a store root newer than the last
//! logged root. The next keeper logs that root at its first entry after
//! unseal, followed by a [`OP_ROOT_UNLOGGED`] entry, so the chain stays
//! whole: the root is on record, and so is the fact that the request
//! which made it is not (DECISIONS N79).
//!
//! A standby logs none of the roots it receives (a catch-up skips the
//! ones between anyway). When it becomes primary, the keeper finds the
//! store's root ahead of its log's last root by more than one, and the
//! roots between are gone from this node: it logs an
//! [`OP_ROOTS_ELSEWHERE`] entry naming them (they are in the old
//! primary's log), then the store's root, so the chain stays whole
//! (DECISIONS N80).

use super::chan::{LogError, LoggerClient};
use super::describe::{decision, who};
use super::{Decision, Entry, Head, OP_ROOT, OP_ROOTS_ELSEWHERE, Stored, entry_hash, root_detail};
use crate::admin::State;
use crate::root::SignedRoot;
use crate::session::Principal;
use crate::storage::Storage;
use proto::vault::VaultMsg;
use std::io::{Read, Write};

/// The `who` of entries the vault writes itself (roots).
pub const VAULTD: &str = "vaultd";

/// The op of the entry that follows a root logged only after a restart:
/// the keeper stopped between that root's commit and its log entry, so
/// the request that made it was never logged.
pub const OP_ROOT_UNLOGGED: &str = "root-unlogged";

/// Bytes of entries in one `audit tail` reply (the wire frame is 128 KiB).
const TAIL_BUDGET: usize = 112 * 1024;

/// An audit request the keeper loop answers from the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditRequest {
    /// The newest `n` entries.
    Tail(u32),
    /// Check the whole log.
    Verify,
}

impl AuditRequest {
    /// Whether `req` is one.
    #[must_use]
    pub const fn of(req: &VaultMsg) -> Option<Self> {
        match req {
            VaultMsg::AdminAuditTail(t) => Some(Self::Tail(t.count)),
            VaultMsg::AdminAuditVerify(_) => Some(Self::Verify),
            _ => None,
        }
    }
}

/// `audit verify`'s one-line answer. `store_root` is the store's current
/// root counter: a newer root than the log's last means a committed write
/// went unlogged (the keeper stopped between commit and log).
#[must_use]
pub fn verify_text(
    result: &Result<super::Report, super::AuditError>,
    store_root: Option<u64>,
) -> String {
    match result {
        Err(e) => format!("FAIL: {e}"),
        Ok(r) => {
            let roots = match (r.last_root, store_root) {
                (Some(l), Some(s)) if s > l => {
                    return format!(
                        "FAIL: the store's root {s} is newer than the last logged root {l}"
                    );
                }
                (l, _) => l.map_or_else(|| "none".to_owned(), |l| l.to_string()),
            };
            let elsewhere = if r.elsewhere > 0 {
                format!(
                    "; {} root(s) committed while a standby, logged on the old primary",
                    r.elsewhere
                )
            } else {
                String::new()
            };
            format!(
                "ok: {} entries, {} signed, {} not yet covered by a signature, {} roots, last root {roots}{elsewhere}",
                r.entries, r.signed, r.unanchored, r.roots
            )
        }
    }
}

/// The keeper's handle on the logger.
#[derive(Debug)]
pub struct Recorder<T> {
    log: LoggerClient<T>,
    head: Head,
    /// The log's last root counter (from a root or a roots-elsewhere
    /// entry), valid once `last_root_read`.
    last_root: Option<u64>,
    last_root_read: bool,
    /// Whether this keeper has compared the store's root with the log's
    /// since it last acted as primary (at its first entry while unsealed,
    /// and again after a promotion).
    caught_up: bool,
}

impl<T: Read + Write> Recorder<T> {
    /// Ask the logger where its chain ends.
    ///
    /// # Errors
    /// [`LogError`].
    pub fn open(mut log: LoggerClient<T>) -> Result<Self, LogError> {
        let head = log.head()?;
        Ok(Self {
            log,
            head,
            last_root: None,
            last_root_read: false,
            caught_up: false,
        })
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

    /// Up to `max` stored entries from `from` (see [`LoggerClient::read`]).
    ///
    /// # Errors
    /// [`LogError`].
    pub fn read(&mut self, from: u64, max: u32) -> Result<Vec<Stored>, LogError> {
        self.log.read(from, max)
    }

    /// Answer `audit tail` and `audit verify`: fill the (authorized,
    /// empty) entries reply that dispatch produced for `req`.
    ///
    /// # Errors
    /// [`LogError`] reading the log.
    pub fn answer<S: Storage>(
        &mut self,
        state: &mut State<S>,
        req: AuditRequest,
        reply: &mut VaultMsg,
    ) -> Result<(), LogError> {
        let VaultMsg::AdminAuditEntries(out) = reply else {
            return Ok(());
        };
        let Some(v) = state.vault_mut() else {
            return Ok(());
        };
        match req {
            AuditRequest::Tail(n) => {
                // The newest entries that fit one reply frame.
                let n = u64::from(n.clamp(1, super::chan::MAX_READ));
                let from = self.head.next_seq.saturating_sub(n);
                let entries = self.log.read(from, u32::try_from(n).unwrap_or(1))?;
                let mut size = 0usize;
                let mut kept = Vec::new();
                for s in entries.iter().rev() {
                    let b = s.encode().map_err(|_| LogError::Io)?;
                    size = size.saturating_add(b.len().saturating_add(8));
                    if size > TAIL_BUDGET {
                        break;
                    }
                    kept.push(b);
                }
                kept.reverse();
                out.entries = kept;
            }
            AuditRequest::Verify => {
                let (apk, rpk) = (v.audit_public().clone(), v.root_public().clone());
                let store_root = v.root().ok().flatten().map(|r| r.body.counter);
                let mut ver = super::Verifier::new(&apk, &rpk);
                let mut from = 0u64;
                let result = loop {
                    let page = self.log.read(from, super::chan::MAX_READ)?;
                    if page.is_empty() {
                        break Ok(ver.report());
                    }
                    if let Err(e) = page.iter().try_for_each(|s| ver.push(s)) {
                        break Err(e);
                    }
                    from = from.saturating_add(u64::try_from(page.len()).unwrap_or(u64::MAX));
                };
                out.entries = vec![verify_text(&result, store_root).into_bytes()];
            }
        }
        Ok(())
    }

    /// The counter of the newest root entry in the log (or the last root
    /// a roots-elsewhere entry names), read back from its end a page at a
    /// time.
    fn last_logged_root(&mut self) -> Result<Option<u64>, LogError> {
        let page_len = u64::from(super::chan::MAX_READ);
        let mut end = self.head.next_seq;
        while end > 0 {
            let from = end.saturating_sub(page_len);
            let n = u32::try_from(end.saturating_sub(from)).map_err(|_| LogError::Io)?;
            let page = self.log.read(from, n)?;
            if page.is_empty() {
                break;
            }
            for s in page.iter().rev() {
                let e = super::Entry::decode(&s.entry).map_err(|_| LogError::Io)?;
                if e.op == OP_ROOT {
                    return Ok(e.version);
                }
                if e.op == OP_ROOTS_ELSEWHERE {
                    return <[u8; 8]>::try_from(e.detail.as_slice())
                        .map(|b| Some(u64::from_be_bytes(b)))
                        .map_err(|_| LogError::Io);
                }
            }
            end = from;
        }
        Ok(None)
    }

    /// The log's last root counter, read from the log once and then kept.
    fn known_last_root(&mut self) -> Result<Option<u64>, LogError> {
        if !self.last_root_read {
            self.last_root = self.last_logged_root()?;
            self.last_root_read = true;
        }
        Ok(self.last_root)
    }

    /// Before the entries for a request or event, while unsealed and
    /// primary: make the log's roots meet the store's. `first_new` is the
    /// counter of the first root the request made, if any.
    ///
    /// - The store's root exactly one newer than the log's last, with no
    ///   new roots: the previous keeper stopped between a commit and its
    ///   log entry. Log that root and then an [`OP_ROOT_UNLOGGED`] entry
    ///   (N79).
    /// - Any larger gap, before the store's root or before the first new
    ///   root: those roots were committed while this vault was a standby
    ///   (or before a crash), and only the newest is still here. Log an
    ///   [`OP_ROOTS_ELSEWHERE`] entry naming the missing ones, then the
    ///   store's root if no new root follows (N80).
    ///
    /// The store is asked once each time this keeper starts acting as
    /// primary; after that only the new roots are compared, since a
    /// primary's store changes only through its own requests. A standby
    /// logs none of the roots it receives, so it is left alone.
    fn reconcile<S: Storage>(
        &mut self,
        state: &mut State<S>,
        first_new: Option<u64>,
        now: u64,
    ) -> Result<(), LogError> {
        let Some(v) = state.vault_mut() else {
            return Ok(());
        };
        if v.is_standby() {
            self.caught_up = false;
            return Ok(());
        }
        let store_root = if self.caught_up || first_new.is_some() {
            None
        } else {
            v.root().ok().flatten()
        };
        self.caught_up = true;
        let Some(last) = self.known_last_root()? else {
            return Ok(());
        };
        let next = match (first_new, &store_root) {
            (Some(n), _) => n,
            (None, Some(r)) => r.body.counter,
            (None, None) => return Ok(()),
        };
        let Some(expected) = last.checked_add(1) else {
            return Ok(());
        };
        if next < expected || (next == expected && first_new.is_some()) {
            // In step, or behind: a rollback is `audit verify`'s to report.
            return Ok(());
        }
        if next > expected {
            let missing = next.saturating_sub(1);
            eprintln!(
                "vaultd[keeper]: roots {expected} to {missing} were committed while this vault was a standby (they are in the old primary's log); noting them before root {next}"
            );
            self.append(
                state,
                Entry {
                    seq: 0,
                    prev: super::GENESIS,
                    time: now,
                    request: [0; 16],
                    who: VAULTD.to_owned(),
                    op: OP_ROOTS_ELSEWHERE.to_owned(),
                    name: None,
                    version: Some(expected),
                    decision: Decision::Info,
                    detail: missing.to_be_bytes().to_vec(),
                },
            )?;
            self.last_root = Some(missing);
        }
        let Some(root) = store_root else {
            return Ok(());
        };
        self.root(state, &root, now)?;
        if next > expected {
            return Ok(());
        }
        eprintln!(
            "vaultd[keeper]: root {next} was committed but not logged (a crash between the two); logging it now"
        );
        self.append(
            state,
            Entry {
                seq: 0,
                prev: super::GENESIS,
                time: now,
                request: [0; 16],
                who: VAULTD.to_owned(),
                op: OP_ROOT_UNLOGGED.to_owned(),
                name: None,
                version: Some(next),
                decision: Decision::Info,
                detail: Vec::new(),
            },
        )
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
        )?;
        self.last_root = Some(counter);
        self.last_root_read = true;
        Ok(())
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
        let first_new = roots.iter().flatten().next().map(|r| r.body.counter);
        self.reconcile(state, first_new, now)?;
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
        let first_new = roots.iter().flatten().next().map(|r| r.body.counter);
        self.reconcile(state, first_new, now)?;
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
