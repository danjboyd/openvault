//! The off-box collector's store and protocol (docs/m6-plan.md piece 1;
//! DECISIONS N45, N46).
//!
//! `vault-collect` keeps a copy of the audit stream, append-only, in the
//! same file format as the vault's own log ([`AuditFile`]), so
//! `vaultctl audit check` reads either. It refuses an entry that doesn't
//! chain onto what it holds, and it answers "latest root" with the newest
//! root entry: that makes it a rollback witness. It holds no keys and
//! checks no signatures; whoever asks verifies what it answers.
//!
//! Protocol, over a [`Channel`] (TLS between hosts, a socketpair in tests):
//! - `C_HEAD` → `R_OK next_seq u64 | prev [32]`
//! - `C_APPEND count u32 | stored…` → `R_OK` or `R_ERR code`
//! - `C_LATEST_ROOT` → `R_OK` with the stored root entry, or empty if none

use super::chan::{E_IO, E_REFUSED, R_ERR, R_OK, decode_stored_all};
use super::file::{AuditFile, FileError};
use super::{Entry, Head, OP_ROOT, Stored};
use crate::ipc::{Channel, IpcError};
use crypto::hash::HASH_LEN;
use proto::Reader;
use proto::codec::{put_u32, put_u64};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

/// Ask for the collector's head.
pub const C_HEAD: u8 = 1;
/// Append a batch of entries.
pub const C_APPEND: u8 = 2;
/// Ask for the newest root entry.
pub const C_LATEST_ROOT: u8 = 3;
/// Most entries in one `C_APPEND`.
pub const MAX_BATCH: u32 = 256;

/// The collector's log and the newest root entry in it.
#[derive(Debug)]
pub struct Collector {
    log: AuditFile,
    latest_root: Option<(u64, Stored)>,
}

/// Collector failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectError {
    /// The collector refused the batch: it doesn't chain onto its log.
    Refused,
    /// The collector couldn't write.
    Io,
    /// The channel broke or the peer misbehaved.
    Channel(IpcError),
}

impl core::fmt::Display for CollectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused => f.write_str("collector refused the entries (not in chain)"),
            Self::Io => f.write_str("collector could not write"),
            Self::Channel(e) => write!(f, "collector channel: {e}"),
        }
    }
}

impl std::error::Error for CollectError {}

impl From<IpcError> for CollectError {
    fn from(e: IpcError) -> Self {
        Self::Channel(e)
    }
}

impl From<proto::ProtoError> for CollectError {
    fn from(_: proto::ProtoError) -> Self {
        Self::Channel(IpcError::Protocol)
    }
}

fn is_root(s: &Stored) -> bool {
    Entry::decode(&s.entry).is_ok_and(|e| e.op == OP_ROOT)
}

/// A root entry's counter, or `None` for any other entry. The counter is
/// the one inside the signed root, which is what the keeper checks; the
/// entry's own version must agree with it, or the entry isn't counted.
/// The collector holds no key and checks no signature, so taking the last
/// root to arrive would let any client that can append (a stolen logger
/// key) put an old genuine root on top, and a node rolled back to that
/// root would unseal. Kept by the highest signed counter, a copied genuine
/// root can only raise the answer; a forged one fails the keeper's check
/// (refused, not a rollback).
fn root_counter(s: &Stored) -> Option<u64> {
    let e = Entry::decode(&s.entry).ok().filter(|e| e.op == OP_ROOT)?;
    let n = crate::root::SignedRoot::decode(&e.detail)
        .ok()?
        .body
        .counter;
    (e.version == Some(n)).then_some(n)
}

/// Keep `s` in `latest` if it is a root with a counter at least as high
/// as the one held (a tie keeps the later entry, as before).
fn keep_newest(latest: &mut Option<(u64, Stored)>, s: Stored) {
    if let Some(n) = root_counter(&s)
        && latest.as_ref().is_none_or(|(m, _)| n >= *m)
    {
        *latest = Some((n, s));
    }
}

impl Collector {
    /// Open (or create) `dir/audit/log` and find its newest root.
    ///
    /// # Errors
    /// [`FileError`]: a damaged log stops the collector.
    pub fn open(dir: &Path) -> Result<Self, FileError> {
        let mut log = AuditFile::open(dir)?;
        let mut latest_root = None;
        let mut at = 0;
        loop {
            let batch = log.read(at, 4096, 1 << 20)?;
            if batch.is_empty() {
                break;
            }
            at = at.saturating_add(batch.len() as u64);
            for s in batch {
                keep_newest(&mut latest_root, s);
            }
        }
        Ok(Self { log, latest_root })
    }

    /// What the next entry must carry.
    #[must_use]
    pub const fn head(&self) -> Head {
        self.log.head()
    }

    /// The newest root entry held.
    #[must_use]
    pub fn latest_root(&self) -> Option<&Stored> {
        self.latest_root.as_ref().map(|(_, s)| s)
    }

    /// Append a batch, each entry durably, in order; stops at the first
    /// that doesn't chain (the ones before it stay: they did chain).
    ///
    /// # Errors
    /// [`FileError`].
    pub fn append(&mut self, batch: Vec<Stored>) -> Result<(), FileError> {
        for s in batch {
            self.log.append(&s)?;
            keep_newest(&mut self.latest_root, s);
        }
        Ok(())
    }

    /// Answer one request: the reply's code and body.
    ///
    /// # Errors
    /// [`IpcError::Protocol`] for a malformed request; the connection is
    /// then dropped. A refused or failed write is answered.
    pub fn handle(&mut self, op: u8, body: &[u8]) -> Result<(u8, Vec<u8>), IpcError> {
        match op {
            C_HEAD => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                let h = self.head();
                let mut out = Vec::with_capacity(8 + HASH_LEN);
                put_u64(&mut out, h.next_seq);
                out.extend_from_slice(&h.prev);
                Ok((R_OK, out))
            }
            C_APPEND => {
                let mut r = Reader::new(body);
                let count = r.u32()?;
                if count > MAX_BATCH {
                    return Err(IpcError::Protocol);
                }
                let rest = body.get(4..).ok_or(IpcError::Protocol)?;
                let batch = decode_stored_all(rest, usize::try_from(count).unwrap_or(0))?;
                Ok(match self.append(batch) {
                    Ok(()) => (R_OK, Vec::new()),
                    Err(FileError::Refused(_)) => (R_ERR, vec![E_REFUSED]),
                    Err(_) => (R_ERR, vec![E_IO]),
                })
            }
            C_LATEST_ROOT => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                let out = match &self.latest_root {
                    Some((_, s)) => s.encode().map_err(|_| IpcError::Protocol)?,
                    None => Vec::new(),
                };
                Ok((R_OK, out))
            }
            _ => Err(IpcError::Protocol),
        }
    }
}

/// Serve one connection until it closes, taking the collector's lock for
/// each request only, so connections (the logger's stream, a keeper's
/// witness query) are served side by side.
///
/// # Errors
/// [`IpcError`] on a broken or malformed channel, or a poisoned lock.
pub fn serve<T: Read + Write>(
    collector: &Mutex<Collector>,
    chan: &mut Channel<T>,
) -> Result<(), IpcError> {
    while let Some((op, body)) = chan.recv()? {
        let (code, reply) = collector
            .lock()
            .map_err(|_| IpcError::Io)?
            .handle(op, &body)?;
        chan.send(code, &reply)?;
    }
    Ok(())
}

/// The client side: the logger's shipper, and the keeper's witness query.
#[derive(Debug)]
pub struct CollectClient<T> {
    chan: Channel<T>,
}

impl<T: Read + Write> CollectClient<T> {
    /// Wrap a connection to a collector.
    pub fn new(io: T) -> Self {
        Self {
            chan: Channel::new(io),
        }
    }

    fn call(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>, CollectError> {
        self.chan.send(op, body)?;
        let (code, reply) = self.chan.recv()?.ok_or(IpcError::Io)?;
        match (code, reply.as_slice()) {
            (R_OK, _) => Ok(reply.to_vec()),
            (R_ERR, [E_REFUSED]) => Err(CollectError::Refused),
            (R_ERR, [E_IO]) => Err(CollectError::Io),
            _ => Err(IpcError::Protocol.into()),
        }
    }

    /// The collector's head.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn head(&mut self) -> Result<Head, CollectError> {
        let reply = self.call(C_HEAD, &[])?;
        let mut r = Reader::new(&reply);
        let next_seq = r.u64()?;
        let prev = r.array::<HASH_LEN>()?;
        r.finish()?;
        Ok(Head { next_seq, prev })
    }

    /// Send a batch (at most [`MAX_BATCH`]); returns once it is durable
    /// there.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn append(&mut self, batch: &[Stored]) -> Result<(), CollectError> {
        let n = u32::try_from(batch.len()).map_err(|_| IpcError::Protocol)?;
        if n > MAX_BATCH {
            return Err(IpcError::Protocol.into());
        }
        let mut body = Vec::new();
        put_u32(&mut body, n);
        for s in batch {
            body.extend(s.encode().map_err(|_| IpcError::Protocol)?);
        }
        if !self.call(C_APPEND, &body)?.is_empty() {
            return Err(IpcError::Protocol.into());
        }
        Ok(())
    }

    /// The newest root entry the collector holds.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn latest_root(&mut self) -> Result<Option<Stored>, CollectError> {
        let reply = self.call(C_LATEST_ROOT, &[])?;
        if reply.is_empty() {
            return Ok(None);
        }
        let (s, used) = Stored::decode_prefix(&reply)
            .map_err(|_| IpcError::Protocol)?
            .ok_or(IpcError::Protocol)?;
        if used != reply.len() || !is_root(&s) {
            return Err(IpcError::Protocol.into());
        }
        Ok(Some(s))
    }
}
