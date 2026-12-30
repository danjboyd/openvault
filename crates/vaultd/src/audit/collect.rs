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
//! Since 0.0.3 it keeps more than one chain (DECISIONS N83): when a log
//! agrees with a stored chain up to entry N and then differs (a standby
//! that took over, whose log was seeded from the primary's), it is kept
//! as a branch, a file of its own holding the shared prefix and then its
//! own entries. Chain 0 is `audit/log`, as before; branch K is
//! `audit/log.K`, at most [`MAX_CHAINS`] in all. "Latest root" is the
//! root with the highest counter across every chain, so a rolled-back
//! node still finds the newer one; on a tie between chains, the lower
//! chain's.
//!
//! Protocol, over a [`Channel`] (TLS between hosts, a socketpair in tests):
//! - `C_HEAD` → `R_OK next_seq u64 | prev [32]` (chain 0)
//! - `C_APPEND count u32 | stored…` → `R_OK` or `R_ERR code` (chain 0)
//! - `C_LATEST_ROOT` → `R_OK` with the stored root entry, or empty if none
//! - `C_VERSION` → `R_OK version u16` ([`VERSION`]; a 0.0.2 collector
//!   drops the connection, as for any request it doesn't know)
//! - `C_CHAINS` → `R_OK count u32 | (next_seq u64 | prev [32])…`
//! - `C_ENTRY_HASH chain u32 | seq u64` → `R_OK hash [32]`, or empty past
//!   the chain's end
//! - `C_APPEND_AT chain u32 | from u64 | count u32 | stored…` → `R_OK`:
//!   appended to `chain`, whose end `from` must be
//! - `C_BRANCH chain u32 | from u64 | count u32 | stored…` →
//!   `R_OK chain u32`: a new branch holding `chain`'s first `from` entries
//!   and then the batch, whose first entry must differ from `chain`'s
//!   entry `from`; `R_ERR E_FULL` when there are [`MAX_CHAINS`] already

use super::chan::{E_IO, E_REFUSED, R_ERR, R_OK, decode_stored_all};
use super::file::{AuditFile, FileError};
use super::{Entry, Head, OP_ROOT, Stored};
use crate::ipc::{Channel, IpcError};
use crypto::hash::HASH_LEN;
use proto::Reader;
use proto::codec::{put_u32, put_u64};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Ask for the collector's head.
pub const C_HEAD: u8 = 1;
/// Append a batch of entries.
pub const C_APPEND: u8 = 2;
/// Ask for the newest root entry.
pub const C_LATEST_ROOT: u8 = 3;
/// Ask for the protocol version.
pub const C_VERSION: u8 = 4;
/// Ask for every chain's head.
pub const C_CHAINS: u8 = 5;
/// Ask for one entry's hash in one chain.
pub const C_ENTRY_HASH: u8 = 6;
/// Append to a chain.
pub const C_APPEND_AT: u8 = 7;
/// Start a branch from a chain.
pub const C_BRANCH: u8 = 8;
/// `C_BRANCH` refused: the collector holds [`MAX_CHAINS`] chains. Sent
/// only to `C_BRANCH`, which a 0.0.2 vault never sends.
pub const E_FULL: u8 = 3;
/// Most entries in one `C_APPEND`.
pub const MAX_BATCH: u32 = 256;
/// This collector's protocol version (0.0.2's, with no `C_VERSION`, is 1).
pub const VERSION: u16 = 2;
/// Most chains kept, `audit/log` included: a takeover makes one, so this
/// is room for several, and bounds what a stolen logger key can fill.
pub const MAX_CHAINS: usize = 8;

/// The collector's chains and the newest root entry across them.
#[derive(Debug)]
pub struct Collector {
    dir: PathBuf,
    chains: Vec<AuditFile>,
    /// The highest-counter root entry and its counter.
    /// The newest root: its counter, its chain, the entry.
    latest_root: Option<(u64, usize, Stored)>,
}

/// Collector failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectError {
    /// The collector refused the batch: it doesn't chain onto its log.
    Refused,
    /// The collector couldn't write.
    Io,
    /// The collector holds [`MAX_CHAINS`] chains and can't start another.
    Full,
    /// The channel broke or the peer misbehaved.
    Channel(IpcError),
}

impl core::fmt::Display for CollectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused => f.write_str("collector refused the entries (not in chain)"),
            Self::Io => f.write_str("collector could not write"),
            Self::Full => write!(
                f,
                "collector is full ({MAX_CHAINS} chains) and can't keep this log: \
                 move its audit/log files aside, keeping audit/witness, and restart it \
                 (standby runbook)"
            ),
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
/// entry's own version must agree with it, or the entry isn't counted. The
/// collector holds no key and checks no signature, so ranking by the
/// unchecked version would let any client that can append (a stolen
/// logger key) put an old genuine root on top with a huge version, and a
/// node rolled back to that root would unseal. Ranked by the signed
/// counter, a copied genuine root can only raise the answer; a forged one
/// fails the keeper's check (refused, not a rollback).
fn root_counter(s: &Stored) -> Option<u64> {
    let e = Entry::decode(&s.entry).ok().filter(|e| e.op == OP_ROOT)?;
    let n = crate::root::SignedRoot::decode(&e.detail)
        .ok()?
        .body
        .counter;
    (e.version == Some(n)).then_some(n)
}

/// The newest root seen, kept apart from the chains (`audit/witness`):
/// moving the chains aside (a full collector, the standby runbook) then
/// leaves the witness where it was, rather than at "seen nothing", which
/// a vault takes as no objection to unseal.
pub const WITNESS_FILE: &str = "witness";

fn branch_name(k: usize) -> String {
    format!("{}.{k}", super::file::LOG_FILE)
}

fn refused() -> FileError {
    FileError::Refused(super::AuditError::Malformed)
}

impl Collector {
    /// Open (or create) `dir/audit/log`, and each branch, and find the
    /// newest root. A branch left half-made by a crash is removed.
    ///
    /// # Errors
    /// [`FileError`]: a damaged chain stops the collector.
    pub fn open(dir: &Path) -> Result<Self, FileError> {
        let mut c = Self {
            dir: dir.to_path_buf(),
            chains: vec![AuditFile::open(dir)?],
            latest_root: None,
        };
        let adir = dir.join(super::file::AUDIT_DIR);
        // The kept witness first, as if from a chain after every other:
        // a chain's copy of the same root wins the tie. A file that
        // doesn't hold a root is ignored (the chains still count).
        if let Ok(Some((s, _))) = std::fs::read(adir.join(WITNESS_FILE))
            .map_err(drop)
            .and_then(|b| Stored::decode_prefix(&b).map_err(drop))
        {
            c.saw(usize::MAX, s);
        }
        for k in 1..MAX_CHAINS {
            let _ = std::fs::remove_file(adir.join(format!("{}.tmp", branch_name(k))));
        }
        while c.chains.len() < MAX_CHAINS && adir.join(branch_name(c.chains.len())).exists() {
            let f = AuditFile::open_named(dir, &branch_name(c.chains.len()))?;
            c.chains.push(f);
        }
        for i in 0..c.chains.len() {
            let mut at = 0;
            loop {
                let batch = c.chain(i)?.read(at, 4096, 1 << 20)?;
                if batch.is_empty() {
                    break;
                }
                at = at.saturating_add(batch.len() as u64);
                for s in batch {
                    c.saw(i, s);
                }
            }
        }
        c.keep_witness();
        Ok(c)
    }

    /// Write the newest root to [`WITNESS_FILE`]. A failure is reported
    /// and not fatal: the chains still hold the root.
    fn keep_witness(&self) {
        let Some((_, _, s)) = &self.latest_root else {
            return;
        };
        let adir = self.dir.join(super::file::AUDIT_DIR);
        let r = s.encode().map_err(|e| e.to_string()).and_then(|b| {
            crate::store::fsutil::replace(&adir, WITNESS_FILE, &b).map_err(|e| e.to_string())
        });
        if let Err(e) = r {
            eprintln!("vault-collect: {WITNESS_FILE}: {e}");
        }
    }

    fn chain(&mut self, i: usize) -> Result<&mut AuditFile, FileError> {
        self.chains.get_mut(i).ok_or_else(refused)
    }

    /// Keep `s`, from chain `i`, if it is a root with a higher counter
    /// than any yet. A tie within a chain keeps the later entry (as 0.0.2
    /// kept the last); across chains, the lower chain's, so the answer is
    /// the same whichever arrived first and after a restart (which reads
    /// chain 0 first).
    fn saw(&mut self, i: usize, s: Stored) -> bool {
        if let Some(n) = root_counter(&s)
            && self
                .latest_root
                .as_ref()
                .is_none_or(|&(m, j, _)| n > m || (n == m && i <= j))
        {
            self.latest_root = Some((n, i, s));
            return true;
        }
        false
    }

    /// What the next entry of chain 0 must carry.
    #[must_use]
    pub fn head(&self) -> Head {
        self.chains.first().map_or(Head::EMPTY, AuditFile::head)
    }

    /// Every chain's head, chain 0 first.
    #[must_use]
    pub fn heads(&self) -> Vec<Head> {
        self.chains.iter().map(AuditFile::head).collect()
    }

    /// The newest root entry held, across every chain.
    #[must_use]
    pub fn latest_root(&self) -> Option<&Stored> {
        self.latest_root.as_ref().map(|(_, _, s)| s)
    }

    /// The hash of chain `i`'s entry `seq`, if it has one.
    ///
    /// # Errors
    /// [`FileError`]; refused for a chain that doesn't exist.
    pub fn entry_hash(&mut self, i: usize, seq: u64) -> Result<Option<[u8; HASH_LEN]>, FileError> {
        Ok(self
            .chain(i)?
            .read(seq, 1, 1)?
            .first()
            .map(|s| super::entry_hash(&s.entry)))
    }

    /// Append a batch to chain 0, each entry durably, in order; stops at
    /// the first that doesn't chain (the ones before it stay: they did
    /// chain).
    ///
    /// # Errors
    /// [`FileError`].
    pub fn append(&mut self, batch: Vec<Stored>) -> Result<(), FileError> {
        self.append_to(0, batch)
    }

    fn append_to(&mut self, i: usize, batch: Vec<Stored>) -> Result<(), FileError> {
        let mut newer = false;
        let mut r = Ok(());
        for s in batch {
            if let Err(e) = self.chain(i)?.append(&s) {
                r = Err(e);
                break;
            }
            newer |= self.saw(i, s);
        }
        if newer {
            self.keep_witness();
        }
        r
    }

    /// Append `batch` to chain `i`, whose end `from` must be.
    ///
    /// # Errors
    /// [`FileError::Refused`] if `from` isn't the chain's end or an entry
    /// doesn't chain; [`FileError::Io`].
    pub fn append_at(&mut self, i: usize, from: u64, batch: Vec<Stored>) -> Result<(), FileError> {
        if self.chain(i)?.len() != from {
            return Err(refused());
        }
        self.append_to(i, batch)
    }

    /// Make a new branch of chain `i`'s first `from` entries and then
    /// `batch`, whose first entry must differ from the chain's entry
    /// `from`. Returns the new chain's number.
    ///
    /// # Errors
    /// [`FileError::Refused`] for a batch that isn't a fork there, or
    /// past [`MAX_CHAINS`]; [`FileError::Io`].
    pub fn branch(&mut self, i: usize, from: u64, batch: Vec<Stored>) -> Result<usize, FileError> {
        let len = self.chain(i)?.len();
        let first = batch.first().ok_or_else(refused)?;
        if from >= len
            || self.entry_hash(i, from)? == Some(super::entry_hash(&first.entry))
            || self.chains.len() >= MAX_CHAINS
        {
            return Err(refused());
        }
        let k = self.chains.len();
        let (name, adir) = (branch_name(k), self.dir.join(super::file::AUDIT_DIR));
        let tmp = format!("{name}.tmp");
        let _ = std::fs::remove_file(adir.join(&tmp));
        let made = (|| {
            let mut f = AuditFile::open_named(&self.dir, &tmp)?;
            let mut at = 0;
            while at < from {
                let want = usize::try_from(from.saturating_sub(at)).unwrap_or(usize::MAX);
                let part = self.chain(i)?.read(at, want.min(4096), 1 << 20)?;
                if part.is_empty() {
                    return Err(refused());
                }
                at = at.saturating_add(part.len() as u64);
                f.append_unsynced(&part)?;
            }
            crate::failpoint("collect.branch_copied");
            f.append_unsynced(&batch)?;
            f.sync_file()?;
            crate::failpoint("collect.branch_before_rename");
            std::fs::rename(adir.join(&tmp), adir.join(&name))?;
            crate::failpoint("collect.branch_after_rename");
            super::file::sync(&adir)?;
            Ok(f)
        })();
        match made {
            Ok(f) => {
                self.chains.push(f);
                let mut newer = false;
                for s in batch {
                    newer |= self.saw(k, s);
                }
                if newer {
                    self.keep_witness();
                }
                Ok(k)
            }
            Err(e) => {
                let _ = std::fs::remove_file(adir.join(&tmp));
                Err(e)
            }
        }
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
                let out = match self.latest_root() {
                    Some(s) => s.encode().map_err(|_| IpcError::Protocol)?,
                    None => Vec::new(),
                };
                Ok((R_OK, out))
            }
            C_VERSION => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                Ok((R_OK, VERSION.to_be_bytes().to_vec()))
            }
            C_CHAINS => {
                if !body.is_empty() {
                    return Err(IpcError::Protocol);
                }
                let heads = self.heads();
                let mut out = Vec::new();
                put_u32(
                    &mut out,
                    u32::try_from(heads.len()).map_err(|_| IpcError::Protocol)?,
                );
                for h in heads {
                    put_u64(&mut out, h.next_seq);
                    out.extend_from_slice(&h.prev);
                }
                Ok((R_OK, out))
            }
            C_ENTRY_HASH => {
                let mut r = Reader::new(body);
                let i = r.u32()?;
                let seq = r.u64()?;
                r.finish()?;
                let i = usize::try_from(i).map_err(|_| IpcError::Protocol)?;
                Ok(match self.entry_hash(i, seq) {
                    Ok(h) => (R_OK, h.map(|h| h.to_vec()).unwrap_or_default()),
                    Err(FileError::Refused(_)) => (R_ERR, vec![E_REFUSED]),
                    Err(_) => (R_ERR, vec![E_IO]),
                })
            }
            C_APPEND_AT | C_BRANCH => {
                let mut r = Reader::new(body);
                let i = usize::try_from(r.u32()?).map_err(|_| IpcError::Protocol)?;
                let from = r.u64()?;
                let count = r.u32()?;
                if count > MAX_BATCH {
                    return Err(IpcError::Protocol);
                }
                let rest = body.get(16..).ok_or(IpcError::Protocol)?;
                let batch = decode_stored_all(rest, usize::try_from(count).unwrap_or(0))?;
                if op == C_BRANCH && self.chains.len() >= MAX_CHAINS {
                    return Ok((R_ERR, vec![E_FULL]));
                }
                let done = if op == C_BRANCH {
                    self.branch(i, from, batch).map(Some)
                } else {
                    self.append_at(i, from, batch).map(|()| None)
                };
                Ok(match done {
                    Ok(None) => (R_OK, Vec::new()),
                    Ok(Some(k)) => {
                        let mut out = Vec::new();
                        put_u32(&mut out, u32::try_from(k).map_err(|_| IpcError::Protocol)?);
                        (R_OK, out)
                    }
                    Err(FileError::Refused(_)) => (R_ERR, vec![E_REFUSED]),
                    Err(_) => (R_ERR, vec![E_IO]),
                })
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
            (R_ERR, [E_FULL]) => Err(CollectError::Full),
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

    /// The collector's protocol version. A 0.0.2 collector drops the
    /// connection instead: a channel error.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn version(&mut self) -> Result<u16, CollectError> {
        let reply = self.call(C_VERSION, &[])?;
        let mut r = Reader::new(&reply);
        let v = r.u16()?;
        r.finish()?;
        Ok(v)
    }

    /// Every chain's head, chain 0 first.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn chains(&mut self) -> Result<Vec<Head>, CollectError> {
        let reply = self.call(C_CHAINS, &[])?;
        let mut r = Reader::new(&reply);
        let n = r.u32()?;
        if usize::try_from(n).map_or(true, |n| n > MAX_CHAINS) {
            return Err(IpcError::Protocol.into());
        }
        let mut out = Vec::new();
        for _ in 0..n {
            let next_seq = r.u64()?;
            let prev = r.array::<HASH_LEN>()?;
            out.push(Head { next_seq, prev });
        }
        r.finish()?;
        Ok(out)
    }

    /// The hash of chain `chain`'s entry `seq`, if it has one.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn entry_hash(
        &mut self,
        chain: u32,
        seq: u64,
    ) -> Result<Option<[u8; HASH_LEN]>, CollectError> {
        let mut body = Vec::new();
        put_u32(&mut body, chain);
        put_u64(&mut body, seq);
        let reply = self.call(C_ENTRY_HASH, &body)?;
        if reply.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            <[u8; HASH_LEN]>::try_from(reply.as_slice()).map_err(|_| IpcError::Protocol)?,
        ))
    }

    /// Append to chain `chain`, whose end `from` must be.
    ///
    /// # Errors
    /// [`CollectError`]: refused if `from` isn't its end.
    pub fn append_at(
        &mut self,
        chain: u32,
        from: u64,
        batch: &[Stored],
    ) -> Result<(), CollectError> {
        if !self.send_at(C_APPEND_AT, chain, from, batch)?.is_empty() {
            return Err(IpcError::Protocol.into());
        }
        Ok(())
    }

    /// Start a branch of chain `chain` at `from`, with `batch` (whose
    /// first entry differs from the chain's there); returns the new
    /// chain's number.
    ///
    /// # Errors
    /// [`CollectError`].
    pub fn branch(&mut self, chain: u32, from: u64, batch: &[Stored]) -> Result<u32, CollectError> {
        let reply = self.send_at(C_BRANCH, chain, from, batch)?;
        let mut r = Reader::new(&reply);
        let k = r.u32()?;
        r.finish()?;
        Ok(k)
    }

    fn send_at(
        &mut self,
        op: u8,
        chain: u32,
        from: u64,
        batch: &[Stored],
    ) -> Result<Vec<u8>, CollectError> {
        let n = u32::try_from(batch.len()).map_err(|_| IpcError::Protocol)?;
        if n > MAX_BATCH {
            return Err(IpcError::Protocol.into());
        }
        let mut body = Vec::new();
        put_u32(&mut body, chain);
        put_u64(&mut body, from);
        put_u32(&mut body, n);
        for s in batch {
            body.extend(s.encode().map_err(|_| IpcError::Protocol)?);
        }
        self.call(op, &body)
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
