//! Shipping the audit log to the collector (docs/m6-plan.md piece 1;
//! DECISIONS N45).
//!
//! The logger's shipping thread connects, asks the collector for its head,
//! checks that head is a point on our own chain, and sends every entry
//! after it, then each new one as it is written. The log file is the
//! buffer: after an outage the collector's head says where to resume, so
//! nothing is lost and nothing is sent twice. A collector that holds
//! entries we don't (ahead of us, or a different chain) is never written
//! to: that is what a rolled-back vault looks like, and piece 2 refuses to
//! serve on it.

use super::collect::{CollectClient, CollectError, MAX_BATCH};
use super::file::{AuditFile, FileError};
use super::{GENESIS, Head, Stored, entry_hash};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// The shipper's last state, one line in the audit directory for
/// monitoring (`openvault-root-metrics` exports it): `STATE UNIXTIME`,
/// rewritten on each change.
pub const STATE_FILE: &str = "ship-state";

/// What the shipper last saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipState {
    /// Every entry is at the collector.
    Current,
    /// The collector can't be reached or the connection failed.
    Unreachable,
    /// The collector holds more entries than this log: normal on a
    /// standby (it writes no entries of its own, N80); on a primary, a
    /// rollback.
    Ahead,
    /// The collector holds a different chain: after a takeover until the
    /// collector is given a fresh copy (runbooks/standby.md), or a
    /// replaced log.
    Diverged,
}

impl ShipState {
    /// The word in [`STATE_FILE`].
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Unreachable => "unreachable",
            Self::Ahead => "ahead",
            Self::Diverged => "diverged",
        }
    }
}

/// The shipper's state, shared with whoever reports it; with a directory,
/// each change rewrites [`STATE_FILE`] there.
#[derive(Debug, Default)]
pub struct ShipStatus {
    dir: Option<PathBuf>,
    now: Mutex<Option<ShipState>>,
}

impl ShipStatus {
    /// A status that writes [`STATE_FILE`] into `dir`, if given.
    #[must_use]
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            now: Mutex::new(None),
        }
    }

    /// The last state seen, if any.
    #[must_use]
    pub fn get(&self) -> Option<ShipState> {
        *self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, s: ShipState) {
        let mut now = self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *now == Some(s) {
            return;
        }
        *now = Some(s);
        if let Some(d) = &self.dir {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let line = format!("{} {t}\n", s.word());
            if let Err(e) = crate::store::fsutil::replace(d, STATE_FILE, line.as_bytes()) {
                eprintln!("vaultd logger: {STATE_FILE}: {e}");
            }
        }
    }
}

/// Bytes of entries per batch (well inside a channel frame).
const BATCH_BYTES: usize = 1 << 20;
/// While idle, ask the collector's head this often: a heartbeat, so a
/// dead connection is noticed on both sides (the collector drops a
/// connection idle for five minutes).
pub const HEARTBEAT: Duration = Duration::from_secs(60);

/// The log, shared by the keeper's channel (writes) and the shipper
/// (reads), with a signal when it grows.
#[derive(Debug)]
pub struct SharedLog {
    file: Mutex<AuditFile>,
    grew: Condvar,
}

impl SharedLog {
    /// Share an open log.
    #[must_use]
    pub fn new(file: AuditFile) -> Self {
        Self {
            file: Mutex::new(file),
            grew: Condvar::new(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, AuditFile>, FileError> {
        self.file
            .lock()
            .map_err(|_| FileError::Io(std::io::Error::other("audit log lock poisoned")))
    }

    /// See [`AuditFile::append`]; wakes the shipper.
    ///
    /// # Errors
    /// [`FileError`].
    pub fn append(&self, s: &Stored) -> Result<(), FileError> {
        self.lock()?.append(s)?;
        self.grew.notify_all();
        Ok(())
    }

    /// See [`AuditFile::head`].
    ///
    /// # Errors
    /// [`FileError`] if the lock is poisoned.
    pub fn head(&self) -> Result<Head, FileError> {
        Ok(self.lock()?.head())
    }

    /// See [`AuditFile::read`].
    ///
    /// # Errors
    /// [`FileError`].
    pub fn read(&self, from: u64, max: usize, max_bytes: usize) -> Result<Vec<Stored>, FileError> {
        self.lock()?.read(from, max, max_bytes)
    }

    /// Wait until the log holds more than `len` entries, or `timeout`.
    ///
    /// # Errors
    /// [`FileError`] if the lock is poisoned.
    pub fn wait_past(&self, len: u64, timeout: Duration) -> Result<(), FileError> {
        let g = self.lock()?;
        if g.len() > len {
            return Ok(());
        }
        drop(
            self.grew
                .wait_timeout(g, timeout)
                .map_err(|_| FileError::Io(std::io::Error::other("audit log lock poisoned")))?,
        );
        Ok(())
    }
}

/// Why shipping stopped.
#[derive(Debug)]
pub enum ShipError {
    /// The collector holds more entries than we do.
    Ahead {
        /// The collector's entry count.
        theirs: u64,
        /// Ours.
        ours: u64,
    },
    /// The collector's chain differs from ours at this entry count.
    Diverged {
        /// Where the chains part.
        at: u64,
    },
    /// The connection or the collector failed.
    Collect(CollectError),
    /// Our own log failed.
    Log(FileError),
    /// The collector doesn't know `C_VERSION` (0.0.2): reconnect and ship
    /// to its one chain, as 0.0.2 did.
    OldCollector,
    /// Asked to stop.
    Stopped,
}

impl ShipError {
    /// The collector shows a different history from ours: retrying won't
    /// help, an operator must look.
    #[must_use]
    pub const fn is_divergence(&self) -> bool {
        matches!(self, Self::Ahead { .. } | Self::Diverged { .. })
    }
}

impl core::fmt::Display for ShipError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ahead { theirs, ours } => write!(
                f,
                "collector holds {theirs} entries, this log {ours}: this log was rolled back or replaced"
            ),
            Self::Diverged { at } => write!(
                f,
                "collector's chain differs from this log at entry {at}: this log was rolled back or replaced"
            ),
            Self::Collect(e) => e.fmt(f),
            Self::Log(e) => write!(f, "audit log: {e}"),
            Self::OldCollector => f.write_str("the collector keeps one chain only (0.0.2)"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

impl From<CollectError> for ShipError {
    fn from(e: CollectError) -> Self {
        Self::Collect(e)
    }
}

impl From<FileError> for ShipError {
    fn from(e: FileError) -> Self {
        Self::Log(e)
    }
}

/// Check the collector's head is a point on our chain.
fn check_head(log: &SharedLog, theirs: Head) -> Result<(), ShipError> {
    let ours = log.head()?.next_seq;
    if theirs.next_seq > ours {
        return Err(ShipError::Ahead {
            theirs: theirs.next_seq,
            ours,
        });
    }
    let expect = match theirs.next_seq.checked_sub(1) {
        None => GENESIS,
        Some(last) => {
            let e = log.read(last, 1, BATCH_BYTES)?;
            let s = e.first().ok_or(ShipError::Diverged { at: last })?;
            entry_hash(&s.entry)
        }
    };
    if theirs.prev != expect {
        return Err(ShipError::Diverged {
            at: theirs.next_seq,
        });
    }
    Ok(())
}

/// Ship over one connection until it fails or `stop` is set; never
/// returns `Ok`. `idle` bounds each wait for new entries (and so how
/// soon `stop` is seen). `connected` is set once the collector's head
/// checked out.
pub fn ship<T: Read + Write>(
    log: &SharedLog,
    c: &mut CollectClient<T>,
    idle: Duration,
    stop: &AtomicBool,
    connected: &mut bool,
    status: &ShipStatus,
) -> ShipError {
    ship_with(log, c, idle, stop, connected, status, false)
}

/// Our entry `seq`'s hash.
fn our_hash(log: &SharedLog, seq: u64) -> Result<[u8; crypto::hash::HASH_LEN], ShipError> {
    let e = log.read(seq, 1, BATCH_BYTES)?;
    let s = e.first().ok_or(ShipError::Diverged { at: seq })?;
    Ok(entry_hash(&s.entry))
}

/// Where to ship, on a collector with chains: the chain whose head is a
/// point on our log (the longest, if several) and that point; else, if
/// no chain is and our log is a prefix of one, `Ahead`; else the chain
/// that agrees with us longest, and where we part (a branch starts
/// there).
fn place<T: Read + Write>(
    log: &SharedLog,
    c: &mut CollectClient<T>,
) -> Result<(u32, u64, bool), ShipError> {
    let ours = log.head()?.next_seq;
    let heads = c.chains()?;
    let mut best: Option<(u32, u64)> = None;
    for (i, h) in (0u32..).zip(&heads) {
        if h.next_seq > ours || best.is_some_and(|(_, n)| n >= h.next_seq) {
            continue;
        }
        let expect = match h.next_seq.checked_sub(1) {
            None => GENESIS,
            Some(last) => our_hash(log, last)?,
        };
        if h.prev == expect {
            best = Some((i, h.next_seq));
        }
    }
    if let Some((i, n)) = best {
        return Ok((i, n, false));
    }
    let mine = match ours.checked_sub(1) {
        None => None,
        Some(last) => Some(our_hash(log, last)?),
    };
    for (i, h) in (0u32..).zip(&heads) {
        if h.next_seq > ours
            && match ours.checked_sub(1) {
                None => true,
                Some(last) => c.entry_hash(i, last)? == mine,
            }
        {
            return Err(ShipError::Ahead {
                theirs: h.next_seq,
                ours,
            });
        }
    }
    // Every chain parts from ours: find where, for each (the first `n`
    // entries agree, and agreement only shrinks along a hash chain).
    let mut fork: Option<(u32, u64)> = None;
    for (i, h) in (0u32..).zip(&heads) {
        let (mut lo, mut hi) = (0u64, h.next_seq.min(ours));
        while lo < hi {
            // lo < mid <= hi, so mid - 1 can't wrap.
            let mid = lo.saturating_add(hi.saturating_sub(lo).div_ceil(2));
            let last = mid.saturating_sub(1);
            if c.entry_hash(i, last)? == Some(our_hash(log, last)?) {
                lo = mid;
            } else {
                hi = last;
            }
        }
        if fork.is_none_or(|(_, n)| lo > n) {
            fork = Some((i, lo));
        }
    }
    let (i, n) = fork.ok_or(ShipError::Diverged { at: 0 })?;
    Ok((i, n, true))
}

/// [`ship`], to a collector with chains unless `old` (a 0.0.2 one).
fn ship_with<T: Read + Write>(
    log: &SharedLog,
    c: &mut CollectClient<T>,
    idle: Duration,
    stop: &AtomicBool,
    connected: &mut bool,
    status: &ShipStatus,
    old: bool,
) -> ShipError {
    let mut run = || -> Result<(), ShipError> {
        let mut chain = None;
        let mut at = if old {
            let theirs = c.head()?;
            check_head(log, theirs)?;
            theirs.next_seq
        } else {
            match c.version() {
                Err(CollectError::Channel(_)) => return Err(ShipError::OldCollector),
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let (i, n, branch) = place(log, c)?;
            if branch {
                let batch = log.read(n, MAX_BATCH as usize, BATCH_BYTES)?;
                let k = c.branch(i, n, &batch)?;
                eprintln!(
                    "vaultd logger: the collector's chain {i} parts from this log at entry {n} \
                     (a takeover, or a replaced log): shipping from there as its chain {k}"
                );
                chain = Some(k);
                n.saturating_add(batch.len() as u64)
            } else {
                chain = Some(i);
                n
            }
        };
        *connected = true;
        let mut quiet = Duration::ZERO;
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(ShipError::Stopped);
            }
            let batch = log.read(at, MAX_BATCH as usize, BATCH_BYTES)?;
            if batch.is_empty() {
                status.set(ShipState::Current);
                log.wait_past(at, idle)?;
                quiet = quiet.saturating_add(idle);
                if quiet >= HEARTBEAT {
                    quiet = Duration::ZERO;
                    // Only the logger writes there: its head is ours.
                    let theirs = match chain {
                        None => c.head()?.next_seq,
                        Some(k) => c
                            .chains()?
                            .get(usize::try_from(k).unwrap_or(usize::MAX))
                            .map_or(u64::MAX, |h| h.next_seq),
                    };
                    if theirs != at {
                        // Say why: on a collector with chains, ahead of
                        // us (a standby's seed) or parted.
                        if chain.is_some() {
                            place(log, c)?;
                        }
                        return Err(ShipError::Diverged { at });
                    }
                }
                continue;
            }
            quiet = Duration::ZERO;
            match chain {
                None => c.append(&batch)?,
                Some(k) => c.append_at(k, at, &batch)?,
            }
            at = at.saturating_add(batch.len() as u64);
        }
    };
    match run() {
        Err(e) => e,
        Ok(()) => ShipError::Stopped,
    }
}

/// The shipping thread's loop: connect, ship, and on failure report and
/// retry, backing off to `max_backoff` (and to it at once after a
/// divergence, which only an operator can resolve).
pub fn run<T: Read + Write>(
    log: &SharedLog,
    mut connect: impl FnMut() -> std::io::Result<T>,
    mut report: impl FnMut(&ShipError),
    max_backoff: Duration,
    stop: &AtomicBool,
    status: &ShipStatus,
) {
    let idle = Duration::from_millis(500).min(max_backoff);
    let first = Duration::from_millis(100).min(max_backoff);
    let mut backoff = first;
    // A 0.0.2 collector: ship as 0.0.2 did for this connection only.
    // Whatever ends it, the next one asks `C_VERSION` again: a 0.0.2
    // collector and a network failure at that moment look the same (a
    // dropped connection), and staying in 0.0.2 mode on a collector with
    // chains would leave a standby or a new primary "diverged" on chain 0.
    let mut old = false;
    let mut told = false;
    while !stop.load(Ordering::Relaxed) {
        let mut connected = false;
        let e = match connect() {
            Ok(io) => ship_with(
                log,
                &mut CollectClient::new(io),
                idle,
                stop,
                &mut connected,
                status,
                old,
            ),
            Err(_) => ShipError::Collect(CollectError::Channel(crate::ipc::IpcError::Io)),
        };
        if matches!(e, ShipError::Stopped) {
            return;
        }
        if matches!(e, ShipError::OldCollector) && !old {
            if !told {
                report(&e);
                told = true;
            }
            old = true;
            continue;
        }
        old = false;
        status.set(match e {
            ShipError::Ahead { .. } => ShipState::Ahead,
            ShipError::Diverged { .. } => ShipState::Diverged,
            _ => ShipState::Unreachable,
        });
        report(&e);
        if connected {
            // It worked until now: retry soon, not after an old backoff.
            backoff = first;
        }
        if e.is_divergence() {
            backoff = max_backoff;
        }
        std::thread::sleep(backoff);
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
}
