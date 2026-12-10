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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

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
) -> ShipError {
    let mut run = || -> Result<(), ShipError> {
        let theirs = c.head()?;
        check_head(log, theirs)?;
        *connected = true;
        let mut at = theirs.next_seq;
        let mut quiet = Duration::ZERO;
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(ShipError::Stopped);
            }
            let batch = log.read(at, MAX_BATCH as usize, BATCH_BYTES)?;
            if batch.is_empty() {
                log.wait_past(at, idle)?;
                quiet = quiet.saturating_add(idle);
                if quiet >= HEARTBEAT {
                    quiet = Duration::ZERO;
                    // Only the logger writes there: its head is ours.
                    if c.head()?.next_seq != at {
                        return Err(ShipError::Diverged { at });
                    }
                }
                continue;
            }
            quiet = Duration::ZERO;
            c.append(&batch)?;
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
) {
    let idle = Duration::from_millis(500).min(max_backoff);
    let first = Duration::from_millis(100).min(max_backoff);
    let mut backoff = first;
    while !stop.load(Ordering::Relaxed) {
        let mut connected = false;
        let e = match connect() {
            Ok(io) => ship(log, &mut CollectClient::new(io), idle, stop, &mut connected),
            Err(_) => ShipError::Collect(CollectError::Channel(crate::ipc::IpcError::Io)),
        };
        if matches!(e, ShipError::Stopped) {
            return;
        }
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
