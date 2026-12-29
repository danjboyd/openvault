//! The store: ciphertext records on disk, the Merkle state over them, and
//! the signed root that commits them (docs/m1-plan.md § Storage format,
//! § Recovery rules; spec § Storage format, § Integrity).
//!
//! Data directory:
//!
//! - `log`: append-only entries (see [`log`]).
//! - `snapshot`: compacted committed records (see [`snapshot`]).
//! - `root`: the latest signed database root (see [`crate::root`]).
//!
//! A record is *committed* once a signed root's `tree_size` covers it. At
//! most one record may be pending (appended but not yet committed); the
//! write path either commits it with [`Store::commit_root`] or the process
//! aborts and [`Store::open`] discards it.
//!
//! # Compaction crash safety
//!
//! [`Store::compact`] runs only with nothing pending, so every record is
//! committed. It (1) writes `snapshot.tmp`, `fsync`s, renames it over
//! `snapshot` and `fsync`s the directory, then (2) writes `log.tmp` holding
//! just a header with `base` = record count, `fsync`s, renames it over `log`
//! and `fsync`s the directory. Each rename is atomic, so after a crash the
//! directory holds either the old or the new version of each file:
//!
//! - before (1) completes: old snapshot + old log, unchanged state;
//! - between (1) and (2): new snapshot + old log, whose entries overlap the
//!   snapshot. [`Store::open`] checks the overlap is byte-identical, drops
//!   it, and rewrites the log with the new base (finishing step 2);
//! - after (2): new snapshot + empty log.
//!
//! The root file is not touched by compaction, so it always matches.

mod codec;
pub(crate) mod fsutil;
pub mod log;
pub mod merkle;
pub mod record;
pub mod snapshot;

use crate::root::SignedRoot;
use core::fmt;
use crypto::hash::Hash;
use crypto::sign::DualPublicKey;
use merkle::Frontier;
use proto::SecretName;
use record::{Kind, Record};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Root file name in the data directory.
pub const ROOT_FILE: &str = "root";
/// Present while a standby's catch-up batch is being written (M6 piece
/// 3): holds the batch's signed root, and lets `open` discard more than
/// one uncommitted record if the batch was cut short.
pub const CATCHUP_FILE: &str = "catchup";
/// Plain metrics: when each pending two-person operation was requested
/// (its record's `created_at`, one decimal per line, oldest first), so a
/// credential-free exporter can count them before an admin reaches the
/// limit of eight (`packaging/root-metrics.sh`). Who asked is sealed and
/// isn't here. Rewritten after a commit only when it changes.
pub const PENDING_FILE: &str = "pending";

/// Store failures. Messages carry no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// An OS-level I/O error.
    Io,
    /// On-disk state is inconsistent at or below the committed size, or a
    /// file is malformed. Fatal: refuse to serve.
    Corrupt,
    /// The operation conflicts with current state (wrong version, wrong
    /// root counter or size, a write already pending).
    Conflict,
    /// No such secret.
    NotFound,
    /// The caller passed an impossible value.
    Invalid,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io => "storage I/O error",
            Self::Corrupt => "storage corrupt",
            Self::Conflict => "storage conflict",
            Self::NotFound => "not found",
            Self::Invalid => "invalid storage request",
        })
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    /// The OS's reason goes to the log here, as `Io` carries none: a full
    /// or read-only disk must be visible to the operator, not just an
    /// "internal error" at the client. (A missing file is often expected,
    /// and the callers that expect it say so themselves.)
    fn from(e: std::io::Error) -> Self {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("vaultd: storage: {e}{}", crate::disk::hint(&e));
        }
        Self::Io
    }
}

#[derive(Debug, Default)]
struct NameState {
    /// version → global record index (values and tombstones).
    versions: BTreeMap<u64, usize>,
    latest: u64,
    deleted: bool,
}

/// An open data directory.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    root_pk: DualPublicKey,
    /// All records in order: committed, then at most one pending.
    records: Vec<Record>,
    /// Global index of the first log entry.
    log_base: u64,
    /// Offsets of log entries (index `i - log_base`).
    log_offsets: Vec<u64>,
    /// Merkle state over all records, pending included.
    frontier: Frontier,
    committed: usize,
    root: Option<SignedRoot>,
    /// Committed records only.
    index: BTreeMap<SecretName, NameState>,
    /// An append failed at the I/O level: after a failed `fsync` the page
    /// cache can't be trusted, so no further appends until restart.
    failed: bool,
    /// A standby's catch-up in progress.
    catchup: Option<CatchUp>,
    /// The tree before the pending record, to put back if a standby is
    /// told to drop it ([`Store::discard_pending`]).
    before_pending: Option<Frontier>,
}

/// A catch-up in progress (see [`Store::catch_up_begin`]).
#[derive(Debug)]
struct CatchUp {
    root: SignedRoot,
    /// Latest version and deletion of each name the batch touched.
    latest: BTreeMap<SecretName, (u64, bool)>,
    /// Where the log stood before the first record, to cut back to.
    undo: Option<u64>,
    /// The tree before the first record.
    frontier: Frontier,
}

fn to_u64(n: usize) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| StoreError::Corrupt)
}

fn to_usize(n: u64) -> Result<usize, StoreError> {
    usize::try_from(n).map_err(|_| StoreError::Corrupt)
}

impl Store {
    /// Open (or initialise) a data directory and verify it.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if anything at or below the signed root's
    /// size is missing, altered or inconsistent, if the root's signature
    /// fails, or if records exist without a root; [`StoreError::Io`].
    pub fn open(dir: &Path, root_pk: &DualPublicKey) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir)?;
        // A restore cut short is completed first (M6 piece 5).
        crate::backup::finish(dir, root_pk)?;
        crate::rotate::finish(dir)?;
        let log_path = dir.join(log::LOG_FILE);
        let scan = log::scan_file(&log_path)?;
        let snap = snapshot::read(dir)?;
        let root = load_root(dir, root_pk)?;
        let Some(scan) = scan else {
            if snap.is_some() || root.is_some() {
                return Err(StoreError::Corrupt);
            }
            log::rewrite(dir, 0, &[])?;
            return Ok(Self::empty(dir, root_pk));
        };
        let (snap_records, snap_frontier) = snap.unwrap_or_default();
        // A catch-up cut short: its marker must hold a root signed by our
        // key, or the store refuses as before.
        let catchup = match fsutil::read_opt(&dir.join(CATCHUP_FILE))? {
            Some(b) => {
                SignedRoot::decode(&b)
                    .map_err(|_| StoreError::Corrupt)?
                    .verify(root_pk)
                    .map_err(|_| StoreError::Corrupt)?;
                true
            }
            None => false,
        };
        let store = Self::assemble(
            dir,
            root_pk,
            root,
            snap_records,
            &snap_frontier,
            scan,
            catchup,
        )?;
        if catchup {
            std::fs::remove_file(dir.join(CATCHUP_FILE))?;
            fsutil::sync_dir(dir)?;
        }
        store.note_pending();
        Ok(store)
    }

    fn empty(dir: &Path, root_pk: &DualPublicKey) -> Self {
        Self {
            dir: dir.to_path_buf(),
            root_pk: root_pk.clone(),
            records: Vec::new(),
            log_base: 0,
            log_offsets: Vec::new(),
            frontier: Frontier::new(),
            committed: 0,
            root: None,
            index: BTreeMap::new(),
            failed: false,
            catchup: None,
            before_pending: None,
        }
    }

    fn assemble(
        dir: &Path,
        root_pk: &DualPublicKey,
        root: Option<SignedRoot>,
        mut records: Vec<Record>,
        snap_frontier: &Frontier,
        scan: log::Scan,
        catchup: bool,
    ) -> Result<Self, StoreError> {
        let snap_len = records.len();
        let snap_len64 = to_u64(snap_len)?;
        if scan.base > snap_len64 {
            return Err(StoreError::Corrupt);
        }
        // Log entries already in the snapshot (interrupted compaction) must
        // match it byte for byte.
        let overlap = to_usize(snap_len64.saturating_sub(scan.base))?;
        let mut log_entries = scan.entries.into_iter();
        for snap_rec in records
            .get(snap_len.saturating_sub(overlap)..)
            .unwrap_or_default()
        {
            match log_entries.next() {
                Some(e) if e.record == *snap_rec => {}
                Some(_) => return Err(StoreError::Corrupt),
                None => break,
            }
        }
        let mut tail: Vec<log::Entry> = log_entries.collect();
        let tree_size = match &root {
            Some(r) => to_usize(r.body.tree_size)?,
            // No root yet: nothing is committed, and what follows is held
            // to the same one-pending rule as below (a crash in the first
            // write, or a standby's first record before its first root).
            None if snap_len == 0 => 0,
            None => return Err(StoreError::Corrupt),
        };
        if tree_size < snap_len || tree_size > snap_len.saturating_add(tail.len()) {
            return Err(StoreError::Corrupt);
        }
        let keep = tree_size.saturating_sub(snap_len);
        // At most one write is ever pending, so at most one valid entry may
        // follow the signed root. More means tampering or a bug: refuse;
        // unless a standby's catch-up batch was cut short (all discarded).
        if !catchup && tail.len() > keep.saturating_add(1) {
            return Err(StoreError::Corrupt);
        }
        let cut_at = tail.get(keep).map_or(scan.valid_end, |e| e.offset);
        tail.truncate(keep);
        // Moved, not cloned: two copies of every record at once was most of
        // the peak at open (docs/memory-plan.md).
        let tail_offsets: Vec<u64> = tail.iter().map(|e| e.offset).collect();
        records.reserve_exact(tail.len());
        records.extend(tail.into_iter().map(|e| e.record));

        let frontier = rebuild(&records, snap_len, snap_frontier)?;
        if let Some(r) = &root
            && !crypto::ct_eq(&frontier.root(), &r.body.merkle_root)
        {
            return Err(StoreError::Corrupt);
        }

        let log_path = dir.join(log::LOG_FILE);
        let log_offsets = if scan.base < snap_len64 {
            let refs: Vec<&Record> = records.get(snap_len..).unwrap_or_default().iter().collect();
            log::rewrite(dir, snap_len64, &refs)?
        } else {
            if scan.file_len > cut_at {
                log::truncate(&log_path, cut_at)?;
            }
            tail_offsets
        };

        let mut store = Self {
            dir: dir.to_path_buf(),
            root_pk: root_pk.clone(),
            records,
            log_base: snap_len64,
            log_offsets,
            frontier,
            committed: 0,
            root,
            index: BTreeMap::new(),
            failed: false,
            catchup: None,
            before_pending: None,
        };
        store.index_through(tree_size)?;
        Ok(store)
    }

    /// Number of committed records.
    #[must_use]
    pub fn committed_size(&self) -> u64 {
        to_u64(self.committed).unwrap_or(u64::MAX)
    }

    /// Number of records including a pending one: the `tree_size` the next
    /// root must carry.
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        to_u64(self.records.len()).unwrap_or(u64::MAX)
    }

    /// Merkle root over all records including a pending one: what the next
    /// root must sign.
    #[must_use]
    pub fn merkle_root(&self) -> Hash {
        self.frontier.root()
    }

    /// The data directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The current signed root, if any.
    #[must_use]
    pub fn root(&self) -> Option<&SignedRoot> {
        self.root.as_ref()
    }

    /// The counter the next root must carry (1 for the first).
    #[must_use]
    pub fn next_counter(&self) -> u64 {
        self.root
            .as_ref()
            .map_or(1, |r| r.body.counter.saturating_add(1))
    }

    /// Whether a standby's catch-up is in progress.
    #[must_use]
    pub fn catching_up(&self) -> bool {
        self.catchup.is_some()
    }

    /// The root-signing public key the store checks roots with.
    #[must_use]
    pub fn root_pk(&self) -> &DualPublicKey {
        &self.root_pk
    }

    /// True if a record is appended but not committed.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.records.len() > self.committed
    }

    /// Write-path step 3: append a record and `fsync`. Returns its index.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] if a write is already pending or the version
    /// is not the next one for the name; [`StoreError::NotFound`] for a
    /// tombstone on a missing or deleted name; [`StoreError::Io`].
    pub fn append(&mut self, rec: &Record) -> Result<u64, StoreError> {
        if self.failed {
            return Err(StoreError::Io);
        }
        if self.has_pending() {
            return Err(StoreError::Conflict);
        }
        self.check_version(rec)?;
        let offset = log::append(&self.dir.join(log::LOG_FILE), rec).inspect_err(|_| {
            self.failed = true;
        })?;
        self.before_pending = Some(self.frontier.clone());
        self.frontier.push_record(&rec.encode())?;
        self.records.push(rec.clone());
        self.log_offsets.push(offset);
        self.tree_size().checked_sub(1).ok_or(StoreError::Corrupt)
    }

    /// A standby's catch-up (M6 piece 3), all at once: [`Store::catch_up_begin`],
    /// each record, [`Store::catch_up_finish`]. On any error nothing stays
    /// written.
    ///
    /// # Errors
    /// As the three steps.
    pub fn catch_up(&mut self, recs: &[Record], root: &SignedRoot) -> Result<(), StoreError> {
        self.catch_up_begin(root)?;
        for rec in recs {
            self.catch_up_record(rec)?;
        }
        self.catch_up_finish()
    }

    /// Start bringing a standby up to `root`, the primary's current one:
    /// the records it covers beyond ours follow one at a time
    /// ([`Store::catch_up_record`]), then [`Store::catch_up_finish`]
    /// commits it. The counter may jump (the primary keeps no roots
    /// between), never go back. A marker holding `root` is written first,
    /// so a crash before the finish is discarded at the next open.
    ///
    /// A pending record or an earlier catch-up is discarded first, but only
    /// once `root` is known to be signed by the primary's key: a bad root
    /// changes nothing.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] if the root is behind ours;
    /// [`StoreError::Corrupt`] for a bad signature; [`StoreError::Io`].
    pub fn catch_up_begin(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        if self.failed {
            return Err(StoreError::Io);
        }
        root.verify(&self.root_pk)
            .map_err(|_| StoreError::Corrupt)?;
        self.discard_pending()?;
        if root.body.counter < self.next_counter() || root.body.tree_size < self.tree_size() {
            return Err(StoreError::Conflict);
        }
        fsutil::replace(&self.dir, CATCHUP_FILE, &root.encode())?;
        self.catchup = Some(CatchUp {
            root: root.clone(),
            latest: BTreeMap::new(),
            undo: None,
            frontier: self.frontier.clone(),
        });
        Ok(())
    }

    /// The next record of a catch-up. A version error or a record past the
    /// root's size abandons the catch-up (nothing stays written).
    ///
    /// # Errors
    /// [`StoreError::Conflict`] with no catch-up begun or for a version or
    /// size error; [`StoreError::NotFound`] for a bad tombstone;
    /// [`StoreError::Io`].
    pub fn catch_up_record(&mut self, rec: &Record) -> Result<(), StoreError> {
        let Some(cu) = self.catchup.as_ref() else {
            return Err(StoreError::Conflict);
        };
        let (v, deleted) = cu.latest.get(rec.name()).copied().unwrap_or_else(|| {
            self.index
                .get(rec.name())
                .map_or((0, true), |st| (st.latest, st.deleted))
        });
        let tomb = rec.kind() == Kind::Tombstone;
        let bad = if self.tree_size() >= cu.root.body.tree_size
            || Some(rec.version()) != v.checked_add(1)
        {
            Some(StoreError::Conflict)
        } else if tomb && deleted {
            Some(StoreError::NotFound)
        } else {
            None
        };
        if let Some(e) = bad {
            self.catch_up_abandon()?;
            return Err(e);
        }
        let offset = match log::append(&self.dir.join(log::LOG_FILE), rec) {
            Ok(o) => o,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        self.frontier.push_record(&rec.encode())?;
        self.records.push(rec.clone());
        self.log_offsets.push(offset);
        if let Some(cu) = self.catchup.as_mut() {
            cu.undo.get_or_insert(offset);
            cu.latest.insert(rec.name().clone(), (rec.version(), tomb));
        }
        Ok(())
    }

    /// Commit the catch-up's root, if the records received are exactly
    /// what it covers; otherwise abandon it.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] if the size or Merkle root doesn't match
    /// (abandoned) or none was begun; [`StoreError::Io`].
    pub fn catch_up_finish(&mut self) -> Result<(), StoreError> {
        let Some(cu) = self.catchup.as_ref() else {
            return Err(StoreError::Conflict);
        };
        let b = &cu.root.body;
        if b.tree_size != self.tree_size() || !crypto::ct_eq(&b.merkle_root, &self.frontier.root())
        {
            self.catch_up_abandon()?;
            return Err(StoreError::Conflict);
        }
        let root = cu.root.clone();
        if let Err(e) = fsutil::replace(&self.dir, ROOT_FILE, &root.encode()) {
            self.failed = true;
            return Err(e);
        }
        self.root = Some(root);
        self.catchup = None;
        self.index_through(self.records.len())?;
        std::fs::remove_file(self.dir.join(CATCHUP_FILE))?;
        fsutil::sync_dir(&self.dir)?;
        self.note_pending();
        Ok(())
    }

    /// Undo a catch-up in place: the log cut back, the records and tree
    /// as they were, the marker gone.
    fn catch_up_abandon(&mut self) -> Result<(), StoreError> {
        let Some(cu) = self.catchup.take() else {
            return Ok(());
        };
        if let Some(at) = cu.undo
            && let Err(e) = log::truncate(&self.dir.join(log::LOG_FILE), at)
        {
            self.failed = true;
            return Err(e);
        }
        self.records.truncate(self.committed);
        let keep = self.committed.saturating_sub(to_usize(self.log_base)?);
        self.log_offsets.truncate(keep);
        self.frontier = cu.frontier;
        std::fs::remove_file(self.dir.join(CATCHUP_FILE))?;
        fsutil::sync_dir(&self.dir)
    }

    fn check_version(&self, rec: &Record) -> Result<(), StoreError> {
        let state = self.index.get(rec.name());
        let latest = state.map_or(0, |s| s.latest);
        if rec.version() != latest.checked_add(1).ok_or(StoreError::Invalid)? {
            return Err(StoreError::Conflict);
        }
        if rec.kind() == Kind::Tombstone && state.is_none_or(|s| s.deleted) {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Write-path step 4: re-read record `index` from disk through a fresh
    /// file handle.
    ///
    /// # Errors
    /// [`StoreError::NotFound`] for an unknown index; [`StoreError::Corrupt`]
    /// if the bytes on disk no longer decode; [`StoreError::Io`].
    pub fn read_back(&self, index: u64) -> Result<Record, StoreError> {
        if index >= self.tree_size() {
            return Err(StoreError::NotFound);
        }
        if index < self.log_base {
            let (recs, _) = snapshot::read(&self.dir)?.ok_or(StoreError::Corrupt)?;
            return recs
                .get(to_usize(index)?)
                .cloned()
                .ok_or(StoreError::Corrupt);
        }
        let i = to_usize(index.saturating_sub(self.log_base))?;
        let offset = *self.log_offsets.get(i).ok_or(StoreError::Corrupt)?;
        log::read_at(&self.dir.join(log::LOG_FILE), offset)
    }

    /// Committed record `index`, from memory (the keeper rebuilds its own
    /// view of the history from these at unseal).
    ///
    /// # Errors
    /// [`StoreError::NotFound`] for an index at or past the committed size.
    pub fn record(&self, index: u64) -> Result<Record, StoreError> {
        let i = to_usize(index)?;
        if i >= self.committed {
            return Err(StoreError::NotFound);
        }
        self.records.get(i).cloned().ok_or(StoreError::Corrupt)
    }

    /// Write-path step 6: persist a new signed root that covers every record
    /// appended so far.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] if the size, Merkle root or counter do not
    /// match; [`StoreError::Corrupt`] if the signature fails;
    /// [`StoreError::Io`].
    pub fn commit_root(&mut self, root: &SignedRoot) -> Result<(), StoreError> {
        // Never over a catch-up's records: only its finish commits them.
        if self.catchup.is_some() {
            return Err(StoreError::Conflict);
        }
        let b = &root.body;
        if b.tree_size != self.tree_size()
            || !crypto::ct_eq(&b.merkle_root, &self.frontier.root())
            || b.counter != self.next_counter()
        {
            return Err(StoreError::Conflict);
        }
        root.verify(&self.root_pk)
            .map_err(|_| StoreError::Corrupt)?;
        fsutil::replace(&self.dir, ROOT_FILE, &root.encode())?;
        self.root = Some(root.clone());
        self.index_through(self.records.len())?;
        self.note_pending();
        Ok(())
    }

    /// [`PENDING_FILE`] for what is committed now. Metrics only: a failure
    /// never fails the commit it follows.
    fn note_pending(&self) {
        let mut times: Vec<u64> = self
            .list(crate::ops::PENDING_PREFIX)
            .iter()
            .filter_map(|(n, _)| self.latest(n).map(Record::created_at))
            .collect();
        times.sort_unstable();
        let mut text = String::new();
        for t in &times {
            text.push_str(&t.to_string());
            text.push('\n');
        }
        let path = self.dir.join(PENDING_FILE);
        if fsutil::read_opt(&path).ok().flatten().as_deref() != Some(text.as_bytes()) {
            let _ = fsutil::replace(&self.dir, PENDING_FILE, text.as_bytes());
        }
    }

    /// A standby drops whatever it holds uncommitted: a catch-up the
    /// primary began and never finished, or a record it sent and never
    /// signed a root over (the primary crashed between; it discarded the
    /// record at restart, so the next write may differ). Nothing
    /// uncommitted: no-op.
    ///
    /// # Errors
    /// [`StoreError::Io`].
    pub fn discard_pending(&mut self) -> Result<(), StoreError> {
        if self.catchup.is_some() {
            return self.catch_up_abandon();
        }
        if !self.has_pending() {
            return Ok(());
        }
        let (Some(at), Some(before)) =
            (self.log_offsets.last().copied(), self.before_pending.take())
        else {
            return Err(StoreError::Corrupt);
        };
        if let Err(e) = log::truncate(&self.dir.join(log::LOG_FILE), at) {
            self.failed = true;
            return Err(e);
        }
        self.records.truncate(self.committed);
        self.log_offsets.pop();
        self.frontier = before;
        Ok(())
    }

    fn index_through(&mut self, upto: usize) -> Result<(), StoreError> {
        self.before_pending = None;
        for i in self.committed..upto {
            let rec = self.records.get(i).ok_or(StoreError::Corrupt)?;
            let st = self.index.entry(rec.name().clone()).or_default();
            st.versions.insert(rec.version(), i);
            st.latest = st.latest.max(rec.version());
            st.deleted = rec.kind() == Kind::Tombstone;
        }
        self.committed = upto;
        Ok(())
    }

    /// The version the next record for `name` must carry (latest committed
    /// version + 1, tombstones included; 1 for a new name).
    #[must_use]
    pub fn next_version(&self, name: &SecretName) -> u64 {
        self.index
            .get(name)
            .map_or(1, |s| s.latest.saturating_add(1))
    }

    /// The latest committed value of `name`, unless deleted.
    #[must_use]
    pub fn latest(&self, name: &SecretName) -> Option<&Record> {
        let st = self.index.get(name)?;
        if st.deleted {
            return None;
        }
        self.get(name, st.latest)
    }

    /// A committed value by name and version (tombstones excluded).
    #[must_use]
    pub fn get(&self, name: &SecretName, version: u64) -> Option<&Record> {
        let i = *self.index.get(name)?.versions.get(&version)?;
        self.records.get(i).filter(|r| r.kind() == Kind::Value)
    }

    /// Names (with latest version) of live secrets starting with `prefix`.
    #[must_use]
    pub fn list(&self, prefix: &str) -> Vec<(SecretName, u64)> {
        self.index
            .iter()
            .filter(|(n, st)| !st.deleted && n.as_str().starts_with(prefix))
            .map(|(n, st)| (n.clone(), st.latest))
            .collect()
    }

    /// Write a snapshot of every committed record and reset the log.
    ///
    /// # Errors
    /// [`StoreError::Conflict`] if a write is pending; [`StoreError::Io`].
    pub fn compact(&mut self) -> Result<(), StoreError> {
        if self.has_pending() {
            return Err(StoreError::Conflict);
        }
        snapshot::write(&self.dir, &self.records, &self.frontier)?;
        let base = self.tree_size();
        log::rewrite(&self.dir, base, &[])?;
        self.log_base = base;
        self.log_offsets.clear();
        Ok(())
    }
}

impl Store {
    /// The integrity scrub (M6 piece 4): re-read the snapshot, the log and
    /// the signed root from disk, and check that every committed record
    /// on disk is byte for byte the one held in memory, that the root
    /// file is the one held (and verifies), and that the Merkle root over
    /// the records read back is the signed one. Reads only.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] on any mismatch; [`StoreError::Io`].
    pub fn scrub(&self) -> Result<(), StoreError> {
        let corrupt = Err(StoreError::Corrupt);
        if self.failed {
            return corrupt;
        }
        let root = load_root(&self.dir, &self.root_pk)?;
        if root != self.root {
            return corrupt;
        }
        let size = root
            .as_ref()
            .map_or(Ok(0), |r| to_usize(r.body.tree_size))?;
        let (disk, snap_frontier) = snapshot::read(&self.dir)?.unwrap_or_default();
        let snap_len = disk.len();
        // A snapshot holds only committed records.
        if snap_len > size {
            return corrupt;
        }
        let Some(held) = self.records.get(..size) else {
            return corrupt;
        };
        if disk.iter().zip(held).any(|(d, m)| d.encode() != m.encode()) {
            return corrupt;
        }
        drop(disk);
        // The log one entry at a time, against what is held (no second copy
        // of every record: docs/memory-plan.md). Entries the snapshot already
        // holds (a compaction cut short) were checked at open; skip them.
        let mut next = snap_len;
        log::walk_file(&self.dir.join(log::LOG_FILE), |i, rec| {
            let i = to_usize(i)?;
            if i > next {
                return Err(StoreError::Corrupt);
            }
            if i == next && i < size {
                if held.get(i).is_none_or(|m| m.encode() != rec.encode()) {
                    return Err(StoreError::Corrupt);
                }
                next = next.checked_add(1).ok_or(StoreError::Corrupt)?;
            }
            Ok(())
        })?;
        if next != size {
            return corrupt;
        }
        // `held` is byte for byte what is on disk, so its tree is the disk's.
        let frontier = rebuild(held, snap_len, &snap_frontier)?;
        match &root {
            Some(r) if !crypto::ct_eq(&frontier.root(), &r.body.merkle_root) => corrupt,
            _ => Ok(()),
        }
    }
}

fn load_root(dir: &Path, pk: &DualPublicKey) -> Result<Option<SignedRoot>, StoreError> {
    let Some(bytes) = fsutil::read_opt(&dir.join(ROOT_FILE))? else {
        return Ok(None);
    };
    let root = SignedRoot::decode(&bytes).map_err(|_| StoreError::Corrupt)?;
    root.verify(pk).map_err(|_| StoreError::Corrupt)?;
    Ok(Some(root))
}

/// Rebuild the Merkle frontier from records, checking it against the
/// snapshot's stored frontier at the snapshot boundary.
fn rebuild(
    records: &[Record],
    snap_len: usize,
    snap_frontier: &Frontier,
) -> Result<Frontier, StoreError> {
    let mut f = Frontier::new();
    for (i, r) in records.iter().enumerate() {
        if i == snap_len && f != *snap_frontier {
            return Err(StoreError::Corrupt);
        }
        f.push_record(&r.encode())?;
    }
    if records.len() == snap_len && f != *snap_frontier {
        return Err(StoreError::Corrupt);
    }
    Ok(f)
}

#[cfg(test)]
pub(crate) mod tests;
