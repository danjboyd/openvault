//! The logger's file: `audit/log` in the data directory.
//!
//! Layout: `magic "OVAUDIT\0" | format u16 | stored entries…`
//! ([`Stored::encode`]). Appends are `write` then `fsync`; on open the whole
//! file is read and the hash chain checked ([`Head::append`]). A torn last
//! entry (a crash mid-append) is cut off; anything else that doesn't parse
//! or chain refuses to open, so the vault doesn't start on a damaged log.
//!
//! The logger checks the chain only: it has no keys. Signatures and roots
//! are checked by `audit verify`, which has the public keys.

use super::{AuditError, Head, Stored};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The audit directory, inside the data directory.
pub const AUDIT_DIR: &str = "audit";
/// The log file, inside [`AUDIT_DIR`].
pub const LOG_FILE: &str = "log";
const MAGIC: &[u8; 8] = b"OVAUDIT\0";
const FORMAT: u16 = 1;

/// Why the log could not be opened or written.
#[derive(Debug)]
pub enum FileError {
    /// An I/O error.
    Io(std::io::Error),
    /// The file is damaged (not just a torn tail).
    Corrupt(AuditError),
    /// An append that doesn't come next in the chain.
    Refused(AuditError),
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "audit log: {e}{}", crate::disk::hint(e)),
            Self::Corrupt(e) => write!(f, "audit log is damaged: {e}"),
            Self::Refused(e) => write!(f, "audit append refused: {e}"),
        }
    }
}

impl std::error::Error for FileError {}

impl From<std::io::Error> for FileError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// What [`parse_log`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed {
    /// Offset just past the last whole entry.
    pub end: usize,
    /// Whether bytes after `end` were a torn (incomplete) last entry.
    pub torn: bool,
}

/// Parse a log file's bytes without writing anything: check the header,
/// then hand each whole entry and its offset to `each`, in order. A torn
/// last entry is reported, not an error; anything else that doesn't parse
/// is. Used by [`AuditFile::open`] and by offline checks of a copied log.
///
/// # Errors
/// [`AuditError::Malformed`] for a bad header or entry, or what `each`
/// returns.
pub fn parse_log(
    bytes: &[u8],
    mut each: impl FnMut(usize, Stored) -> Result<(), AuditError>,
) -> Result<Parsed, AuditError> {
    let hdr = header();
    if bytes.get(..hdr.len()) != Some(hdr.as_slice()) {
        return Err(AuditError::Malformed);
    }
    let mut at = hdr.len();
    loop {
        let rest = bytes.get(at..).unwrap_or(&[]);
        if rest.is_empty() {
            return Ok(Parsed {
                end: at,
                torn: false,
            });
        }
        match Stored::decode_prefix(rest)? {
            Some((s, used)) => {
                each(at, s)?;
                at = at.saturating_add(used);
            }
            None => {
                return Ok(Parsed {
                    end: at,
                    torn: true,
                });
            }
        }
    }
}

/// The open log.
#[derive(Debug)]
pub struct AuditFile {
    file: File,
    head: Head,
    /// Offset of each entry, by `seq`.
    offsets: Vec<u64>,
    end: u64,
}

fn header() -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend_from_slice(&FORMAT.to_be_bytes());
    h
}

impl AuditFile {
    /// Open (or create) `dir/audit/log`, check the chain and cut a torn
    /// tail.
    ///
    /// # Errors
    /// [`FileError::Io`], or [`FileError::Corrupt`] for a damaged log.
    pub fn open(dir: &Path) -> Result<Self, FileError> {
        Self::open_named(dir, LOG_FILE)
    }

    /// Open (or create) `dir/audit/NAME`, as [`AuditFile::open`] does for
    /// `log`: the collector keeps each branch in a file of its own.
    ///
    /// # Errors
    /// As [`AuditFile::open`].
    pub fn open_named(dir: &Path, name: &str) -> Result<Self, FileError> {
        let adir = dir.join(AUDIT_DIR);
        if !adir.exists() {
            create_private_dir(&adir)?;
            sync(dir)?;
        }
        let path: PathBuf = adir.join(name);
        let created = !path.exists();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(&path)?;
        if created {
            file.write_all(&header())?;
            file.sync_all()?;
            sync(&adir)?;
        }
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        let mut head = Head::EMPTY;
        let mut offsets = Vec::new();
        let parsed = parse_log(&bytes, |at, s| {
            head.append(&s.entry)?;
            offsets.push(u64::try_from(at).map_err(|_| AuditError::Malformed)?);
            Ok(())
        })
        .map_err(FileError::Corrupt)?;
        // A torn last entry (parsed.end short of the length): cut it off.
        let end = u64::try_from(parsed.end).map_err(|_| io_other("offset"))?;
        if end != u64::try_from(bytes.len()).map_err(|_| io_other("length"))? {
            file.set_len(end)?;
            file.sync_all()?;
        }
        Ok(Self {
            file,
            head,
            offsets,
            end,
        })
    }

    /// What the next entry must carry.
    #[must_use]
    pub const fn head(&self) -> Head {
        self.head
    }

    /// Append `s` if it comes next, durably (`fsync` before returning).
    ///
    /// # Errors
    /// [`FileError::Refused`] (nothing written) or [`FileError::Io`].
    pub fn append(&mut self, s: &Stored) -> Result<(), FileError> {
        let mut next = self.head;
        next.append(&s.entry).map_err(FileError::Refused)?;
        let bytes = s.encode().map_err(FileError::Refused)?;
        self.file.seek(SeekFrom::Start(self.end))?;
        if cfg!(test) && std::env::var("OPENVAULT_FAILPOINT").is_ok_and(|v| v == "audit.torn") {
            // A torn write: half the entry reaches the disk.
            let half = bytes.get(..bytes.len() / 2).unwrap_or_default();
            self.file.write_all(half)?;
            self.file.sync_data()?;
            std::process::abort();
        }
        if let Err(e) = self.file.write_all(&bytes).and_then(|()| {
            crate::failpoint("audit.before_sync");
            self.file.sync_data()
        }) {
            // Leave the file as it was; a partial write is cut at next open.
            let _ = self.file.set_len(self.end);
            return Err(FileError::Io(e));
        }
        self.offsets.push(self.end);
        self.end = self
            .end
            .checked_add(u64::try_from(bytes.len()).map_err(|_| io_other("length"))?)
            .ok_or_else(|| io_other("length"))?;
        self.head = next;
        crate::failpoint("audit.after_sync");
        Ok(())
    }

    /// Append every entry of `batch`, each of which must come next, and
    /// `fsync` once at the end: for filling a new file, which isn't in
    /// use until it is renamed into place. Refused entries leave nothing
    /// of the batch's later entries written.
    ///
    /// # Errors
    /// [`FileError::Refused`] or [`FileError::Io`]; the file is left at
    /// the last entry that chained.
    pub fn append_unsynced(&mut self, batch: &[Stored]) -> Result<(), FileError> {
        let mut buf = Vec::new();
        let mut next = self.head;
        let mut offs = Vec::with_capacity(batch.len());
        let mut end = self.end;
        let mut fail = None;
        for s in batch {
            let mut h = next;
            if let Err(e) = h.append(&s.entry) {
                fail = Some(e);
                break;
            }
            let bytes = s.encode().map_err(FileError::Refused)?;
            offs.push(end);
            end = end
                .checked_add(u64::try_from(bytes.len()).map_err(|_| io_other("length"))?)
                .ok_or_else(|| io_other("length"))?;
            buf.extend_from_slice(&bytes);
            next = h;
        }
        self.file.seek(SeekFrom::Start(self.end))?;
        if let Err(e) = self.file.write_all(&buf) {
            let _ = self.file.set_len(self.end);
            return Err(FileError::Io(e));
        }
        self.offsets.extend(offs);
        self.end = end;
        self.head = next;
        fail.map_or(Ok(()), |e| Err(FileError::Refused(e)))
    }

    /// `fsync` the file (after [`AuditFile::append_unsynced`]).
    ///
    /// # Errors
    /// I/O errors.
    pub fn sync_file(&self) -> std::io::Result<()> {
        self.file.sync_all()
    }

    /// Up to `max` entries from `from_seq`, stopping before `max_bytes`
    /// of encoded entries (at least one is returned if any exists).
    ///
    /// # Errors
    /// [`FileError::Io`], or [`FileError::Corrupt`] if the file changed
    /// under us.
    pub fn read(
        &mut self,
        from_seq: u64,
        max: usize,
        max_bytes: usize,
    ) -> Result<Vec<Stored>, FileError> {
        let Ok(start) = usize::try_from(from_seq) else {
            return Ok(Vec::new());
        };
        let Some(first) = self.offsets.get(start).copied() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut bytes = Vec::new();
        self.file.seek(SeekFrom::Start(first))?;
        let len =
            usize::try_from(self.end.saturating_sub(first)).map_err(|_| io_other("length"))?;
        bytes.resize(
            len.min(max_bytes.saturating_add(super::MAX_ENTRY.saturating_add(4096))),
            0,
        );
        let n = read_up_to(&mut self.file, &mut bytes)?;
        bytes.truncate(n);
        let (mut at, mut used_bytes) = (0usize, 0usize);
        while out.len() < max {
            let Some((s, used)) = Stored::decode_prefix(bytes.get(at..).unwrap_or(&[]))
                .map_err(FileError::Corrupt)?
            else {
                break;
            };
            if !out.is_empty() && used_bytes.saturating_add(used) > max_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(used);
            at = at.saturating_add(used);
            out.push(s);
        }
        Ok(out)
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.head.next_seq
    }

    /// No entries yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.head.next_seq == 0
    }
}

fn read_up_to(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(buf.get_mut(n..).unwrap_or(&mut []))? {
            0 => break,
            k => n = n.saturating_add(k),
        }
    }
    Ok(n)
}

fn io_other(what: &str) -> FileError {
    FileError::Io(std::io::Error::other(what.to_owned()))
}

/// `dir`, readable by the vault's user only.
///
/// # Errors
/// I/O errors.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut b = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

pub(crate) fn sync(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::super::{Decision, Entry, LABEL, entry_hash};
    use super::*;
    use crypto::sign::DualSigningKey;

    fn next(f: &AuditFile, k: Option<&DualSigningKey>) -> Stored {
        let h = f.head();
        let e = Entry {
            seq: h.next_seq,
            prev: h.prev,
            time: 1,
            request: [0; 16],
            who: "alice".into(),
            op: "get".into(),
            name: Some("a/b".into()),
            version: Some(1),
            decision: Decision::Allow,
            detail: Vec::new(),
        }
        .encode()
        .unwrap();
        let sig = k.map(|k| k.sign(LABEL, &entry_hash(&e)).unwrap());
        Stored { entry: e, sig }
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ov-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&d).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn log_and_directory_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp();
        drop(AuditFile::open(&d).unwrap());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d.join(AUDIT_DIR)), 0o700);
        assert_eq!(mode(&d.join(AUDIT_DIR).join(LOG_FILE)), 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn appends_survive_reopen_and_read_back() {
        let d = tmp();
        let k = DualSigningKey::generate().unwrap();
        let mut f = AuditFile::open(&d).unwrap();
        let mut written = Vec::new();
        for i in 0..5 {
            let s = next(&f, (i % 2 == 0).then_some(&k));
            f.append(&s).unwrap();
            written.push(s);
        }
        drop(f);
        let mut f = AuditFile::open(&d).unwrap();
        assert_eq!(f.len(), 5);
        assert_eq!(f.read(0, 100, 1 << 20).unwrap(), written);
        assert_eq!(f.read(3, 1, 1 << 20).unwrap(), written[3..4].to_vec());
        assert_eq!(f.read(5, 10, 1 << 20).unwrap(), Vec::new());
        // A byte limit still returns at least one entry.
        assert_eq!(f.read(1, 10, 1).unwrap(), written[1..2].to_vec());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn out_of_chain_append_is_refused_and_writes_nothing() {
        let d = tmp();
        let mut f = AuditFile::open(&d).unwrap();
        let s = next(&f, None);
        f.append(&s).unwrap();
        assert!(matches!(
            f.append(&s),
            Err(FileError::Refused(AuditError::Sequence(0)))
        ));
        drop(f);
        assert_eq!(AuditFile::open(&d).unwrap().len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn torn_tail_is_cut_and_damage_refuses_open() {
        let d = tmp();
        let k = DualSigningKey::generate().unwrap();
        let mut f = AuditFile::open(&d).unwrap();
        for _ in 0..3 {
            let s = next(&f, Some(&k));
            f.append(&s).unwrap();
        }
        drop(f);
        let path = d.join(AUDIT_DIR).join(LOG_FILE);
        let full = std::fs::read(&path).unwrap();
        // Crash mid-append: every cut inside the last entry reopens with 2.
        let last_start = {
            let mut f = AuditFile::open(&d).unwrap();
            let _ = f.read(0, 0, 0);
            usize::try_from(f.offsets[2]).unwrap()
        };
        for cut in [last_start + 1, last_start + 7, full.len() - 1] {
            std::fs::write(&path, &full[..cut]).unwrap();
            let f = AuditFile::open(&d).unwrap();
            assert_eq!(f.len(), 2, "cut {cut}");
            assert_eq!(std::fs::metadata(&path).unwrap().len(), last_start as u64);
        }
        // A flipped byte inside an earlier entry: refuse to open.
        let mut bad = full.clone();
        bad[header().len() + 20] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(AuditFile::open(&d), Err(FileError::Corrupt(_))));
        // A wrong header: refuse.
        let mut bad = full;
        bad[0] = b'X';
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(AuditFile::open(&d), Err(FileError::Corrupt(_))));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
