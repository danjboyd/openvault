//! The append-only record log.
//!
//! Layout: `magic "OVLOG\0" | format u16 | base u64 | entries...`, where each
//! entry is `u32be length | record bytes` and `base` is the global index of
//! the first entry (records before it live in the snapshot).

use super::StoreError;
use super::codec::{Cur, usize_of};
use super::fsutil;
use super::record::{MAX_RECORD_LEN, Record};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Log file name in the data directory.
pub const LOG_FILE: &str = "log";
const MAGIC: &[u8; 6] = b"OVLOG\0";
const FORMAT: u16 = 1;
/// Header length in bytes.
pub const HEADER_LEN: u64 = 16;

/// One valid entry found by [`scan`].
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) offset: u64,
    pub(crate) record: Record,
}

/// What a scan of the log found.
#[derive(Debug)]
pub(crate) struct Scan {
    pub(crate) base: u64,
    pub(crate) entries: Vec<Entry>,
    /// Offset just past the last valid entry.
    pub(crate) valid_end: u64,
    /// File length; bytes past `valid_end` are a torn or corrupt tail.
    pub(crate) file_len: u64,
}

fn header(base: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(16);
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(&FORMAT.to_be_bytes());
    h.extend_from_slice(&base.to_be_bytes());
    h
}

fn u64_of(n: usize) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| StoreError::Corrupt)
}

/// A log file's bytes with `base` and the given records, and each
/// record's offset.
pub(crate) fn encode(base: u64, records: &[&Record]) -> Result<(Vec<u8>, Vec<u64>), StoreError> {
    let mut bytes = header(base);
    let mut offsets = Vec::with_capacity(records.len());
    for r in records {
        offsets.push(u64_of(bytes.len())?);
        push_entry(&mut bytes, &r.encode())?;
    }
    Ok((bytes, offsets))
}

/// Atomically replace the log with `base` and the given records.
pub(crate) fn rewrite(dir: &Path, base: u64, records: &[&Record]) -> Result<Vec<u64>, StoreError> {
    let (bytes, offsets) = encode(base, records)?;
    fsutil::replace(dir, LOG_FILE, &bytes)?;
    Ok(offsets)
}

fn push_entry(out: &mut Vec<u8>, rec: &[u8]) -> Result<(), StoreError> {
    let len = u32::try_from(rec.len()).map_err(|_| StoreError::Invalid)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(rec);
    Ok(())
}

/// Parse the log. Scanning stops at the first entry that is short, too long
/// or fails to decode; everything from there on is reported as the tail.
#[cfg(test)]
pub(crate) fn scan(bytes: &[u8]) -> Result<Scan, StoreError> {
    collect(bytes, u64_of(bytes.len())?)
}

/// [`scan`] the log at `path` without holding the whole file in memory
/// (docs/memory-plan.md, option 1); `None` if there is no log.
pub(crate) fn scan_file(path: &Path) -> Result<Option<Scan>, StoreError> {
    match open_log(path)? {
        Some((r, len)) => collect(r, len).map(Some),
        None => Ok(None),
    }
}

/// Visit each valid entry of the log at `path` in order, with its global
/// index, holding one at a time. No log: nothing is visited.
pub(crate) fn walk_file(
    path: &Path,
    mut each: impl FnMut(u64, Record) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let Some((r, len)) = open_log(path)? else {
        return Ok(());
    };
    let mut index = None;
    walk(r, len, |base, _, record| {
        let i = index.unwrap_or(base);
        index = Some(i.checked_add(1).ok_or(StoreError::Corrupt)?);
        each(i, record)
    })
    .map(|_| ())
}

/// [`walk_file`] with each entry's offset (option 2 prototype).
#[cfg(test)]
pub(crate) fn walk_file_at(
    path: &Path,
    mut each: impl FnMut(u64, Record) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let Some((r, len)) = open_log(path)? else {
        return Ok(());
    };
    walk(r, len, |_, offset, record| each(offset, record)).map(|_| ())
}

fn open_log(path: &Path) -> Result<Option<(impl Read, u64)>, StoreError> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = f.metadata()?.len();
    Ok(Some((std::io::BufReader::with_capacity(1 << 16, f), len)))
}

fn collect<R: Read>(r: R, file_len: u64) -> Result<Scan, StoreError> {
    let mut entries = Vec::new();
    let (base, valid_end) = walk(r, file_len, |_, offset, record| {
        entries.push(Entry { offset, record });
        Ok(())
    })?;
    Ok(Scan {
        base,
        entries,
        valid_end,
        file_len,
    })
}

/// Read `buf` whole; `false` if the input ends first.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<bool, StoreError> {
    match r.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The scan itself, entry by entry: it stops at the first entry that is
/// cut short, too long or doesn't decode, as a torn tail. Returns the
/// base and the offset just past the last valid entry.
fn walk<R: Read>(
    mut r: R,
    file_len: u64,
    mut each: impl FnMut(u64, u64, Record) -> Result<(), StoreError>,
) -> Result<(u64, u64), StoreError> {
    let mut h = [0u8; 16];
    if !fill(&mut r, &mut h)? {
        return Err(StoreError::Corrupt);
    }
    let mut c = Cur::new(&h);
    if c.take(MAGIC.len())? != MAGIC || c.u16()? != FORMAT {
        return Err(StoreError::Corrupt);
    }
    let base = c.u64()?;
    let mut pos = HEADER_LEN;
    let mut body = Vec::new();
    loop {
        let mut lb = [0u8; 4];
        if !fill(&mut r, &mut lb)? {
            break;
        }
        let len = u32::from_be_bytes(lb);
        let Ok(n) = usize::try_from(len) else { break };
        let next = pos.saturating_add(4).saturating_add(u64::from(len));
        if n > MAX_RECORD_LEN || next > file_len {
            break;
        }
        body.resize(n, 0);
        if !fill(&mut r, &mut body)? {
            break;
        }
        let Ok(record) = Record::decode(&body) else {
            break;
        };
        each(base, pos, record)?;
        pos = next;
    }
    Ok((base, pos))
}

/// Append one record and `fsync`; returns the entry's offset.
pub(crate) fn append(path: &Path, rec: &Record) -> Result<u64, StoreError> {
    let mut entry = Vec::new();
    push_entry(&mut entry, &rec.encode())?;
    let mut f = OpenOptions::new().append(true).open(path)?;
    let offset = f.seek(SeekFrom::End(0))?;
    if cfg!(test) && std::env::var("OPENVAULT_FAILPOINT").is_ok_and(|v| v == "log.torn") {
        // Simulate a torn write: half the entry reaches the disk.
        let half = entry.get(..entry.len() / 2).unwrap_or_default();
        f.write_all(half)?;
        f.sync_data()?;
        std::process::abort();
    }
    let written = f.write_all(&entry).and_then(|()| {
        crate::failpoint("log.before_sync");
        f.sync_data()
    });
    if let Err(e) = written {
        // Best effort: drop the partial entry so later appends don't land
        // after it. The store refuses further appends either way.
        let _ = f.set_len(offset).and_then(|()| f.sync_data());
        return Err(e.into());
    }
    Ok(offset)
}

/// Re-read the entry at `offset` through a fresh file handle.
pub(crate) fn read_at(path: &Path, offset: u64) -> Result<Record, StoreError> {
    let mut f = OpenOptions::new().read(true).open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut len = [0u8; 4];
    f.read_exact(&mut len)?;
    let len = usize_of(u64::from(u32::from_be_bytes(len)))?;
    if len > MAX_RECORD_LEN {
        return Err(StoreError::Corrupt);
    }
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Record::decode(&buf)
}

/// Cut the log at `len` bytes and `fsync`.
pub(crate) fn truncate(path: &Path, len: u64) -> Result<(), StoreError> {
    let f = OpenOptions::new().write(true).open(path)?;
    f.set_len(len)?;
    f.sync_all()?;
    Ok(())
}
