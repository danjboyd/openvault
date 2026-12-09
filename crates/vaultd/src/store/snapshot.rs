//! Compacted checkpoint of committed records.
//!
//! Layout: `magic "OVSNAP" | format u16 | count u64 | frontier_len u16 |
//! frontier | count × (u32be length | record bytes) | checksum [32]`, where
//! `checksum = SHA-512/256("openvault/snapshot/v1" || every preceding byte)`.

use super::StoreError;
use super::codec::{Cur, usize_of};
use super::fsutil;
use super::merkle::Frontier;
use super::record::{MAX_RECORD_LEN, Record};
use crypto::hash;
use std::path::Path;

/// Snapshot file name in the data directory.
pub const SNAPSHOT_FILE: &str = "snapshot";
const MAGIC: &[u8; 6] = b"OVSNAP";
const FORMAT: u16 = 1;
const DOMAIN: &[u8] = b"openvault/snapshot/v1";

/// Write `records` and their frontier atomically.
pub(crate) fn write(dir: &Path, records: &[Record], frontier: &Frontier) -> Result<(), StoreError> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT.to_be_bytes());
    out.extend_from_slice(
        &u64::try_from(records.len())
            .map_err(|_| StoreError::Invalid)?
            .to_be_bytes(),
    );
    let f = frontier.encode();
    out.extend_from_slice(
        &u16::try_from(f.len())
            .map_err(|_| StoreError::Invalid)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&f);
    for r in records {
        let enc = r.encode();
        out.extend_from_slice(
            &u32::try_from(enc.len())
                .map_err(|_| StoreError::Invalid)?
                .to_be_bytes(),
        );
        out.extend_from_slice(&enc);
    }
    let sum = hash::sha512_256(&[DOMAIN, &out]);
    out.extend_from_slice(&sum);
    fsutil::replace(dir, SNAPSHOT_FILE, &out)
}

/// Parse and verify a snapshot.
pub(crate) fn decode(bytes: &[u8]) -> Result<(Vec<Record>, Frontier), StoreError> {
    let split = bytes.len().checked_sub(32).ok_or(StoreError::Corrupt)?;
    let (body, sum) = bytes.split_at(split);
    if !crypto::ct_eq(&hash::sha512_256(&[DOMAIN, body]), sum) {
        return Err(StoreError::Corrupt);
    }
    let mut c = Cur::new(body);
    if c.take(MAGIC.len())? != MAGIC || c.u16()? != FORMAT {
        return Err(StoreError::Corrupt);
    }
    let count = c.u64()?;
    let flen = usize::from(c.u16()?);
    let frontier = Frontier::decode(c.take(flen)?)?;
    let mut records = Vec::new();
    for _ in 0..count {
        let len = usize_of(u64::from(c.u32()?))?;
        if len > MAX_RECORD_LEN {
            return Err(StoreError::Corrupt);
        }
        records.push(Record::decode(c.take(len)?)?);
    }
    c.finish()?;
    if frontier.size() != count {
        return Err(StoreError::Corrupt);
    }
    Ok((records, frontier))
}

/// Read the snapshot if one exists.
pub(crate) fn read(dir: &Path) -> Result<Option<(Vec<Record>, Frontier)>, StoreError> {
    match fsutil::read_opt(&dir.join(SNAPSHOT_FILE))? {
        None => Ok(None),
        Some(b) => decode(&b).map(Some),
    }
}
