//! Backups (M6 piece 5): a bundle of the committed database, written by
//! the store process to `backup/` in the data directory, and its check.
//!
//! A bundle holds the database and nothing that is secret in clear (it
//! goes off-box): the signed root, every committed record (values are
//! sealed under the master key), the master key and signing seeds (sealed
//! under the share-derived key), the public root key and the CA
//! certificate. Not included, because they are stored in clear: the
//! unseal key (`unseal.key`) and the TLS, node and logger keys; a restore
//! brings or makes its own (N54). Nor the `promoted` marker.
//!
//! Layout: `magic "OVBAK\0" | format u16 | root blob | file count u8 |
//! (code u8, blob)* | record count u64 | blob* | sha256 of all before`,
//! where a blob is `u32be length | bytes`. The trailing hash only catches
//! a damaged or cut file early; what makes a bundle trustworthy is the
//! root, signed by the root key, over the records' Merkle tree (checked
//! by [`verify_newest`]), and the sealed blobs' own AEAD at unseal.

use crate::root::SignedRoot;
use crate::storage::{KeyFile, Storage};
use crate::store::record::Record;
use crate::store::{Store, StoreError, fsutil, log};
use crypto::sign::DualPublicKey;
use std::path::{Path, PathBuf};

/// The spool directory in the data directory.
pub const BACKUP_DIR: &str = "backup";
/// Bundles kept in the spool; older ones are removed (the off-box copy
/// keeps its own retention).
pub const KEEP: usize = 7;

const MAGIC: &[u8; 6] = b"OVBAK\0";
const FORMAT: u16 = 1;
/// Key files a bundle carries: the sealed and the public ones only.
const FILES: [KeyFile; 4] = [
    KeyFile::MkBlob,
    KeyFile::KeysBlob,
    KeyFile::RootPub,
    KeyFile::CaCert,
];
/// Largest key file a bundle accepts.
const MAX_FILE: usize = 1 << 20;

/// A decoded bundle.
#[derive(Debug)]
pub struct Bundle {
    /// The signed root over `records`.
    pub root: SignedRoot,
    /// Key files, by kind.
    pub files: Vec<(KeyFile, Vec<u8>)>,
    /// Every committed record, in order.
    pub records: Vec<Record>,
}

/// The bundle's file name for a root counter (sorts by counter).
#[must_use]
pub fn file_name(counter: u64) -> String {
    format!("{counter:020}.ovb")
}

fn put_blob(out: &mut Vec<u8>, b: &[u8]) -> Result<(), StoreError> {
    let n = u32::try_from(b.len()).map_err(|_| StoreError::Invalid)?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

impl Bundle {
    /// The bundle's bytes.
    ///
    /// # Errors
    /// [`StoreError::Invalid`] for an oversized part.
    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT.to_be_bytes());
        put_blob(&mut out, &self.root.encode())?;
        out.push(u8::try_from(self.files.len()).map_err(|_| StoreError::Invalid)?);
        for (k, b) in &self.files {
            out.push(k.code());
            put_blob(&mut out, b)?;
        }
        out.extend_from_slice(
            &u64::try_from(self.records.len())
                .map_err(|_| StoreError::Invalid)?
                .to_be_bytes(),
        );
        for r in &self.records {
            put_blob(&mut out, &r.encode())?;
        }
        let h = crypto::hash::sha256(&out);
        out.extend_from_slice(&h);
        Ok(out)
    }

    /// Parse a bundle (untrusted bytes). Checks the form, not the root.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] for anything malformed.
    pub fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let corrupt = || StoreError::Corrupt;
        let body_len = bytes.len().checked_sub(32).ok_or_else(corrupt)?;
        let (body, hash) = bytes.split_at(body_len);
        if !crypto::ct_eq(&crypto::hash::sha256(body), hash) {
            return Err(corrupt());
        }
        let mut r = Cursor { b: body, at: 0 };
        if r.take(MAGIC.len())? != MAGIC || r.take(2)? != FORMAT.to_be_bytes() {
            return Err(corrupt());
        }
        let root = SignedRoot::decode(r.blob()?).map_err(|_| corrupt())?;
        let nfiles = r.u8()?;
        let mut files: Vec<(KeyFile, Vec<u8>)> = Vec::new();
        for _ in 0..nfiles {
            let k = KeyFile::from_code(r.u8()?).ok_or_else(corrupt)?;
            let b = r.blob()?;
            if !FILES.contains(&k) || b.len() > MAX_FILE || files.iter().any(|(x, _)| *x == k) {
                return Err(corrupt());
            }
            files.push((k, b.to_vec()));
        }
        let n = u64::from_be_bytes(r.take(8)?.try_into().map_err(|_| corrupt())?);
        // Each record takes at least its 4-byte length: bound the count
        // by what is left before allocating.
        let left = u64::try_from(body.len().saturating_sub(r.at)).map_err(|_| corrupt())?;
        if n > left / 4 {
            return Err(corrupt());
        }
        let mut records = Vec::with_capacity(usize::try_from(n).map_err(|_| corrupt())?);
        for _ in 0..n {
            records.push(Record::decode(r.blob()?).map_err(|_| corrupt())?);
        }
        if r.at != body.len() {
            return Err(corrupt());
        }
        Ok(Self {
            root,
            files,
            records,
        })
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        let end = self.at.checked_add(n).ok_or(StoreError::Corrupt)?;
        let s = self.b.get(self.at..end).ok_or(StoreError::Corrupt)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, StoreError> {
        self.take(1)?.first().copied().ok_or(StoreError::Corrupt)
    }
    fn blob(&mut self) -> Result<&'a [u8], StoreError> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| StoreError::Corrupt)?);
        self.take(usize::try_from(n).map_err(|_| StoreError::Corrupt)?)
    }
}

/// Make a directory private from the start: mode 0700 at `mkdir` (the
/// store may not chmod: it has no `fattr` promise).
fn private_dir(d: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut b = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(d)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(d)
    }
}

fn spool(dir: &Path) -> Result<PathBuf, StoreError> {
    let d = dir.join(BACKUP_DIR);
    if !d.exists() {
        private_dir(&d)?;
        fsutil::sync_dir(dir)?;
    }
    Ok(d)
}

/// Bundles in the spool, oldest first.
fn bundles(dir: &Path) -> Result<Vec<String>, StoreError> {
    let d = dir.join(BACKUP_DIR);
    if !d.exists() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = std::fs::read_dir(&d)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            n.strip_suffix(".ovb")
                .is_some_and(|c| c.len() == 20 && c.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    names.sort();
    Ok(names)
}

/// Write a bundle of `store`'s committed state to the spool, and keep
/// the newest [`KEEP`]. Returns the root counter it holds.
///
/// # Errors
/// [`StoreError::Conflict`] with a write or catch-up pending, or before
/// the first root; store and I/O errors.
pub fn write(store: &mut Store) -> Result<u64, StoreError> {
    if store.has_pending() || store.catching_up() {
        return Err(StoreError::Conflict);
    }
    let root = Storage::root(store)?.ok_or(StoreError::Conflict)?;
    let mut records = Vec::new();
    for i in 0..root.body.tree_size {
        records.push(Storage::record(store, i)?);
    }
    let mut files = Vec::new();
    for k in FILES {
        if let Some(b) = Storage::read_file(store, k)? {
            files.push((k, b));
        }
    }
    let counter = root.body.counter;
    let bytes = Bundle {
        root,
        files,
        records,
    }
    .encode()?;
    let dir = store.dir().to_path_buf();
    let d = spool(&dir)?;
    fsutil::replace(&d, &file_name(counter), &bytes)?;
    let names = bundles(&dir)?;
    for old in names.iter().take(names.len().saturating_sub(KEEP)) {
        std::fs::remove_file(d.join(old))?;
    }
    fsutil::sync_dir(&d)?;
    Ok(counter)
}

/// `backup verify`: restore the newest bundle into a scratch directory
/// and check it there as a store would at open, then scrub it: the root
/// verifies under this vault's root key, the records' Merkle root is the
/// signed one, and the bundle's public root key is this vault's. Returns
/// the bundle's root counter.
///
/// # Errors
/// [`StoreError::NotFound`] with no bundle; [`StoreError::Corrupt`] for
/// a bundle that fails; I/O errors.
pub fn verify_newest(dir: &Path, root_pk: &DualPublicKey) -> Result<u64, StoreError> {
    let name = bundles(dir)?.pop().ok_or(StoreError::NotFound)?;
    let bytes = std::fs::read(dir.join(BACKUP_DIR).join(&name))?;
    let b = Bundle::decode(&bytes)?;
    if name != file_name(b.root.body.counter) {
        return Err(StoreError::Corrupt);
    }
    // Its public root key must be the one on disk here.
    let here = fsutil::read_opt(&dir.join(KeyFile::RootPub.file_name()))?;
    let theirs = b
        .files
        .iter()
        .find(|(k, _)| *k == KeyFile::RootPub)
        .map(|(_, v)| v);
    if here.as_ref() != theirs {
        return Err(StoreError::Corrupt);
    }
    let r: [u8; 8] = crypto::rng::array();
    let scratch = dir
        .join(BACKUP_DIR)
        .join(format!(".verify-{}", u64::from_be_bytes(r)));
    private_dir(&scratch)?;
    let res = (|| {
        restore_into(&scratch, &b)?;
        let s = Store::open(&scratch, root_pk)?;
        if s.root() != Some(&b.root) {
            return Err(StoreError::Corrupt);
        }
        s.scrub()?;
        Ok(b.root.body.counter)
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

/// Write a bundle's database (log and root) and key files into `dir`.
///
/// # Errors
/// I/O errors.
pub fn restore_into(dir: &Path, b: &Bundle) -> Result<(), StoreError> {
    let refs: Vec<&Record> = b.records.iter().collect();
    log::rewrite(dir, 0, &refs)?;
    fsutil::replace(dir, crate::store::ROOT_FILE, &b.root.encode())?;
    for (k, v) in &b.files {
        fsutil::replace(dir, k.file_name(), v)?;
    }
    fsutil::sync_dir(dir)
}

#[cfg(test)]
mod tests;
