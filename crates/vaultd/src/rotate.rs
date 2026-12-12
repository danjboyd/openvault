//! Master key rotation (`vaultd rotate-master`, DECISIONS N65; spec §
//! Commands, "rotate-master: quorum"; runbooks/compromise.md).
//!
//! An offline console ceremony, like `recover`: the vault is stopped (the
//! `serve.lock` the parent holds says so), and k shareholders type their
//! shares. The shares rebuild RK, which opens the old MK and the key
//! bundle; a new MK is made and both are sealed under RK again (the
//! shares, the signing keys, the CA and the admin-seal key don't change,
//! so admins, agents and `keeper.pub` are unaffected). Every value record,
//! old versions included, is opened under the old MK and sealed afresh
//! under the new one, with a new DEK, by the keeper's own record path
//! (no new crypto); tombstones are kept as they are. The new log is
//! signed under a root one counter on, and the root and a `rotate-master`
//! event go into the audit log, signed.
//!
//! Crash safety: every file that changes (`mk.blob`, `keys.blob`, the
//! log, the root, the audit log) is first written beside itself as
//! `NAME.rotate`; then the `rotate` marker is written, which is the
//! commit point; then the files are renamed into place and the marker
//! removed. [`finish`], run by [`crate::store::Store::open`], completes a
//! rotation cut short after the marker and discards one cut short before.
//!
//! An HSM vault (`keys.hsm`) is refused: moving the MK into a new device
//! waits on one. A vault whose MK was of the HSM kind without `keys.hsm`
//! (recovered without its HSM, N62) comes out in software, format 1.

use crate::audit::file::{AUDIT_DIR, LOG_FILE as AUDIT_LOG};
use crate::keeper::{KeeperError, Sealed};
use crate::ledger::Ledger;
use crate::root::RootBody;
use crate::service::{KEYS_BLOB, KEYS_HSM, MK_BLOB, ROOT_PUB, ServiceError};
use crate::store::record::Record;
use crate::store::{ROOT_FILE, Store, StoreError, fsutil, log};
use crypto::record::RecordAad;
use crypto::sign::DualPublicKey;
use std::path::{Path, PathBuf};

/// The commit marker.
pub const ROTATE_MARKER: &str = "rotate";
/// The audit `op` the ceremony logs after the new root.
pub const OP_ROTATE: &str = "rotate-master";
const SUFFIX: &str = ".rotate";

/// The files a rotation replaces, relative to the data directory.
fn staged(dir: &Path) -> [PathBuf; 5] {
    [
        dir.join(MK_BLOB),
        dir.join(KEYS_BLOB),
        dir.join(log::LOG_FILE),
        dir.join(ROOT_FILE),
        dir.join(AUDIT_DIR).join(AUDIT_LOG),
    ]
}

fn staged_name(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(SUFFIX);
    PathBuf::from(s)
}

/// Complete a rotation cut short after its marker (rename the staged
/// files into place), or discard one cut short before it. No staged
/// files and no marker: nothing to do.
///
/// # Errors
/// I/O errors; the store then refuses to open.
pub fn finish(dir: &Path) -> core::result::Result<(), StoreError> {
    let marker = dir.join(ROTATE_MARKER);
    let committed = marker.exists();
    let mut touched = false;
    for f in staged(dir) {
        let s = staged_name(&f);
        if !s.exists() {
            continue;
        }
        touched = true;
        if committed {
            std::fs::rename(&s, &f)?;
        } else {
            std::fs::remove_file(&s)?;
        }
        if let Some(parent) = f.parent() {
            fsutil::sync_dir(parent)?;
        }
    }
    if committed {
        // The snapshot and any catch-up were the old log's.
        for f in [
            crate::store::snapshot::SNAPSHOT_FILE,
            crate::store::CATCHUP_FILE,
        ] {
            match std::fs::remove_file(dir.join(f)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        std::fs::remove_file(&marker)?;
        touched = true;
    }
    if touched {
        fsutil::sync_dir(dir)?;
    }
    Ok(())
}

/// What a rotation did.
#[derive(Debug)]
pub struct Rotated {
    /// Value records sealed again under the new MK.
    pub values: u64,
    /// Records kept as they were (tombstones).
    pub tombstones: u64,
    /// The new root's counter.
    pub root_counter: u64,
    /// The fresh backup bundle's counter, if one was written.
    pub backup: Option<u64>,
}

type Result<T> = core::result::Result<T, ServiceError>;

fn corrupt() -> ServiceError {
    ServiceError::Store(StoreError::Corrupt)
}

/// Rotate the master key of the (stopped) vault in `dir` with the shares
/// `sealed` holds (at the threshold). See the module documentation.
///
/// # Errors
/// [`ServiceError::Policy`] for an HSM vault; [`KeeperError::WrongKey`]
/// (as [`ServiceError::Keeper`]) if the shares aren't this vault's;
/// `Corrupt` if the database or the audit log doesn't check out; I/O.
pub fn rotate_master(dir: &Path, sealed: &mut Sealed, now: u64) -> Result<Rotated> {
    if dir.join(KEYS_HSM).exists() {
        return Err(ServiceError::Policy);
    }
    let pk = fsutil::read_opt(&dir.join(ROOT_PUB))?.ok_or(ServiceError::NotInitialised)?;
    let root_pk = DualPublicKey::decode(&pk).map_err(|_| corrupt())?;
    let mut store = Store::open(dir, &root_pk)?;
    let root = store.root().cloned().ok_or(ServiceError::NotInitialised)?;
    // The records must be the ones the root covers, by the version rules.
    Ledger::rebuild(&mut store, &root_pk)?;
    let mk = fsutil::read_opt(&dir.join(MK_BLOB))?.ok_or(ServiceError::NotInitialised)?;
    let keys = fsutil::read_opt(&dir.join(KEYS_BLOB))?.ok_or(ServiceError::NotInitialised)?;
    let rotation = sealed.rotate(&mk, &keys)?;
    if rotation.old.root_public() != &root_pk {
        return Err(KeeperError::WrongKey.into());
    }
    // The audit log must end at this root, so the new one follows it.
    // (A vault never served has no log yet.)
    let alog = fsutil::read_opt(&dir.join(AUDIT_DIR).join(AUDIT_LOG))?;
    if let Some(bytes) = &alog {
        let (rep, torn) = crate::audit::verify_file(bytes, rotation.old.audit_public(), &root_pk)
            .map_err(|_| corrupt())?;
        if torn || rep.last_root.is_some_and(|c| c != root.body.counter) {
            return Err(corrupt());
        }
    }

    // Every record, sealed again under the new MK and checked.
    let mut out = Vec::new();
    let (mut values, mut tombstones) = (0u64, 0u64);
    for i in 0..root.body.tree_size {
        let r = store.record(i)?;
        let Some(old_sealed) = r.sealed() else {
            tombstones = tombstones.saturating_add(1);
            out.push(r);
            continue;
        };
        let value = rotation.old.open_record(&r.aad(), &old_sealed)?;
        let aad = RecordAad {
            format_version: rotation.new.record_format(),
            name: r.name().as_str(),
            version: r.version(),
            policy_hash: r.policy_hash(),
        };
        let s = rotation.new.seal_record(&aad, value.as_slice())?;
        let n = Record::value(r.name(), r.version(), *r.policy_hash(), r.created_at(), &s)?;
        let back = rotation
            .new
            .open_record(&n.aad(), &n.sealed().ok_or_else(corrupt)?)?;
        if !crypto::ct_eq(back.as_slice(), value.as_slice()) {
            return Err(corrupt());
        }
        values = values.saturating_add(1);
        out.push(n);
    }
    let mut f = crate::store::merkle::Frontier::new();
    for r in &out {
        f.push_record(&r.encode())?;
    }
    let counter = root.body.counter.checked_add(1).ok_or_else(corrupt)?;
    let new_root = rotation.new.sign_root(RootBody {
        tree_size: f.size(),
        merkle_root: f.root(),
        counter,
        timestamp: now,
    })?;
    drop(store);

    // Stage everything, then commit with the marker.
    let refs: Vec<&Record> = out.iter().collect();
    let (log_bytes, _) = log::encode(0, &refs)?;
    let audit_bytes = audit_with(dir, alog.as_deref(), &rotation.new, &new_root, now)?;
    let [mk_p, keys_p, log_p, root_p, audit_p] = staged(dir);
    for (p, bytes) in [
        (&mk_p, rotation.mk_blob.as_slice()),
        (&keys_p, rotation.keys_blob.as_slice()),
        (&log_p, log_bytes.as_slice()),
        (&root_p, new_root.encode().as_slice()),
        (&audit_p, audit_bytes.as_slice()),
    ] {
        let s = staged_name(p);
        let (parent, name) = (
            s.parent().ok_or_else(corrupt)?,
            s.file_name().and_then(|n| n.to_str()).ok_or_else(corrupt)?,
        );
        fsutil::replace(parent, name, bytes)?;
    }
    crate::failpoint("rotate.before_marker");
    fsutil::replace(dir, ROTATE_MARKER, b"1")?;
    crate::failpoint("rotate.after_marker");
    finish(dir)?;

    // Open it as the vault will, and write a backup under the new MK.
    let mut store = Store::open(dir, &root_pk)?;
    Ledger::rebuild(&mut store, &root_pk)?;
    let backup = crate::backup::write(&mut store).ok();
    Ok(Rotated {
        values,
        tombstones,
        root_counter: counter,
        backup,
    })
}

/// The audit log's bytes with the new root and the rotation appended,
/// signed: built in a scratch directory beside the data directory's log.
fn audit_with(
    dir: &Path,
    log: Option<&[u8]>,
    keeper: &crate::keeper::Unsealed,
    root: &crate::root::SignedRoot,
    now: u64,
) -> Result<Vec<u8>> {
    let r: [u8; 8] = crypto::rng::array();
    let scratch = dir.join(format!(".rotate-audit-{}", u64::from_be_bytes(r)));
    let res = (|| {
        let adir = scratch.join(AUDIT_DIR);
        std::fs::create_dir_all(&adir).map_err(StoreError::from)?;
        if let Some(bytes) = log {
            fsutil::replace(&adir, AUDIT_LOG, bytes)?;
        }
        crate::recover::append_root_and_event(
            &scratch,
            keeper,
            root,
            OP_ROTATE,
            format!("root:{}", root.body.counter),
            now,
        )?;
        Ok(std::fs::read(adir.join(AUDIT_LOG)).map_err(StoreError::from)?)
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

#[cfg(test)]
mod tests;
