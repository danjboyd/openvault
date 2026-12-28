//! Recovery onto new hardware (`vaultd recover`, DECISIONS N62; Dan's
//! yes to ask 11901, item 1).
//!
//! A backup bundle holds the database, the master key and the signing
//! keys, sealed under the share-derived root key, but nothing tied to
//! the machine it came from (backup.rs). Recovery is a console ceremony
//! like `init`: the shareholders type k shares, which open the bundle's
//! sealed keys and prove it is their vault. The new data directory gets
//! the bundle's database under a fresh root, and new machine keys: a TLS
//! certificate from the vault's own CA, a new unseal key (so a new
//! `keeper.pub` for admins), and new logger and node certificates. Agents
//! and admins keep their certificates, because the CA doesn't change.
//!
//! The audit chain continues if the operator brings a copy of the
//! collector's log (`-A`): it is checked offline under the recovered
//! audit and root keys, installed as the new box's log, and the new root
//! takes the counter after the newest root in it, so the chain verifies
//! end to end and the collector, a rollback witness, sees a newer root.
//! The ceremony then appends the root and a `recover` event, signed.
//! Without a copy the new box starts a fresh log; a collector that still
//! holds the old chain then refuses it, and the vault won't unseal past
//! it (witness.rs), so the operator either brings the copy or starts the
//! collector afresh too.
//!
//! An HSM vault comes back without `keys.hsm`: the shares unseal it, the
//! records stay readable in software, and moving it onto a new HSM is
//! master key rotation (docs/m9-plan.md).

use crate::adminseal::{KEEPER_PUB, KeeperPub, UNSEAL_KEY};
use crate::audit::file::{AUDIT_DIR, AuditFile, LOG_FILE};
use crate::audit::{Decision, Entry, OP_ROOT, Stored, entry_hash, root_detail};
use crate::backup::Bundle;
use crate::keeper::{KeeperError, Sealed};
use crate::ledger::Ledger;
use crate::root::RootBody;
use crate::service::{
    CA_CERT, KEYS_BLOB, KEYS_HSM, MK_BLOB, ROOT_PUB, ServiceError, TLS_CERT, TLS_KEY, Vault,
};
use crate::storage::KeyFile;
use crate::store::record::Record;
use crate::store::{ROOT_FILE, Store, StoreError, fsutil, log};
use crypto::e2e::AgentKemSecret;
use crypto::sign::DualPublicKey;
use std::path::Path;

/// The audit `op` the ceremony logs after the recovered root.
pub const OP_RECOVER: &str = "recover";

/// What a recovery did, for the operator.
#[derive(Debug)]
pub struct Recovered {
    /// The running vault, to issue the remaining certificates with.
    pub vault: Vault,
    /// The bundle's root counter.
    pub from_counter: u64,
    /// The new root's counter.
    pub root_counter: u64,
    /// Entries carried over from the collector's log (0 without `-A`).
    pub audit_entries: u64,
}

type Result<T> = core::result::Result<T, ServiceError>;

fn corrupt() -> ServiceError {
    ServiceError::Store(StoreError::Corrupt)
}

fn io(e: std::io::Error) -> ServiceError {
    ServiceError::Store(StoreError::from(e))
}

/// Check a bundle on its own, before anyone types a share: it parses,
/// its root is signed by the root key it carries, and its records make
/// that root's tree. (Whether the shares open it, and whether it is
/// *this* vault's, needs the shares: [`recover`].)
///
/// # Errors
/// `Corrupt` for a damaged or cut-short bundle.
pub fn check_bundle(bundle: &[u8]) -> Result<()> {
    let b = Bundle::decode(bundle)?;
    let root_pk = b
        .files
        .iter()
        .find(|(x, _)| *x == KeyFile::RootPub)
        .and_then(|(_, v)| DualPublicKey::decode(v).ok())
        .ok_or_else(corrupt)?;
    b.root.verify(&root_pk).map_err(|_| corrupt())?;
    crate::backup::tree_matches(&b.records, &b.root)?;
    Ok(())
}

/// Recover `bundle` into `dir` (new, or empty of vault files) with the
/// shares `sealed` holds (at the threshold). `audit_log` is a copy of the
/// collector's log file, if there is one. Issues the TLS certificate for
/// `server_names`; the caller issues the logger, node and other
/// certificates from the returned vault, as `init` does.
///
/// # Errors
/// [`ServiceError::AlreadyInitialised`] if `dir` holds a vault;
/// [`KeeperError::WrongKey`] (as [`ServiceError::Keeper`]) if the shares
/// don't open the bundle or its keys aren't its root's; `Corrupt` for a
/// damaged bundle, or an audit log that doesn't verify or is older than
/// the bundle; [`ServiceError::Pki`] for bad server names.
pub fn recover(
    dir: &Path,
    bundle: &[u8],
    audit_log: Option<&[u8]>,
    sealed: &mut Sealed,
    now: u64,
    server_names: &[String],
) -> Result<Recovered> {
    refuse_used(dir)?;
    let b = Bundle::decode(bundle)?;
    let file = |k: KeyFile| {
        b.files
            .iter()
            .find(|(x, _)| *x == k)
            .map(|(_, v)| v.as_slice())
            .ok_or_else(corrupt)
    };
    let root_pk = DualPublicKey::decode(file(KeyFile::RootPub)?).map_err(|_| corrupt())?;
    b.root.verify(&root_pk).map_err(|_| corrupt())?;
    crate::backup::tree_matches(&b.records, &b.root)?;
    file(KeyFile::CaCert)?;
    let keeper = sealed.unseal(file(KeyFile::MkBlob)?, file(KeyFile::KeysBlob)?)?;
    // The shares opened the sealed keys; they must be the keys of the
    // root the records are under.
    if keeper.root_public() != &root_pk {
        return Err(KeeperError::WrongKey.into());
    }
    let from = b.root.body.counter;

    // The collector's chain, checked offline before anything is written.
    let (counter, carried) = match audit_log {
        None => (from.checked_add(1).ok_or_else(corrupt)?, 0),
        Some(bytes) => {
            let (rep, _torn) = crate::audit::verify_file(bytes, keeper.audit_public(), &root_pk)
                .map_err(|_| corrupt())?;
            // The collector sees every root the vault signs: a copy whose
            // newest root is older than the bundle is a stale copy.
            let last = rep.last_root.ok_or_else(corrupt)?;
            if last < from {
                return Err(corrupt());
            }
            (last.checked_add(1).ok_or_else(corrupt)?, rep.entries)
        }
    };
    let root = keeper.sign_root(RootBody {
        tree_size: b.root.body.tree_size,
        merkle_root: b.root.body.merkle_root,
        counter,
        timestamp: now,
    })?;

    std::fs::create_dir_all(dir).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
    }
    let refs: Vec<&Record> = b.records.iter().collect();
    log::rewrite(dir, 0, &refs)?;
    for (k, v) in &b.files {
        fsutil::replace(dir, k.file_name(), v)?;
    }
    fsutil::replace(dir, ROOT_FILE, &root.encode())?;
    // New machine keys: the unseal key (admins pin the new keeper.pub).
    let unseal = AgentKemSecret::generate()?;
    fsutil::replace(dir, UNSEAL_KEY, unseal.expose_seed())?;
    let pinned = KeeperPub {
        unseal: unseal.public_key()?,
        admin: keeper.admin_seal_public()?,
        root: root_pk.clone(),
    };
    fsutil::replace(dir, KEEPER_PUB, &pinned.encode())?;
    fsutil::replace(
        dir,
        crate::audit::AUDIT_PUB,
        &keeper.audit_public().encode(),
    )?;

    // The audit log: the collector's chain, then the new root and the
    // recovery, signed (counters stay one apart for the verifier).
    if let Some(bytes) = audit_log {
        let adir = dir.join(AUDIT_DIR);
        crate::audit::file::create_private_dir(&adir).map_err(io)?;
        fsutil::replace(&adir, LOG_FILE, bytes)?;
        fsutil::sync_dir(dir)?;
    }
    append_root_and_event(
        dir,
        &keeper,
        &root,
        OP_RECOVER,
        format!("backup:{from}"),
        now,
    )?;

    let mut store = Store::open(dir, &root_pk)?;
    let ledger = Ledger::rebuild(&mut store, &root_pk)?;
    let mut vault = Vault::new(store, keeper, ledger);
    let tls = vault.issue_collector(server_names, now)?;
    fsutil::replace(dir, TLS_KEY, &tls.key_pkcs8)?;
    fsutil::replace(dir, TLS_CERT, &tls.cert_der)?;
    Ok(Recovered {
        vault,
        from_counter: from,
        root_counter: counter,
        audit_entries: carried,
    })
}

/// Refuse a directory that already holds a vault (or part of one).
fn refuse_used(dir: &Path) -> Result<()> {
    for f in [
        MK_BLOB,
        KEYS_BLOB,
        KEYS_HSM,
        ROOT_PUB,
        CA_CERT,
        TLS_KEY,
        UNSEAL_KEY,
        KEEPER_PUB,
        crate::audit::AUDIT_PUB,
        ROOT_FILE,
        AUDIT_DIR,
    ] {
        if dir.join(f).exists() {
            return Err(ServiceError::AlreadyInitialised);
        }
    }
    Ok(())
}

/// Append `root` and an `op` event naming `name` to the audit log in
/// `dir`, signed (counters stay one apart for the verifier). Used by the
/// offline ceremonies, `recover` and `rotate-master`.
pub(crate) fn append_root_and_event(
    dir: &Path,
    keeper: &crate::keeper::Unsealed,
    root: &crate::root::SignedRoot,
    op: &str,
    name: String,
    now: u64,
) -> Result<()> {
    let mut alog = AuditFile::open(dir).map_err(|_| corrupt())?;
    let (detail, version) = root_detail(root);
    for (op, name, version, detail) in [
        (OP_ROOT, None, Some(version), detail),
        (op, Some(name), None, Vec::new()),
    ] {
        let head = alog.head();
        let e = Entry {
            seq: head.next_seq,
            prev: head.prev,
            time: now,
            request: [0; 16],
            who: crate::audit::recorder::VAULTD.to_owned(),
            op: op.to_owned(),
            name,
            version,
            decision: Decision::Info,
            detail,
        };
        let bytes = e.encode().map_err(|_| corrupt())?;
        let sig = keeper.sign_audit(&entry_hash(&bytes))?;
        alog.append(&Stored {
            entry: bytes,
            sig: Some(sig),
        })
        .map_err(|_| corrupt())?;
    }
    drop(alog);
    Ok(())
}

#[cfg(test)]
mod tests;
