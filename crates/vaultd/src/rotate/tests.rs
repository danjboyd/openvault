use super::*;
use crate::audit::file::AuditFile;
use crate::audit::{Decision, Entry, Head, OP_ROOT, Stored, entry_hash, root_detail, verify_file};
use crate::service::{SealedVault, Vault, initialise};
use memlock::LockedBuf;
use proto::name::SecretName;

const NOW: u64 = 1_800_000_000;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(tag: &str) -> Dir {
    let r: [u8; 8] = crypto::rng::array();
    Dir(std::env::temp_dir().join(format!("ov-rotate-{tag}-{}", u64::from_be_bytes(r))))
}

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

/// A vault with two versions of one secret, another secret, and a
/// deleted one; its audit log holds every root, as the logger writes it.
fn source(tag: &str) -> (Dir, Vec<LockedBuf>) {
    let d = dir(tag);
    let (shares, mut v) = initialise(&d.0, 2, 3, NOW, &["vault.example.org".into()]).unwrap();
    let mut roots = vec![v.root().unwrap().unwrap()];
    v.put(&n("db/password"), b"one", [0; 32], NOW).unwrap();
    v.put(&n("db/password"), b"two", [0; 32], NOW).unwrap();
    v.put(&n("api/token"), b"t0ken", [0; 32], NOW).unwrap();
    v.put(&n("old/gone"), b"bye", [0; 32], NOW).unwrap();
    v.delete(&n("old/gone"), NOW).unwrap();
    roots.extend(v.take_new_roots());
    write_log(&v, &roots, &d.0);
    (d, shares)
}

fn write_log(v: &Vault, roots: &[crate::root::SignedRoot], at: &Path) {
    let mut f = AuditFile::open(at).unwrap();
    for r in roots {
        let Head { next_seq, prev } = f.head();
        let (detail, version) = root_detail(r);
        let e = Entry {
            seq: next_seq,
            prev,
            time: NOW,
            request: [0; 16],
            who: "vaultd".into(),
            op: OP_ROOT.into(),
            name: None,
            version: Some(version),
            decision: Decision::Info,
            detail,
        }
        .encode()
        .unwrap();
        let sig = v.sign_audit(&entry_hash(&e)).unwrap();
        f.append(&Stored {
            entry: e,
            sig: Some(sig),
        })
        .unwrap();
    }
}

fn sealed_with(shares: &[LockedBuf]) -> Sealed {
    let mut s = Sealed::new();
    for sh in shares {
        s.submit(sh.as_slice()).unwrap();
    }
    s
}

fn read(d: &Path, f: &str) -> Vec<u8> {
    std::fs::read(d.join(f)).unwrap()
}

fn unseal(d: &Path, shares: &[LockedBuf]) -> Vault {
    let mut sv = SealedVault::open(d).unwrap();
    for sh in shares {
        sv.submit(sh.as_slice()).unwrap();
    }
    sv.unseal().map_err(|b| b.1).unwrap()
}

fn value(v: &mut Vault, name: &str, version: Option<u64>) -> Vec<u8> {
    v.get(&n(name), version).unwrap().value.as_slice().to_vec()
}

#[test]
fn every_version_reads_back_under_the_new_master_key() {
    let (d, shares) = source("ok");
    let d = &d.0;
    let before: Vec<Vec<u8>> = [MK_BLOB, KEYS_BLOB, log::LOG_FILE, ROOT_PUB, "keeper.pub"]
        .iter()
        .map(|f| read(d, f))
        .collect();
    let old_counter = Store::open(d, &DualPublicKey::decode(&read(d, ROOT_PUB)).unwrap())
        .unwrap()
        .root()
        .unwrap()
        .body
        .counter;

    let r = rotate_master(d, &mut sealed_with(&shares[1..]), NOW + 60).unwrap();
    assert_eq!((r.values, r.tombstones), (4, 1));
    assert_eq!(r.root_counter, old_counter + 1);
    assert_eq!(r.backup, Some(old_counter + 1), "a backup under the new MK");

    // The MK and its sealed copies changed; the record ciphertext too (new
    // DEKs). The root key and what admins pin did not.
    for (i, f) in [MK_BLOB, KEYS_BLOB, log::LOG_FILE].iter().enumerate() {
        assert_ne!(read(d, f), before[i], "{f}");
    }
    assert_eq!(read(d, ROOT_PUB), before[3]);
    assert_eq!(read(d, "keeper.pub"), before[4]);
    assert!(!d.join(ROTATE_MARKER).exists());

    // The same shares unseal it; every version reads as before.
    let mut v = unseal(d, &shares[..2]);
    assert_eq!(value(&mut v, "db/password", None), b"two");
    assert_eq!(value(&mut v, "db/password", Some(1)), b"one");
    assert_eq!(value(&mut v, "api/token", None), b"t0ken");
    assert_eq!(value(&mut v, "old/gone", Some(1)), b"bye");
    assert!(matches!(
        v.get(&n("old/gone"), None),
        Err(ServiceError::NotFound)
    ));
    v.scrub(NOW + 120).unwrap();
    v.put(&n("after"), b"ok", [0; 32], NOW + 120).unwrap();

    // The audit chain verifies: the old roots, then the new one, one on.
    let (rep, torn) =
        verify_file(&read(d, "audit/log"), v.audit_public(), v.root_public()).unwrap();
    assert!(!torn);
    assert_eq!(rep.last_root, Some(old_counter + 1));
}

#[test]
fn wrong_shares_or_an_hsm_vault_change_nothing() {
    let (d, shares) = source("refused");
    let (_o, other) = source("other");
    let d = &d.0;
    let mk = read(d, MK_BLOB);
    let log_before = read(d, log::LOG_FILE);
    assert!(matches!(
        rotate_master(d, &mut sealed_with(&other[..2]), NOW),
        Err(ServiceError::Keeper(KeeperError::WrongKey))
    ));
    assert_eq!(read(d, MK_BLOB), mk);
    assert_eq!(read(d, log::LOG_FILE), log_before);
    for f in staged(d) {
        assert!(!staged_name(&f).exists());
    }

    std::fs::write(d.join(KEYS_HSM), b"x").unwrap();
    assert!(matches!(
        rotate_master(d, &mut sealed_with(&shares[..2]), NOW),
        Err(ServiceError::Policy)
    ));
    std::fs::remove_file(d.join(KEYS_HSM)).unwrap();
    // Still the old vault, and the shares still open it.
    let mut v = unseal(d, &shares[..2]);
    assert_eq!(value(&mut v, "api/token", None), b"t0ken");
}

#[test]
fn an_audit_log_behind_the_database_is_refused() {
    let (d, shares) = source("behind");
    let d = &d.0;
    // Cut the log back to its first root.
    let v = unseal(d, &shares[..2]);
    let genesis = {
        let bytes = read(d, "audit/log");
        let mut first = None;
        crate::audit::file::parse_log(&bytes, |_, s| {
            if first.is_none() {
                first = Some(Entry::decode(&s.entry).unwrap());
            }
            Ok(())
        })
        .unwrap();
        crate::root::SignedRoot::decode(&first.unwrap().detail).unwrap()
    };
    std::fs::remove_dir_all(d.join(AUDIT_DIR)).unwrap();
    write_log(&v, &[genesis], d);
    drop(v);
    assert!(matches!(
        rotate_master(d, &mut sealed_with(&shares[..2]), NOW),
        Err(ServiceError::Store(StoreError::Corrupt))
    ));
}

#[test]
fn finish_completes_after_the_marker_and_discards_before() {
    let d = dir("finish");
    let d = &d.0;
    std::fs::create_dir_all(d.join(AUDIT_DIR)).unwrap();
    std::fs::write(d.join(MK_BLOB), b"old").unwrap();
    std::fs::write(d.join("mk.blob.rotate"), b"new").unwrap();
    // Before the marker: discarded.
    finish(d).unwrap();
    assert_eq!(read(d, MK_BLOB), b"old");
    assert!(!d.join("mk.blob.rotate").exists());
    // After it: completed, the snapshot dropped, the marker removed.
    std::fs::write(d.join("mk.blob.rotate"), b"new").unwrap();
    std::fs::write(d.join("audit/log.rotate"), b"alog").unwrap();
    std::fs::write(d.join(crate::store::snapshot::SNAPSHOT_FILE), b"s").unwrap();
    std::fs::write(d.join(ROTATE_MARKER), b"1").unwrap();
    finish(d).unwrap();
    assert_eq!(read(d, MK_BLOB), b"new");
    assert_eq!(read(d, "audit/log"), b"alog");
    assert!(!d.join(ROTATE_MARKER).exists());
    assert!(!d.join(crate::store::snapshot::SNAPSHOT_FILE).exists());
    finish(d).unwrap();
}

const CHILD_DIR: &str = "OPENVAULT_ROTATE_DIR";

/// Runs only as the crashing child of `a_crash_leaves_the_old_or_the_new`.
#[test]
#[ignore = "run by a_crash_leaves_the_old_or_the_new as a child process"]
fn rotate_child() {
    let Ok(d) = std::env::var(CHILD_DIR) else {
        return;
    };
    let d = Path::new(&d);
    let shares = std::fs::read(d.join("shares")).unwrap();
    let mut s = Sealed::new();
    for sh in shares.chunks(crypto::shamir::SHARE_LEN).take(2) {
        s.submit(sh).unwrap();
    }
    let _ = rotate_master(&d.join("data"), &mut s, NOW);
}

/// Abort at the commit point's either side: the vault opens whole, as
/// the old one before the marker and the new one after, and every value
/// reads back with the same shares.
#[test]
fn a_crash_leaves_the_old_or_the_new() {
    for (point, rotated) in [
        ("rotate.before_marker", false),
        ("rotate.after_marker", true),
    ] {
        let (src, shares) = source("crash");
        let top = dir("crash-top");
        std::fs::create_dir_all(&top.0).unwrap();
        std::fs::rename(&src.0, top.0.join("data")).unwrap();
        let mut all = Vec::new();
        for sh in &shares {
            all.extend_from_slice(sh.as_slice());
        }
        std::fs::write(top.0.join("shares"), &all).unwrap();
        let data = top.0.join("data");
        let mk = read(&data, MK_BLOB);
        let st = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "rotate::tests::rotate_child",
                "--nocapture",
            ])
            .env(CHILD_DIR, &top.0)
            .env("OPENVAULT_FAILPOINT", point)
            .output()
            .unwrap();
        assert!(
            !st.status.success(),
            "{point}: the child should have aborted"
        );
        let mut v = unseal(&data, &shares[..2]);
        assert_eq!(read(&data, MK_BLOB) != mk, rotated, "{point}");
        for f in staged(&data) {
            assert!(!staged_name(&f).exists(), "{point}: {} left", f.display());
        }
        assert!(!data.join(ROTATE_MARKER).exists());
        assert_eq!(value(&mut v, "db/password", Some(1)), b"one", "{point}");
        assert_eq!(value(&mut v, "api/token", None), b"t0ken", "{point}");
        v.scrub(NOW).unwrap();
    }
}
