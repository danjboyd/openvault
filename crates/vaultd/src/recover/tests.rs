use super::*;
use crate::audit::{Head, verify_file};
use crate::service::{SealedVault, initialise};
use memlock::LockedBuf;
use proto::name::SecretName;
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(tag: &str) -> Dir {
    let r: [u8; 8] = crypto::rng::array();
    Dir(std::env::temp_dir().join(format!("ov-recover-{tag}-{}", u64::from_be_bytes(r))))
}

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

fn names() -> Vec<String> {
    vec!["vault.example.org".into()]
}

/// The collector's copy of `roots` (every root, in order), as the logger
/// writes them, signed by the audit key.
fn collector_log(v: &Vault, roots: &[crate::root::SignedRoot], at: &Path) -> Vec<u8> {
    std::fs::create_dir_all(at).unwrap();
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
    drop(f);
    std::fs::read(at.join(AUDIT_DIR).join(LOG_FILE)).unwrap()
}

/// What [`source`] made.
struct Source {
    dir: Dir,
    shares: Vec<LockedBuf>,
    bundle: Vec<u8>,
    vault: Vault,
    /// Every root it signed, in order.
    roots: Vec<crate::root::SignedRoot>,
}

/// A vault with two secrets, backed up, then one more write after the
/// backup.
fn source() -> Source {
    let d = dir("src");
    let (shares, mut v) = initialise(&d.0, 2, 3, NOW, &names()).unwrap();
    let mut roots = vec![v.root().unwrap().unwrap()];
    v.put(&n("db/password"), b"hunter2", [0; 32], NOW).unwrap();
    v.put(&n("api/token"), b"t0ken", [0; 32], NOW).unwrap();
    let c = v.backup_now(NOW).unwrap();
    // Written after the backup: lost in a recovery, as in a restore.
    v.put(&n("late/one"), b"late", [0; 32], NOW).unwrap();
    roots.extend(v.take_new_roots());
    let bundle = std::fs::read(
        d.0.join(crate::backup::BACKUP_DIR)
            .join(crate::backup::file_name(c)),
    )
    .unwrap();
    Source {
        dir: d,
        shares,
        bundle,
        vault: v,
        roots,
    }
}

fn sealed_with(shares: &[LockedBuf]) -> Sealed {
    let mut s = Sealed::new();
    for sh in shares {
        s.submit(sh.as_slice()).unwrap();
    }
    s
}

fn value(v: &mut Vault, name: &str) -> Vec<u8> {
    v.get(&n(name), None).unwrap().value.as_slice().to_vec()
}

#[test]
fn recovers_with_the_collectors_chain_and_unseals_by_shares() {
    let src = source();
    let (shares, bundle) = (&src.shares, &src.bundle);
    let cdir = dir("collector");
    let log = collector_log(&src.vault, &src.roots, &cdir.0);
    let last = src.roots.last().unwrap().body.counter;
    let from = Bundle::decode(bundle).unwrap().root.body.counter;
    assert!(last > from, "a write came after the backup");

    let dst = dir("dst");
    let mut s = sealed_with(&shares[1..]);
    let mut r = recover(&dst.0, bundle, Some(&log), &mut s, NOW + 60, &names()).unwrap();
    assert_eq!(r.from_counter, from);
    assert_eq!(
        r.root_counter,
        last + 1,
        "after the collector's newest root"
    );
    assert_eq!(value(&mut r.vault, "db/password"), b"hunter2");
    assert_eq!(value(&mut r.vault, "api/token"), b"t0ken");
    assert!(matches!(
        r.vault.get(&n("late/one"), None),
        Err(ServiceError::NotFound)
    ));

    // The chain verifies end to end under the vault's public keys: the
    // collector's entries, then the new root and the recovery.
    let audit_pk = r.vault.audit_public().clone();
    let root_pk = r.vault.root_public().clone();
    let bytes = std::fs::read(dst.0.join(AUDIT_DIR).join(LOG_FILE)).unwrap();
    let (rep, torn) = verify_file(&bytes, &audit_pk, &root_pk).unwrap();
    assert!(!torn);
    assert_eq!(rep.entries, r.audit_entries + 2);
    assert_eq!(rep.last_root, Some(last + 1));
    assert_eq!(rep.unanchored, 0);

    // New machine keys; the same CA, root, audit and admin-seal keys.
    for f in [
        CA_CERT,
        ROOT_PUB,
        MK_BLOB,
        KEYS_BLOB,
        crate::audit::AUDIT_PUB,
    ] {
        assert_eq!(
            std::fs::read(dst.0.join(f)).unwrap(),
            std::fs::read(src.dir.0.join(f)).unwrap(),
            "{f}"
        );
    }
    for f in [UNSEAL_KEY, KEEPER_PUB, TLS_KEY, TLS_CERT] {
        assert_ne!(
            std::fs::read(dst.0.join(f)).unwrap(),
            std::fs::read(src.dir.0.join(f)).unwrap(),
            "{f}"
        );
    }
    let old = KeeperPub::decode(&std::fs::read(src.dir.0.join(KEEPER_PUB)).unwrap()).unwrap();
    let new = KeeperPub::decode(&std::fs::read(dst.0.join(KEEPER_PUB)).unwrap()).unwrap();
    assert_eq!(old.root, new.root);
    assert_eq!(old.admin, new.admin);
    assert_ne!(old.unseal, new.unseal);
    assert!(!dst.0.join(KEYS_HSM).exists());

    // It opens and unseals as any vault does, and takes writes.
    drop(r);
    let mut sv = SealedVault::open(&dst.0).unwrap();
    for sh in &shares[..2] {
        sv.submit(sh.as_slice()).unwrap();
    }
    let mut back = sv.unseal().map_err(|b| b.1).unwrap();
    assert_eq!(value(&mut back, "api/token"), b"t0ken");
    back.put(&n("after/recovery"), b"ok", [0; 32], NOW + 120)
        .unwrap();
    assert_eq!(
        back.root().unwrap().unwrap().body.counter,
        last + 2,
        "counters carry on from the recovered root"
    );
}

#[test]
fn recovers_without_a_log_into_a_fresh_chain() {
    let Source { shares, bundle, .. } = source();
    let from = Bundle::decode(&bundle).unwrap().root.body.counter;
    let dst = dir("fresh");
    let mut s = sealed_with(&shares[..2]);
    let mut r = recover(&dst.0, &bundle, None, &mut s, NOW, &names()).unwrap();
    assert_eq!(r.root_counter, from + 1);
    assert_eq!(r.audit_entries, 0);
    assert_eq!(value(&mut r.vault, "db/password"), b"hunter2");
    let bytes = std::fs::read(dst.0.join(AUDIT_DIR).join(LOG_FILE)).unwrap();
    let (rep, _) = verify_file(&bytes, r.vault.audit_public(), r.vault.root_public()).unwrap();
    assert_eq!((rep.entries, rep.last_root), (2, Some(from + 1)));
}

#[test]
fn wrong_shares_a_stale_or_foreign_log_and_a_used_dir_are_refused() {
    let src = source();
    let (shares, bundle) = (&src.shares, &src.bundle);
    let other = source();

    // Another vault's shares don't open this bundle; nothing is written.
    let dst = dir("refused");
    let mut s = sealed_with(&other.shares[..2]);
    assert!(matches!(
        recover(&dst.0, bundle, None, &mut s, NOW, &names()),
        Err(ServiceError::Keeper(KeeperError::WrongKey))
    ));
    assert!(!dst.0.exists());

    // A log from another vault doesn't verify under this one's keys.
    let odir = dir("other-collector");
    let foreign = collector_log(&other.vault, &other.roots, &odir.0);
    let mut s = sealed_with(&shares[..2]);
    assert!(matches!(
        recover(&dst.0, bundle, Some(&foreign), &mut s, NOW, &names()),
        Err(ServiceError::Store(StoreError::Corrupt))
    ));
    assert!(!dst.0.exists());

    // A copy older than the backup: only the first root, below the bundle's.
    let sdir = dir("stale-collector");
    collector_log(&src.vault, &src.roots[..1], &sdir.0);
    let stale = std::fs::read(sdir.0.join(AUDIT_DIR).join(LOG_FILE)).unwrap();
    let from = Bundle::decode(bundle).unwrap().root.body.counter;
    assert!(src.roots[0].body.counter < from);
    let mut s = sealed_with(&shares[..2]);
    assert!(matches!(
        recover(&dst.0, bundle, Some(&stale), &mut s, NOW, &names()),
        Err(ServiceError::Store(StoreError::Corrupt))
    ));
    assert!(!dst.0.exists());

    // A directory that already holds a vault.
    let used = dir("used");
    let mut s = sealed_with(&shares[..2]);
    recover(&used.0, bundle, None, &mut s, NOW, &names()).unwrap();
    let mut s = sealed_with(&shares[..2]);
    assert!(matches!(
        recover(&used.0, bundle, None, &mut s, NOW, &names()),
        Err(ServiceError::AlreadyInitialised)
    ));

    // A damaged bundle.
    let mut bad = bundle.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let mut s = sealed_with(&shares[..2]);
    assert!(recover(&dst.0, &bad, None, &mut s, NOW, &names()).is_err());
    assert!(!dst.0.exists());
}

#[test]
fn a_damaged_bundle_is_caught_before_any_share_is_typed() {
    let src = source();
    assert!(check_bundle(&src.bundle).is_ok());
    let mut flipped = src.bundle.clone();
    let mid = flipped.len() / 2;
    if let Some(b) = flipped.get_mut(mid) {
        *b ^= 0x5a;
    }
    assert!(check_bundle(&flipped).is_err());
    let short = src.bundle.get(..src.bundle.len() - 100).unwrap();
    assert!(check_bundle(short).is_err());
    assert!(check_bundle(&[]).is_err());
}
