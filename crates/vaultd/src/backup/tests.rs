use super::*;
use crate::root::RootBody;
use crate::store::tests::value;
use crypto::sign::DualSigningKey;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let r: [u8; 8] = crypto::rng::array();
    let d = std::env::temp_dir().join(format!("ov-backup-{}", u64::from_be_bytes(r)));
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn put(s: &mut Store, k: &DualSigningKey, n: &str, v: u64) {
    s.append(&value(n, v, b"x")).unwrap();
    let root = RootBody {
        tree_size: s.tree_size(),
        merkle_root: s.merkle_root(),
        counter: s.next_counter(),
        timestamp: 1_800_000_000,
    }
    .sign(k)
    .unwrap();
    s.commit_root(&root).unwrap();
}

/// A store with three committed records and its key files.
fn vault(d: &Path) -> (DualSigningKey, Store) {
    let key = DualSigningKey::generate().unwrap();
    let mut s = Store::open(d, key.public()).unwrap();
    for (n, v) in [("a", 1), ("a", 2), ("b", 1)] {
        put(&mut s, &key, n, v);
    }
    for f in FILES {
        std::fs::write(d.join(f.file_name()), format!("{f:?} bytes")).unwrap();
    }
    (key, s)
}

fn newest(d: &Path) -> PathBuf {
    d.join(BACKUP_DIR).join(bundles(d).unwrap().pop().unwrap())
}

#[test]
fn a_bundle_restores_and_verifies() {
    let src = dir();
    let (key, mut st) = vault(&src.0);
    assert_eq!(write(&mut st).unwrap(), 3);
    assert_eq!(verify_newest(&src.0, key.public()).unwrap(), 3);
    // Restored into a fresh directory, it opens as the same store, with
    // the same key files.
    let bundle = Bundle::decode(&std::fs::read(newest(&src.0)).unwrap()).unwrap();
    let dst = dir();
    restore_into(&dst.0, &bundle).unwrap();
    let back = Store::open(&dst.0, key.public()).unwrap();
    assert_eq!(back.root(), st.root());
    assert_eq!(back.list(""), st.list(""));
    for f in FILES {
        assert_eq!(
            std::fs::read(dst.0.join(f.file_name())).unwrap(),
            std::fs::read(src.0.join(f.file_name())).unwrap()
        );
    }
    // No scratch directory is left behind.
    assert_eq!(
        std::fs::read_dir(src.0.join(BACKUP_DIR)).unwrap().count(),
        1
    );
}

#[test]
fn a_damaged_or_foreign_bundle_fails_verify() {
    let src = dir();
    let (key, mut st) = vault(&src.0);
    write(&mut st).unwrap();
    let path = newest(&src.0);
    let good = std::fs::read(&path).unwrap();
    // Any flipped bit (the trailing hash catches it).
    for at in [0, good.len() / 3, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x04;
        std::fs::write(&path, &bad).unwrap();
        assert!(verify_newest(&src.0, key.public()).is_err(), "byte {at}");
    }
    // A record changed and the hash recomputed: the signed root catches
    // it.
    let mut forged = Bundle::decode(&good).unwrap();
    forged.records[1] = value("a", 2, b"forged");
    std::fs::write(&path, forged.encode().unwrap()).unwrap();
    assert!(matches!(
        verify_newest(&src.0, key.public()),
        Err(StoreError::Corrupt)
    ));
    // Another vault's bundle: its root key isn't ours.
    let o = dir();
    let (_, mut other) = vault(&o.0);
    write(&mut other).unwrap();
    std::fs::write(&path, std::fs::read(newest(&o.0)).unwrap()).unwrap();
    assert!(verify_newest(&src.0, key.public()).is_err());
    // Truncated anywhere: refused, never a panic.
    for n in 0..good.len() {
        assert!(Bundle::decode(&good[..n]).is_err());
    }
}

#[test]
fn only_committed_state_is_backed_up_and_seven_are_kept() {
    let src = dir();
    let (key, mut st) = vault(&src.0);
    st.append(&value("c", 1, b"pending")).unwrap();
    assert!(matches!(write(&mut st), Err(StoreError::Conflict)));
    st.discard_pending().unwrap();
    for i in 0..10 {
        put(&mut st, &key, "c", i + 1);
        write(&mut st).unwrap();
    }
    let names = bundles(&src.0).unwrap();
    assert_eq!(names.len(), KEEP);
    assert_eq!(names.last().unwrap(), &file_name(13));
    assert_eq!(verify_newest(&src.0, key.public()).unwrap(), 13);
    // Nothing to verify: not found.
    let e = dir();
    let (k2, _s) = vault(&e.0);
    assert!(matches!(
        verify_newest(&e.0, k2.public()),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn nothing_kept_in_clear_goes_into_a_bundle() {
    let src = dir();
    let (_key, mut st) = vault(&src.0);
    std::fs::write(src.0.join(crate::adminseal::UNSEAL_KEY), b"seed in clear").unwrap();
    write(&mut st).unwrap();
    let bytes = std::fs::read(newest(&src.0)).unwrap();
    let b = Bundle::decode(&bytes).unwrap();
    assert!(b.files.iter().all(|(k, _)| *k != KeyFile::UnsealKey));
    assert!(!bytes.windows(13).any(|w| w == b"seed in clear"));
}

/// The keeper's new root over `bundle_root`'s tree, with `counter`.
fn resign(key: &DualSigningKey, bundle_root: &SignedRoot, counter: u64) -> SignedRoot {
    RootBody {
        tree_size: bundle_root.body.tree_size,
        merkle_root: bundle_root.body.merkle_root,
        counter,
        timestamp: 1_900_000_000,
    }
    .sign(key)
    .unwrap()
}

#[test]
fn a_restore_rolls_back_under_a_newer_root() {
    let src = dir();
    let (key, mut st) = vault(&src.0);
    assert_eq!(write(&mut st).unwrap(), 3);
    let at_backup = st.list("");
    put(&mut st, &key, "c", 1);
    put(&mut st, &key, "a", 3);
    st.compact().unwrap();
    let old = restore_check(&st, 3).unwrap();
    // Refused: a counter that isn't above ours, or a root over another
    // tree.
    assert!(restore_install(&mut st, 3, &resign(&key, &old, 5)).is_err());
    let other = st.root().unwrap().clone();
    assert!(restore_install(&mut st, 3, &resign(&key, &other, 6)).is_err());
    assert_eq!(st.root().unwrap().body.counter, 5);
    // Installed: the bundle's records under counter 6.
    let new_root = resign(&key, &old, 6);
    restore_install(&mut st, 3, &new_root).unwrap();
    assert_eq!(st.root(), Some(&new_root));
    assert_eq!(st.list(""), at_backup);
    st.scrub().unwrap();
    assert!(!src.0.join(RESTORE_FILE).exists());
    drop(st);
    let mut st = Store::open(&src.0, key.public()).unwrap();
    assert_eq!(st.root(), Some(&new_root));
    // And it carries on from there.
    put(&mut st, &key, "c", 1);
    assert_eq!(st.root().unwrap().body.counter, 7);
}

#[test]
fn a_restore_cut_short_is_finished_at_open() {
    for step in 0..3 {
        let src = dir();
        let (key, mut st) = vault(&src.0);
        write(&mut st).unwrap();
        put(&mut st, &key, "c", 1);
        st.compact().unwrap();
        put(&mut st, &key, "d", 1);
        let old = restore_check(&st, 3).unwrap();
        let new_root = resign(&key, &old, 6);
        drop(st);
        // The marker, then (step 1) the log, then (step 2) the root: each
        // as a crash would leave it.
        let mut marker = 3u64.to_be_bytes().to_vec();
        marker.extend_from_slice(&new_root.encode());
        std::fs::write(src.0.join(RESTORE_FILE), &marker).unwrap();
        let b = load(&src.0, 3).unwrap();
        if step >= 1 {
            let refs: Vec<&Record> = b.records.iter().collect();
            log::rewrite(&src.0, 0, &refs).unwrap();
        }
        if step >= 2 {
            std::fs::write(src.0.join(crate::store::ROOT_FILE), new_root.encode()).unwrap();
        }
        let st = Store::open(&src.0, key.public()).unwrap();
        assert_eq!(st.root(), Some(&new_root), "step {step}");
        assert_eq!(st.committed_size(), 3, "step {step}");
        st.scrub().unwrap();
        assert!(!src.0.join(RESTORE_FILE).exists());
    }
}

#[test]
fn a_forged_restore_marker_is_refused() {
    let src = dir();
    let (key, mut st) = vault(&src.0);
    write(&mut st).unwrap();
    let old = restore_check(&st, 3).unwrap();
    drop(st);
    // Signed by another key: the store won't open (nothing is changed).
    let other = DualSigningKey::generate().unwrap();
    let mut marker = 3u64.to_be_bytes().to_vec();
    marker.extend_from_slice(&resign(&other, &old, 9).encode());
    std::fs::write(src.0.join(RESTORE_FILE), &marker).unwrap();
    let log_before = std::fs::read(src.0.join(log::LOG_FILE)).unwrap();
    assert!(Store::open(&src.0, key.public()).is_err());
    assert_eq!(
        std::fs::read(src.0.join(log::LOG_FILE)).unwrap(),
        log_before
    );
}

/// Writes a real bundle, without its trailing hash, as the seed for the
/// `backup_bundle` fuzz target: `OV_FUZZ_SEED=path cargo test -- --ignored`.
#[test]
#[ignore = "writes a fuzz seed"]
fn write_fuzz_seed() {
    let Ok(out) = std::env::var("OV_FUZZ_SEED") else {
        return;
    };
    let src = dir();
    let (_key, mut st) = vault(&src.0);
    write(&mut st).unwrap();
    let bytes = std::fs::read(newest(&src.0)).unwrap();
    std::fs::write(out, &bytes[..bytes.len() - 32]).unwrap();
}
