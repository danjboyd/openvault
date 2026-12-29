use super::*;
use crate::root::RootBody;
use crypto::keys::Key32;
use crypto::record::RecordAad;
use crypto::sign::DualSigningKey;
use std::fs;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let r: [u8; 8] = crypto::rng::array();
        let name = u64::from_be_bytes(r);
        let p = std::env::temp_dir().join(format!("ov-store-test-{name:016x}"));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn name(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

pub(crate) fn value(n: &str, version: u64, pt: &[u8]) -> Record {
    let mk = Key32::from_slice(&[4u8; 32]).unwrap();
    let ph = [1u8; 32];
    let aad = RecordAad {
        format_version: record::RECORD_FORMAT,
        name: n,
        version,
        policy_hash: &ph,
    };
    let sealed = crypto::record::seal(&mk, &aad, pt).unwrap();
    Record::value(&name(n), version, ph, 1_800_000_000, &sealed).unwrap()
}

fn commit(s: &mut Store, k: &DualSigningKey) {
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

fn put(s: &mut Store, k: &DualSigningKey, rec: &Record) {
    let i = s.append(rec).unwrap();
    assert_eq!(&s.read_back(i).unwrap(), rec);
    commit(s, k);
}

/// A store with `a` v1, `a` v2, `b` v1 committed.
fn populated(dir: &Path, k: &DualSigningKey) -> Store {
    let mut s = Store::open(dir, k.public()).unwrap();
    put(&mut s, k, &value("a", 1, b"one"));
    put(&mut s, k, &value("a", 2, b"two"));
    put(&mut s, k, &value("b", 1, b"bee"));
    s
}

fn assert_committed_state(s: &Store) {
    assert_eq!(s.committed_size(), 3);
    assert!(!s.has_pending());
    assert_eq!(s.latest(&name("a")).unwrap().version(), 2);
    assert_eq!(s.latest(&name("b")).unwrap().version(), 1);
    assert_eq!(s.list(""), vec![(name("a"), 2), (name("b"), 1)]);
}

#[test]
fn fresh_directory_is_empty() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let s = Store::open(&d.0.join("data"), k.public()).unwrap();
    assert_eq!(s.committed_size(), 0);
    assert_eq!(s.next_counter(), 1);
    assert!(s.root().is_none());
    // Reopening an initialised but empty directory also works.
    Store::open(&d.0.join("data"), k.public()).unwrap();
}

#[test]
fn put_get_list_delete_and_versions() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    assert_committed_state(&s);
    assert_eq!(s.get(&name("a"), 1).unwrap().version(), 1);
    assert_eq!(s.list("a"), vec![(name("a"), 2)]);
    assert_eq!(s.next_counter(), 4);

    // Wrong versions conflict; tombstones need a live name.
    assert_eq!(
        s.append(&value("a", 2, b"x")).unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(
        s.append(&value("c", 2, b"x")).unwrap_err(),
        StoreError::Conflict
    );
    let tomb_missing = Record::tombstone(&name("zz"), 1, [0u8; 32], 0);
    assert_eq!(s.append(&tomb_missing).unwrap_err(), StoreError::NotFound);

    put(&mut s, &k, &Record::tombstone(&name("a"), 3, [0u8; 32], 0));
    assert!(s.latest(&name("a")).is_none());
    assert!(s.get(&name("a"), 2).is_some(), "old versions stay");
    assert!(s.get(&name("a"), 3).is_none(), "tombstone is not a value");
    assert_eq!(s.list(""), vec![(name("b"), 1)]);
    let again = Record::tombstone(&name("a"), 4, [0u8; 32], 0);
    assert_eq!(s.append(&again).unwrap_err(), StoreError::NotFound);

    // Re-creating after delete continues the version sequence.
    put(&mut s, &k, &value("a", 4, b"back"));
    assert_eq!(s.latest(&name("a")).unwrap().version(), 4);
}

#[test]
fn only_one_pending_write() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = Store::open(&d.0, k.public()).unwrap();
    s.append(&value("a", 1, b"x")).unwrap();
    assert!(s.has_pending());
    assert!(s.latest(&name("a")).is_none(), "pending is not visible");
    assert_eq!(
        s.append(&value("b", 1, b"y")).unwrap_err(),
        StoreError::Conflict
    );
    assert_eq!(s.compact().unwrap_err(), StoreError::Conflict);
}

#[test]
fn reopen_preserves_committed_state() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    drop(populated(&d.0, &k));
    let s = Store::open(&d.0, k.public()).unwrap();
    assert_committed_state(&s);
    assert_eq!(s.next_counter(), 4);
}

#[test]
fn commit_root_checks() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let other = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.append(&value("c", 1, b"x")).unwrap();
    let good = RootBody {
        tree_size: s.tree_size(),
        merkle_root: s.merkle_root(),
        counter: s.next_counter(),
        timestamp: 0,
    };
    let bad = [
        RootBody {
            counter: good.counter + 1,
            ..good
        },
        RootBody {
            counter: good.counter - 1,
            ..good
        },
        RootBody {
            tree_size: good.tree_size - 1,
            ..good
        },
        RootBody {
            merkle_root: [0u8; 32],
            ..good
        },
    ];
    for b in bad {
        assert_eq!(
            s.commit_root(&b.sign(&k).unwrap()).unwrap_err(),
            StoreError::Conflict
        );
    }
    assert_eq!(
        s.commit_root(&good.sign(&other).unwrap()).unwrap_err(),
        StoreError::Corrupt
    );
    s.commit_root(&good.sign(&k).unwrap()).unwrap();
    assert_eq!(s.committed_size(), 4);
}

#[test]
fn uncommitted_append_is_discarded_at_every_truncation_point() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.append(&value("c", 1, b"never committed")).unwrap();
    drop(s);
    let log_path = d.0.join(log::LOG_FILE);
    let full = fs::read(&log_path).unwrap();
    let scan = log::scan(&full).unwrap();
    let last = scan.entries.last().unwrap().offset;
    let committed_end = usize::try_from(last).unwrap();
    for cut in committed_end..=full.len() {
        fs::write(&log_path, &full[..cut]).unwrap();
        let s = Store::open(&d.0, k.public()).unwrap();
        assert_committed_state(&s);
        assert!(s.latest(&name("c")).is_none());
        assert_eq!(
            fs::read(&log_path).unwrap().len(),
            committed_end,
            "cut {cut}"
        );
    }
}

#[test]
fn torn_garbage_after_committed_records_is_dropped() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    drop(populated(&d.0, &k));
    let log_path = d.0.join(log::LOG_FILE);
    let clean = fs::read(&log_path).unwrap();
    let mut dirty = clean.clone();
    dirty.extend_from_slice(&[0xff, 0x00, 0x13]);
    fs::write(&log_path, &dirty).unwrap();
    assert_committed_state(&Store::open(&d.0, k.public()).unwrap());
    assert_eq!(fs::read(&log_path).unwrap(), clean);
}

#[test]
fn any_flip_in_committed_log_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    drop(populated(&d.0, &k));
    let log_path = d.0.join(log::LOG_FILE);
    let clean = fs::read(&log_path).unwrap();
    for i in 0..clean.len() {
        let mut bad = clean.clone();
        bad[i] ^= 0x01;
        fs::write(&log_path, &bad).unwrap();
        assert_eq!(
            Store::open(&d.0, k.public()).unwrap_err(),
            StoreError::Corrupt,
            "byte {i}"
        );
    }
    fs::write(&log_path, &clean).unwrap();
    assert_committed_state(&Store::open(&d.0, k.public()).unwrap());
}

#[test]
fn missing_or_bad_root_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let other = DualSigningKey::generate().unwrap();
    drop(populated(&d.0, &k));
    let root_path = d.0.join(ROOT_FILE);
    let root = fs::read(&root_path).unwrap();

    assert_eq!(
        Store::open(&d.0, other.public()).unwrap_err(),
        StoreError::Corrupt
    );

    for i in [0usize, 5, 20, 60, 100, root.len() - 1] {
        let mut bad = root.clone();
        bad[i] ^= 0x80;
        fs::write(&root_path, &bad).unwrap();
        assert_eq!(
            Store::open(&d.0, k.public()).unwrap_err(),
            StoreError::Corrupt,
            "byte {i}"
        );
    }
    fs::write(&root_path, &root[..root.len() - 1]).unwrap();
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
    fs::remove_file(&root_path).unwrap();
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[test]
fn rolled_back_log_with_newer_root_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = Store::open(&d.0, k.public()).unwrap();
    put(&mut s, &k, &value("a", 1, b"one"));
    let old_log = fs::read(d.0.join(log::LOG_FILE)).unwrap();
    put(&mut s, &k, &value("a", 2, b"two"));
    drop(s);
    fs::write(d.0.join(log::LOG_FILE), &old_log).unwrap();
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[test]
fn compact_then_reopen_and_continue() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.compact().unwrap();
    assert_eq!(
        fs::read(d.0.join(log::LOG_FILE)).unwrap().len(),
        usize::try_from(log::HEADER_LEN).unwrap()
    );
    assert_eq!(s.read_back(0).unwrap(), value_like(&s, "a", 1));
    put(&mut s, &k, &value("c", 1, b"after"));
    drop(s);
    let s = Store::open(&d.0, k.public()).unwrap();
    assert_eq!(s.committed_size(), 4);
    assert_eq!(s.latest(&name("c")).unwrap().version(), 1);
    assert_eq!(s.latest(&name("a")).unwrap().version(), 2);
}

fn value_like(s: &Store, n: &str, v: u64) -> Record {
    s.get(&name(n), v).unwrap().clone()
}

#[test]
fn crash_between_snapshot_rename_and_log_reset() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let s = populated(&d.0, &k);
    // Step 1 of compaction only: new snapshot, old log still full.
    snapshot::write(&d.0, &s.records, &s.frontier).unwrap();
    drop(s);
    let mut s = Store::open(&d.0, k.public()).unwrap();
    assert_committed_state(&s);
    // Open finished step 2: the log now starts after the snapshot.
    let scan = log::scan(&fs::read(d.0.join(log::LOG_FILE)).unwrap()).unwrap();
    assert_eq!(scan.base, 3);
    assert!(scan.entries.is_empty());
    put(&mut s, &k, &value("c", 1, b"x"));
    drop(s);
    assert_eq!(Store::open(&d.0, k.public()).unwrap().committed_size(), 4);
}

#[test]
fn snapshot_overlap_mismatch_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let s = populated(&d.0, &k);
    // A snapshot whose records differ from the log it overlaps.
    let mut other = s.records.clone();
    other[1] = value("a", 2, b"different");
    let mut f = Frontier::new();
    for r in &other {
        f.push_record(&r.encode()).unwrap();
    }
    snapshot::write(&d.0, &other, &f).unwrap();
    drop(s);
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[test]
fn snapshot_without_log_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.compact().unwrap();
    drop(s);
    fs::remove_file(d.0.join(log::LOG_FILE)).unwrap();
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[test]
fn corrupt_snapshot_is_fatal() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.compact().unwrap();
    drop(s);
    let p = d.0.join(snapshot::SNAPSHOT_FILE);
    let clean = fs::read(&p).unwrap();
    for i in (0..clean.len()).step_by(7) {
        let mut bad = clean.clone();
        bad[i] ^= 0x01;
        fs::write(&p, &bad).unwrap();
        assert_eq!(
            Store::open(&d.0, k.public()).unwrap_err(),
            StoreError::Corrupt,
            "byte {i}"
        );
    }
}

#[test]
fn two_records_past_the_root_are_corrupt() {
    // Only one write is ever pending, so two valid entries past the signed
    // root mean tampering or a bug: refuse rather than silently truncate.
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let s = populated(&d.0, &k);
    drop(s);
    let log_path = d.0.join(log::LOG_FILE);
    log::append(&log_path, &value("c", 1, b"x")).unwrap();
    log::append(&log_path, &value("d", 1, b"y")).unwrap();
    assert_eq!(
        Store::open(&d.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[cfg(unix)]
#[test]
fn failed_append_refuses_further_appends() {
    use std::os::unix::fs::PermissionsExt;
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    let log_path = d.0.join(log::LOG_FILE);
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o400)).unwrap();
    if fs::OpenOptions::new().append(true).open(&log_path).is_ok() {
        return; // running as root: permissions don't stop us
    }
    assert_eq!(s.append(&value("c", 1, b"x")).unwrap_err(), StoreError::Io);
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600)).unwrap();
    // Even with the disk writable again, no more appends until restart.
    assert_eq!(s.append(&value("c", 1, b"x")).unwrap_err(), StoreError::Io);
    drop(s);
    let mut s = Store::open(&d.0, k.public()).unwrap();
    put(&mut s, &k, &value("c", 1, b"x"));
}

// ---- standby catch-up (M6 piece 3) ----

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// A primary three records ahead of a standby copied from it: (primary,
/// standby dir, the three records).
fn ahead(p: &Path, sb: &Path, k: &DualSigningKey) -> (Store, Vec<Record>) {
    let mut pri = populated(p, k);
    copy_dir(p, sb);
    let recs = vec![
        value("c", 1, b"sea"),
        value("a", 3, b"three"),
        Record::tombstone(&name("b"), 2, [1u8; 32], 1_800_000_000),
    ];
    for r in &recs {
        put(&mut pri, k, r);
    }
    (pri, recs)
}

#[test]
fn standby_catches_up_to_the_primary() {
    let (p, sb) = (TempDir::new(), TempDir::new());
    let k = DualSigningKey::generate().unwrap();
    let (pri, recs) = ahead(&p.0, &sb.0, &k);
    let root = pri.root().unwrap().clone();
    let mut s = Store::open(&sb.0, k.public()).unwrap();
    assert_committed_state(&s);
    s.catch_up(&recs, &root).unwrap();
    assert_eq!(s.root(), pri.root());
    assert_eq!(s.list(""), pri.list(""));
    assert!(s.latest(&name("b")).is_none());
    assert!(!sb.0.join(CATCHUP_FILE).exists());
    drop(s);
    // Durable: reopened, the same.
    let s = Store::open(&sb.0, k.public()).unwrap();
    assert_eq!(s.root(), pri.root());
    assert_eq!(s.list(""), pri.list(""));
}

#[test]
fn bad_catch_up_batches_are_refused_and_write_nothing() {
    let (p, sb) = (TempDir::new(), TempDir::new());
    let k = DualSigningKey::generate().unwrap();
    let other = DualSigningKey::generate().unwrap();
    let (pri, recs) = ahead(&p.0, &sb.0, &k);
    let root = pri.root().unwrap().clone();
    let mut s = Store::open(&sb.0, k.public()).unwrap();
    let log_before = fs::read(sb.0.join(log::LOG_FILE)).unwrap();
    // A record short, out of order, or a root that doesn't cover them.
    assert_eq!(s.catch_up(&recs[..2], &root), Err(StoreError::Conflict));
    let swapped = [recs[1].clone(), recs[0].clone(), recs[2].clone()];
    assert_eq!(s.catch_up(&swapped, &root), Err(StoreError::Conflict));
    // The right records under a root signed by another key.
    let forged = RootBody { ..root.body }.sign(&other).unwrap();
    assert_eq!(s.catch_up(&recs, &forged), Err(StoreError::Corrupt));
    // A counter going back.
    let back = RootBody {
        counter: 2,
        ..root.body
    }
    .sign(&k)
    .unwrap();
    assert_eq!(s.catch_up(&recs, &back), Err(StoreError::Conflict));
    assert_eq!(fs::read(sb.0.join(log::LOG_FILE)).unwrap(), log_before);
    assert_committed_state(&s);
    assert!(!sb.0.join(CATCHUP_FILE).exists());
    // After all that, the right batch still goes in.
    s.catch_up(&recs, &root).unwrap();
    assert_eq!(s.root(), pri.root());
    drop(s);
    let mut s = Store::open(&sb.0, k.public()).unwrap();
    assert_eq!(s.root(), pri.root());
    // Not while a write is pending, and no commit over a catch-up.
    s.append(&value("d", 1, b"pending")).unwrap();
    assert_eq!(s.catch_up(&recs, &root), Err(StoreError::Conflict));
}

#[test]
fn a_catch_up_cut_short_is_discarded_only_with_its_marker() {
    let (p, sb) = (TempDir::new(), TempDir::new());
    let k = DualSigningKey::generate().unwrap();
    let (pri, recs) = ahead(&p.0, &sb.0, &k);
    let root = pri.root().unwrap().clone();
    // Crash after two of three records: marker written, no root.
    let log_path = sb.0.join(log::LOG_FILE);
    fs::write(sb.0.join(CATCHUP_FILE), root.encode()).unwrap();
    log::append(&log_path, &recs[0]).unwrap();
    log::append(&log_path, &recs[1]).unwrap();
    let crashed = fs::read(&log_path).unwrap();
    let s = Store::open(&sb.0, k.public()).unwrap();
    assert_committed_state(&s);
    assert!(!sb.0.join(CATCHUP_FILE).exists());
    drop(s);
    // The same log without the marker: refused, as before.
    fs::write(&log_path, &crashed).unwrap();
    assert_eq!(
        Store::open(&sb.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
    // A marker whose root isn't ours: refused.
    let other = DualSigningKey::generate().unwrap();
    let forged = RootBody { ..root.body }.sign(&other).unwrap();
    fs::write(sb.0.join(CATCHUP_FILE), forged.encode()).unwrap();
    assert_eq!(
        Store::open(&sb.0, k.public()).unwrap_err(),
        StoreError::Corrupt
    );
}

#[test]
fn no_root_commits_over_a_catch_up_in_progress() {
    let (p, sb) = (TempDir::new(), TempDir::new());
    let k = DualSigningKey::generate().unwrap();
    let (pri, recs) = ahead(&p.0, &sb.0, &k);
    let mut s = Store::open(&sb.0, k.public()).unwrap();
    s.catch_up_begin(pri.root().unwrap()).unwrap();
    s.catch_up_record(&recs[0]).unwrap();
    // A root over just the first record, validly signed: refused.
    let partial = RootBody {
        tree_size: s.tree_size(),
        merkle_root: s.merkle_root(),
        counter: s.next_counter(),
        timestamp: 1,
    }
    .sign(&k)
    .unwrap();
    assert_eq!(s.commit_root(&partial), Err(StoreError::Conflict));
    assert_eq!(s.append(&value("e", 1, b"x")), Err(StoreError::Conflict));
    s.catch_up_record(&recs[1]).unwrap();
    s.catch_up_record(&recs[2]).unwrap();
    s.catch_up_finish().unwrap();
    assert_eq!(s.root(), pri.root());
}

/// The same catch-up through the store process's channel, and a bad
/// record over it leaves the standby as it was.
#[cfg(unix)]
#[test]
fn catch_up_crosses_the_store_channel() {
    use crate::ipc::{Channel, StoreClient, serve_store};
    use crate::storage::Storage;
    use std::os::unix::net::UnixStream;
    let (p, sb) = (TempDir::new(), TempDir::new());
    let k = DualSigningKey::generate().unwrap();
    let (pri, recs) = ahead(&p.0, &sb.0, &k);
    let root = pri.root().unwrap().clone();
    let (near, far) = UnixStream::pair().unwrap();
    let dir = sb.0.clone();
    let pk = k.public().clone();
    let server = std::thread::spawn(move || {
        let mut s = Store::open(&dir, &pk).unwrap();
        let _ = serve_store(&mut Channel::new(far), &mut s);
    });
    let mut c = StoreClient::new(near);
    let before = c.root().unwrap();
    c.catch_up_begin(&root).unwrap();
    c.catch_up_record(&recs[0]).unwrap();
    assert_eq!(c.catch_up_record(&recs[0]), Err(StoreError::Conflict));
    assert_eq!(c.root().unwrap(), before);
    c.catch_up_begin(&root).unwrap();
    for r in &recs {
        c.catch_up_record(r).unwrap();
    }
    c.catch_up_finish().unwrap();
    assert_eq!(c.root().unwrap().as_ref(), Some(&root));
    drop(c);
    server.join().unwrap();
}

#[test]
fn a_standby_drops_a_pending_record_the_primary_never_signed() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    let (root, size, log_len) = (
        s.root().cloned(),
        s.tree_size(),
        fs::metadata(d.0.join(log::LOG_FILE)).unwrap().len(),
    );
    let merkle = s.merkle_root();
    s.discard_pending().unwrap();
    s.append(&value("c", 1, b"never signed")).unwrap();
    s.discard_pending().unwrap();
    assert_eq!((s.tree_size(), s.merkle_root()), (size, merkle));
    assert_eq!(
        fs::metadata(d.0.join(log::LOG_FILE)).unwrap().len(),
        log_len
    );
    // The write that replaced it commits, and survives a reopen.
    let rec = value("c", 1, b"the real one");
    put(&mut s, &k, &rec);
    drop(s);
    let s = Store::open(&d.0, k.public()).unwrap();
    assert_ne!(s.root().cloned(), root);
    assert_eq!(s.latest(&name("c")), Some(&rec));
}

#[test]
fn scrub_passes_a_sound_store_and_catches_any_flipped_bit() {
    let d = TempDir::new();
    let k = DualSigningKey::generate().unwrap();
    let mut s = populated(&d.0, &k);
    s.scrub().unwrap();
    // Compacted, then a write on top, then one pending: still sound.
    s.compact().unwrap();
    s.scrub().unwrap();
    put(&mut s, &k, &value("c", 1, b"after"));
    s.append(&value("d", 1, b"pending")).unwrap();
    s.scrub().unwrap();
    s.discard_pending().unwrap();
    // A bit flipped anywhere in a committed log entry or the snapshot or
    // the root file, under the running store, is caught.
    for file in [log::LOG_FILE, snapshot::SNAPSHOT_FILE, ROOT_FILE] {
        let path = d.0.join(file);
        let good = fs::read(&path).unwrap();
        let start = if file == log::LOG_FILE {
            usize::try_from(log::HEADER_LEN).unwrap() + 4
        } else {
            0
        };
        for at in [start, usize::midpoint(start, good.len()), good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            fs::write(&path, &bad).unwrap();
            assert!(s.scrub().is_err(), "{file} byte {at}");
        }
        fs::write(&path, &good).unwrap();
        s.scrub().unwrap();
    }
}

/// Memory with many stored versions (12-28 overnight, item 4). Not a
/// check: it prints numbers. Run each phase in its own process so the
/// open phase starts from a clean heap:
/// `OV_MEM_DIR=/dev/shm/ovmem OV_MEM_N=100000 OV_MEM_PHASE=write cargo
/// test --release -p openvault-vaultd memory_with_many_versions --
/// --ignored --nocapture`, then the same with `OV_MEM_PHASE=open` (and
/// `OV_MEM_SCRUB=1` to time a scrub after it).
/// Names are spread over 1,000 secrets (N/1,000 versions each), values
/// are 64 bytes, as a typical token.
#[test]
#[ignore = "measurement; run by hand"]
#[allow(clippy::many_single_char_names)]
fn memory_with_many_versions() {
    fn kib(field: &str) -> u64 {
        let s = fs::read_to_string("/proc/self/status").unwrap();
        s.lines()
            .find(|l| l.starts_with(field))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap()
            .parse()
            .unwrap()
    }
    let dir = PathBuf::from(std::env::var("OV_MEM_DIR").unwrap());
    let n: u64 = std::env::var("OV_MEM_N").unwrap().parse().unwrap();
    let phase = std::env::var("OV_MEM_PHASE").unwrap();
    let k = DualSigningKey::from_seeds(&[9u8; 64]).unwrap();
    let rss0 = kib("VmRSS:");
    let t = std::time::Instant::now();
    if phase == "write" {
        let _ = fs::remove_dir_all(&dir);
        let mut s = Store::open(&dir, k.public()).unwrap();
        for i in 0..n {
            let nm = format!("app/s{:04}", i % 1000);
            let v = s.next_version(&name(&nm));
            let rec = value(&nm, v, &[7u8; 64]);
            s.append(&rec).unwrap();
            commit(&mut s, &k);
        }
        let log = fs::metadata(dir.join(log::LOG_FILE)).unwrap().len();
        println!(
            "write n={n}: {:.1} s, log {} MiB, store RSS +{} MiB (peak {} MiB)",
            t.elapsed().as_secs_f64(),
            log >> 20,
            (kib("VmRSS:") - rss0) >> 10,
            kib("VmHWM:") >> 10
        );
    } else {
        let mut s = Store::open(&dir, k.public()).unwrap();
        let t_store = t.elapsed().as_secs_f64();
        let rss_store = kib("VmRSS:");
        let l = crate::ledger::Ledger::rebuild(&mut s, k.public()).unwrap();
        let t_all = t.elapsed().as_secs_f64();
        let rss_all = kib("VmRSS:");
        println!(
            "open n={n}: store {t_store:.1} s, +{} MiB ({} B/version); ledger rebuild +{:.1} s, +{} MiB ({} B/version); peak {} MiB",
            (rss_store - rss0) >> 10,
            (rss_store - rss0) * 1024 / n,
            t_all - t_store,
            (rss_all - rss_store) >> 10,
            (rss_all - rss_store) * 1024 / n,
            kib("VmHWM:") >> 10
        );
        assert_eq!(l.tree().0, n);
        if std::env::var("OV_MEM_SCRUB").is_ok() {
            let t = std::time::Instant::now();
            let before = kib("VmHWM:");
            s.scrub().unwrap();
            println!(
                "scrub n={n}: {:.1} s, peak {} -> {} MiB",
                t.elapsed().as_secs_f64(),
                before >> 10,
                kib("VmHWM:") >> 10
            );
        }
    }
}

/// Option 2 prototype (docs/memory-plan.md): hold only each name's latest
/// record; older ones are an offset, a length and a leaf hash, read back
/// from the log and checked on demand. Measures memory and read time
/// against the store as it is. Run on data from the `write` phase of
/// `memory_with_many_versions`:
/// `OV_MEM_DIR=... OV_MEM_PHASE=held|disk ... values_on_disk_prototype --ignored`
#[test]
#[ignore = "measurement; needs OV_MEM_DIR from memory_with_many_versions"]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "a throwaway measurement on the prototype branch"
)]
fn values_on_disk_prototype() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::FileExt;
    fn kib(field: &str) -> u64 {
        let s = fs::read_to_string("/proc/self/status").unwrap();
        s.lines()
            .find(|l| l.starts_with(field))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap()
            .parse()
            .unwrap()
    }
    /// An old version: where it is and what it must hash to.
    struct OnDisk {
        offset: u64,
        len: u32,
        leaf: [u8; 32],
    }
    let dir = PathBuf::from(std::env::var("OV_MEM_DIR").unwrap());
    let phase = std::env::var("OV_MEM_PHASE").unwrap();
    let k = DualSigningKey::from_seeds(&[9u8; 64]).unwrap();
    // The same pseudo-random old indices in both phases.
    let picks: Vec<u64> = {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            })
            .collect()
    };
    let rss0 = kib("VmRSS:");
    let t = std::time::Instant::now();
    if phase == "held" {
        let s = Store::open(&dir, k.public()).unwrap();
        let n = s.committed_size();
        let t_open = t.elapsed().as_secs_f64();
        let rss = kib("VmRSS:") - rss0;
        let t = std::time::Instant::now();
        let mut bytes = 0usize;
        for p in &picks {
            bytes += s.record(p % (n - 1000)).unwrap().encode().len();
        }
        let per = t.elapsed().as_secs_f64() * 1e6 / picks.len() as f64;
        println!(
            "held n={n}: open {t_open:.1} s, +{} MiB ({} B/version), peak {} MiB; old read {per:.2} us ({bytes} B)",
            rss >> 10,
            rss * 1024 / n,
            kib("VmHWM:") >> 10
        );
        return;
    }
    // disk: one pass over the log; the latest record per name is held.
    let path = dir.join(log::LOG_FILE);
    let mut slots: Vec<OnDisk> = Vec::new();
    let mut latest: BTreeMap<SecretName, (u64, Record)> = BTreeMap::new();
    let mut versions: BTreeMap<SecretName, BTreeMap<u64, u32>> = BTreeMap::new();
    let mut frontier = merkle::Frontier::new();
    log::walk_file_at(&path, |offset, r| {
        let enc = r.encode();
        let leaf = crypto::hash::leaf_hash(&enc);
        frontier.push(leaf).unwrap();
        let i = slots.len() as u64;
        slots.push(OnDisk {
            offset,
            len: enc.len() as u32,
            leaf,
        });
        versions
            .entry(r.name().clone())
            .or_default()
            .insert(r.version(), i as u32);
        latest.insert(r.name().clone(), (i, r));
        Ok(())
    })
    .unwrap();
    slots.shrink_to_fit();
    let n = slots.len() as u64;
    let t_open = t.elapsed().as_secs_f64();
    let rss = kib("VmRSS:") - rss0;
    let f = fs::File::open(&path).unwrap();
    let read_old = |i: u64| -> Record {
        let s = &slots[i as usize];
        let mut buf = vec![0u8; 4 + s.len as usize];
        f.read_exact_at(&mut buf, s.offset).unwrap();
        assert_eq!(u32::from_be_bytes(buf[..4].try_into().unwrap()), s.len);
        let body = &buf[4..];
        assert!(
            crypto::ct_eq(&crypto::hash::leaf_hash(body), &s.leaf),
            "tampered"
        );
        Record::decode(body).unwrap()
    };
    let t = std::time::Instant::now();
    let mut bytes = 0usize;
    for p in &picks {
        bytes += read_old(p % (n - 1000)).encode().len();
    }
    let per = t.elapsed().as_secs_f64() * 1e6 / picks.len() as f64;
    let peak = kib("VmHWM:");
    // Every old read must equal what the held store returns.
    let s = Store::open(&dir, k.public()).unwrap();
    for p in picks.iter().take(500) {
        let i = p % (n - 1000);
        assert_eq!(read_old(i).encode(), s.record(i).unwrap().encode());
    }
    assert_eq!(latest.len(), 1000);
    println!(
        "disk n={n}: open {t_open:.1} s, +{} MiB ({} B/version), peak {} MiB; old read {per:.2} us ({bytes} B)",
        rss >> 10,
        rss * 1024 / n,
        peak >> 10
    );
}
