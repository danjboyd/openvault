use super::*;
use crate::root::RootBody;
use crypto::sign::DualSigningKey;

struct Keys {
    audit: DualSigningKey,
    root: DualSigningKey,
}

fn keys() -> Keys {
    Keys {
        audit: DualSigningKey::generate().unwrap(),
        root: DualSigningKey::generate().unwrap(),
    }
}

fn entry(head: &Head, op: &str) -> Entry {
    Entry {
        seq: head.next_seq,
        prev: head.prev,
        time: 1_700_000_000 + head.next_seq,
        request: [7; 16],
        who: "alice".to_owned(),
        op: op.to_owned(),
        name: Some("app/db".to_owned()),
        version: Some(3),
        decision: Decision::Allow,
        detail: Vec::new(),
    }
}

/// Append `e` to `log`, signed if `signed`, advancing `head`.
fn push(log: &mut Vec<Stored>, head: &mut Head, k: &Keys, e: &Entry, signed: bool) {
    let bytes = e.encode().unwrap();
    let sig = signed.then(|| k.audit.sign(LABEL, &entry_hash(&bytes)).unwrap());
    head.append(&bytes).unwrap();
    log.push(Stored { entry: bytes, sig });
}

fn root_entry(head: &Head, k: &Keys, counter: u64) -> Entry {
    let r = RootBody {
        tree_size: counter,
        merkle_root: [u8::try_from(counter).unwrap(); 32],
        counter,
        timestamp: 1,
    }
    .sign(&k.root)
    .unwrap();
    let (detail, version) = root_detail(&r);
    Entry {
        op: OP_ROOT.to_owned(),
        name: None,
        version: Some(version),
        decision: Decision::Info,
        detail,
        who: "vaultd".to_owned(),
        ..entry(head, OP_ROOT)
    }
}

/// unseal (unsigned) → root 1 → get → root 2 → get (unsigned tail).
fn sample(k: &Keys) -> Vec<Stored> {
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    let e = Entry {
        op: "unseal".into(),
        name: None,
        version: None,
        ..entry(&h, "")
    };
    push(&mut log, &mut h, k, &e, false);
    let e = root_entry(&h, k, 1);
    push(&mut log, &mut h, k, &e, true);
    let e = entry(&h, "get");
    push(&mut log, &mut h, k, &e, true);
    let e = root_entry(&h, k, 2);
    push(&mut log, &mut h, k, &e, true);
    let e = entry(&h, "get");
    push(&mut log, &mut h, k, &e, false);
    log
}

#[test]
fn entry_round_trips() {
    let e = entry(&Head::EMPTY, "put");
    let b = e.encode().unwrap();
    assert_eq!(Entry::decode(&b).unwrap(), e);
    let none = Entry {
        name: None,
        version: None,
        ..e
    };
    assert_eq!(Entry::decode(&none.encode().unwrap()).unwrap(), none);
}

#[test]
fn decode_refuses_trailing_bytes_and_bad_codes() {
    let mut b = entry(&Head::EMPTY, "put").encode().unwrap();
    b.push(0);
    assert_eq!(Entry::decode(&b), Err(AuditError::Malformed));
    let mut b = entry(&Head::EMPTY, "put").encode().unwrap();
    b[0] = 9; // format
    assert_eq!(Entry::decode(&b), Err(AuditError::Malformed));
}

#[test]
fn stored_round_trips_and_detects_torn_tail() {
    let k = keys();
    let log = sample(&k);
    let mut bytes = Vec::new();
    for s in &log {
        bytes.extend(s.encode().unwrap());
    }
    let mut at = 0;
    let mut back = Vec::new();
    while let Some((s, used)) = Stored::decode_prefix(&bytes[at..]).unwrap() {
        back.push(s);
        at += used;
    }
    assert_eq!(back, log);
    assert_eq!(at, bytes.len());
    // Every strict prefix of the last entry is a torn tail, not an error.
    let last = log.last().unwrap().encode().unwrap();
    for cut in 0..last.len() {
        assert_eq!(
            Stored::decode_prefix(&last[..cut]).unwrap(),
            None,
            "cut {cut}"
        );
    }
}

#[test]
fn sound_log_verifies() {
    let k = keys();
    let rep = verify(&sample(&k), k.audit.public(), k.root.public()).unwrap();
    assert_eq!(
        rep,
        Report {
            entries: 5,
            signed: 3,
            unanchored: 1,
            roots: 2,
            last_root: Some(2),
            elsewhere: 0,
        }
    );
}

#[test]
fn dropped_reordered_or_edited_entries_are_refused() {
    let k = keys();
    let (a, r) = (k.audit.public(), k.root.public());
    let log = sample(&k);

    let mut dropped = log.clone();
    dropped.remove(2);
    assert_eq!(verify(&dropped, a, r), Err(AuditError::Sequence(3)));

    let mut swapped = log.clone();
    swapped.swap(1, 2);
    assert_eq!(verify(&swapped, a, r), Err(AuditError::Sequence(2)));

    // Edit an entry and re-sign it: the chain still breaks at the next.
    let mut edited = log.clone();
    let mut e = Entry::decode(&edited[2].entry).unwrap();
    e.name = Some("app/other".into());
    edited[2].entry = e.encode().unwrap();
    edited[2].sig = Some(k.audit.sign(LABEL, &entry_hash(&edited[2].entry)).unwrap());
    assert_eq!(verify(&edited, a, r), Err(AuditError::Chain(3)));

    // Truncating the head is not detectable by the chain alone (that's
    // what shipping and the roots are for), but a gap is.
    let mut gap = log;
    gap.remove(0);
    assert_eq!(verify(&gap, a, r), Err(AuditError::Sequence(1)));
}

#[test]
fn forged_or_misplaced_signatures_are_refused() {
    let k = keys();
    let (a, r) = (k.audit.public(), k.root.public());
    let mut log = sample(&k);
    let other = DualSigningKey::generate().unwrap();
    log[2].sig = Some(other.sign(LABEL, &entry_hash(&log[2].entry)).unwrap());
    assert_eq!(verify(&log, a, r), Err(AuditError::Signature(2)));

    let mut log = sample(&k);
    // The right key, but the signature of a different entry.
    let s1 = log[1].sig.clone();
    log[2].sig = s1;
    assert_eq!(verify(&log, a, r), Err(AuditError::Signature(2)));

    let mut log = sample(&k);
    // Signed under another label.
    log[2].sig = Some(k.audit.sign("db-root", &entry_hash(&log[2].entry)).unwrap());
    assert_eq!(verify(&log, a, r), Err(AuditError::Signature(2)));
}

#[test]
fn roots_must_verify_and_count_up_by_one() {
    let k = keys();
    let (apk, rpk) = (k.audit.public(), k.root.public());
    // Roots 1 then 3.
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    let e = root_entry(&h, &k, 1);
    push(&mut log, &mut h, &k, &e, true);
    let e = root_entry(&h, &k, 3);
    push(&mut log, &mut h, &k, &e, true);
    assert_eq!(verify(&log, apk, rpk), Err(AuditError::Root(1)));

    // A root signed by another key.
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    let wrong = keys();
    let e = root_entry(&h, &wrong, 1);
    push(&mut log, &mut h, &k, &e, true);
    assert_eq!(verify(&log, apk, rpk), Err(AuditError::Root(0)));

    // A version that disagrees with the root's counter.
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    let e = Entry {
        version: Some(9),
        ..root_entry(&h, &k, 1)
    };
    push(&mut log, &mut h, &k, &e, true);
    assert_eq!(verify(&log, apk, rpk), Err(AuditError::Root(0)));
}

#[test]
fn head_refuses_wrong_seq_or_prev() {
    let mut h = Head::EMPTY;
    let e = entry(&h, "get");
    h.append(&e.encode().unwrap()).unwrap();
    assert_eq!(h.append(&e.encode().unwrap()), Err(AuditError::Sequence(0)));
    let wrong_prev = Entry {
        seq: 1,
        prev: GENESIS,
        ..e
    };
    assert_eq!(
        h.append(&wrong_prev.encode().unwrap()),
        Err(AuditError::Chain(1))
    );
}

/// The sample as a log file's bytes.
fn file_bytes(log: &[Stored]) -> Vec<u8> {
    let mut b = b"OVAUDIT\0\x00\x01".to_vec();
    for s in log {
        b.extend(s.encode().unwrap());
    }
    b
}

#[test]
fn verify_file_checks_a_copied_log_offline() {
    let k = keys();
    let log = sample(&k);
    let bytes = file_bytes(&log);
    let (apk, rpk) = (k.audit.public(), k.root.public());
    let want = verify(&log, apk, rpk).unwrap();
    assert_eq!(verify_file(&bytes, apk, rpk).unwrap(), (want, false));

    // A crash can stop a write at any byte: every prefix past the header is
    // a sound log, torn unless it ends on an entry boundary.
    let mut bounds = vec![10];
    for s in &log {
        bounds.push(bounds.last().unwrap() + s.encode().unwrap().len());
    }
    for n in 0..bytes.len() {
        let got = verify_file(&bytes[..n], apk, rpk);
        if n < 10 {
            assert!(got.is_err(), "prefix {n}");
            continue;
        }
        let (rep, torn) = got.unwrap_or_else(|e| panic!("prefix {n}: {e}"));
        let whole = bounds.iter().filter(|&&b| b <= n).count() - 1;
        assert_eq!(rep.entries, u64::try_from(whole).unwrap(), "prefix {n}");
        assert_eq!(torn, !bounds.contains(&n), "prefix {n}");
    }

    // Another key, or a changed signature: refused.
    let other = keys();
    assert!(verify_file(&bytes, other.audit.public(), rpk).is_err());
    assert!(verify_file(&bytes, apk, other.root.public()).is_err());
    let sig_at = bounds[2] - 1; // last byte of entry 1's signature
    let mut bad = bytes.clone();
    bad[sig_at] ^= 1;
    assert!(verify_file(&bad, apk, rpk).is_err());
}

// ---- collector and shipper (piece 1) ----

#[cfg(unix)]
fn tmpdir(tag: &str) -> std::path::PathBuf {
    let r: [u8; 8] = crypto::rng::array();
    let d = std::env::temp_dir().join(format!("ov-{tag}-{}", u64::from_be_bytes(r)));
    std::fs::create_dir(&d).unwrap();
    d
}

#[cfg(unix)]
#[test]
fn collector_chains_and_witnesses_the_latest_root() {
    use collect::{CollectClient, CollectError, Collector};
    use std::os::unix::net::UnixStream;
    let k = keys();
    let log = sample(&k);
    let dir = tmpdir("collect");
    let mut c = Collector::open(&dir).unwrap();
    assert!(c.latest_root().is_none());
    c.append(log[..3].to_vec()).unwrap();
    assert_eq!(c.latest_root(), Some(&log[1]));
    c.append(log[3..].to_vec()).unwrap();
    assert_eq!(c.latest_root(), Some(&log[3]));
    drop(c);

    // Reopened: the same head and root, found by reading the file.
    let c = Collector::open(&dir).unwrap();
    assert_eq!(c.head().next_seq, 5);
    assert_eq!(c.latest_root(), Some(&log[3]));

    // Over a channel: head, latest root, and an entry out of chain refused
    // (nothing written).
    let (near, far) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let m = std::sync::Mutex::new(c);
        collect::serve(&m, &mut crate::ipc::Channel::new(far)).unwrap();
        m.into_inner().unwrap()
    });
    let mut cl = CollectClient::new(near);
    assert_eq!(cl.head().unwrap().next_seq, 5);
    assert_eq!(cl.latest_root().unwrap(), Some(log[3].clone()));
    assert_eq!(cl.append(&log[..1]), Err(CollectError::Refused));
    drop(cl);
    let c = server.join().unwrap();
    assert_eq!(c.head().next_seq, 5);
    let (rep, torn) = verify_file(
        &std::fs::read(dir.join("audit").join("log")).unwrap(),
        k.audit.public(),
        k.root.public(),
    )
    .unwrap();
    assert!(!torn);
    assert_eq!((rep.entries, rep.roots), (5, 2));
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn shipper_catches_up_resumes_and_never_writes_over_a_different_history() {
    use collect::Collector;
    use ship::{SharedLog, ShipError};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let k = keys();
    let entries = sample(&k);
    let (vdir, cdir) = (tmpdir("ship-v"), tmpdir("ship-c"));
    let vault = Arc::new(SharedLog::new(file::AuditFile::open(&vdir).unwrap()));
    let coll = Arc::new(Mutex::new(Collector::open(&cdir).unwrap()));

    // One shipper run against the shared collector until `until` holds
    // (given the collector's entry count, across its chains, and the
    // number of reports);
    // returns what it reported and the state it left in its state file.
    let sdir = tmpdir("ship-state");
    // The other logs this test makes, removed at the end.
    let odir = tmpdir("ship-x");
    std::fs::create_dir(odir.join("s")).unwrap();
    std::fs::create_dir(odir.join("o")).unwrap();
    let ship_until =
        |log: Arc<SharedLog>, until: &dyn Fn(u64, usize) -> bool| -> (Vec<String>, String) {
            let stop = Arc::new(AtomicBool::new(false));
            let reports = Arc::new(Mutex::new(Vec::new()));
            let (c2, s2, r2) = (coll.clone(), stop.clone(), reports.clone());
            let _ = std::fs::remove_file(sdir.join(ship::STATE_FILE));
            let st2 = ship::ShipStatus::new(Some(sdir.clone()));
            let t = std::thread::spawn(move || {
                let connect = || {
                    let (a, b) = UnixStream::pair()?;
                    let c3 = c2.clone();
                    std::thread::spawn(move || {
                        let _ = collect::serve(&c3, &mut crate::ipc::Channel::new(b));
                    });
                    Ok(a)
                };
                let report = |e: &ShipError| r2.lock().unwrap().push(e.to_string());
                ship::run(&log, connect, report, Duration::from_millis(50), &s2, &st2);
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while !until(
                coll.lock()
                    .unwrap()
                    .heads()
                    .iter()
                    .map(|h| h.next_seq)
                    .sum::<u64>(),
                reports.lock().unwrap().len(),
            ) && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_millis(100));
            stop.store(true, Ordering::Relaxed);
            t.join().unwrap();
            let state = std::fs::read_to_string(sdir.join(ship::STATE_FILE)).unwrap_or_default();
            let word = state.split_whitespace().next().unwrap_or("").to_owned();
            (reports.lock().unwrap().clone(), word)
        };

    // Catch up with what was written before the collector was reachable,
    // then follow new entries as they are written.
    for s in &entries[..2] {
        vault.append(s).unwrap();
    }
    let v2 = vault.clone();
    let late = entries[2..4].to_vec();
    let writer = std::thread::spawn(move || {
        for s in &late {
            std::thread::sleep(Duration::from_millis(30));
            v2.append(s).unwrap();
        }
    });
    let (r, st) = ship_until(vault.clone(), &|n, _| n == 4);
    writer.join().unwrap();
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(st, "current");
    assert_eq!(coll.lock().unwrap().head(), vault.head().unwrap());

    // Shipper down while an entry is written; restarted, it resumes from
    // the collector's head: nothing resent, nothing missed.
    vault.append(&entries[4]).unwrap();
    let (r, st) = ship_until(vault.clone(), &|n, _| n == 5);
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(st, "current");
    assert_eq!(coll.lock().unwrap().head(), vault.head().unwrap());
    assert_eq!(coll.lock().unwrap().latest_root(), Some(&entries[3]));

    // A vault whose log is shorter (rolled back) or different: reported,
    // and the collector is left as it was.
    let short = Arc::new(SharedLog::new(
        file::AuditFile::open(&odir.join("s")).unwrap(),
    ));
    for s in &entries[..3] {
        short.append(s).unwrap();
    }
    let (r, st) = ship_until(short, &|_, r| r > 0);
    assert!(r.iter().any(|m| m.contains("rolled back")), "{r:?}");
    assert_eq!(st, "ahead");
    let other = Arc::new(SharedLog::new(
        file::AuditFile::open(&odir.join("o")).unwrap(),
    ));
    for s in &sample(&keys()) {
        other.append(s).unwrap();
    }
    other
        .append(&{
            let mut h = other.head().unwrap();
            let mut l = Vec::new();
            push(
                &mut l,
                &mut h,
                &k,
                &entry(&other.head().unwrap(), "get"),
                false,
            );
            l.remove(0)
        })
        .unwrap();
    // A log that parts from the collector's (a standby that took over):
    // shipped as a branch; chain 0 is left as it was.
    let other_head = other.head().unwrap();
    let want = 5 + other_head.next_seq;
    let (r, st) = ship_until(other, &|n, _| n == want);
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(st, "current");
    let heads = coll.lock().unwrap().heads();
    assert_eq!(heads, vec![vault.head().unwrap(), other_head]);
    std::fs::remove_dir_all(vdir).unwrap();
    std::fs::remove_dir_all(cdir).unwrap();
    std::fs::remove_dir_all(sdir).unwrap();
    std::fs::remove_dir_all(odir).unwrap();
}

/// The keeper's witness question, through the logger: every kind of
/// answer comes back as it was given.
#[cfg(unix)]
#[test]
fn witness_answers_round_trip_through_the_logger() {
    use chan::{LoggerClient, WitnessAnswer, serve_logger};
    use std::os::unix::net::UnixStream;
    let k = keys();
    let root = sample(&k)[3].clone();
    let dir = tmpdir("witness");
    let answers: Vec<WitnessAnswer> = vec![
        Ok(Some(root)),
        Ok(None),
        Err("collector: connection refused".into()),
        Err("x".repeat(2000)),
    ];
    let (near, far) = UnixStream::pair().unwrap();
    let d = dir.clone();
    let given = answers.clone();
    let server = std::thread::spawn(move || {
        let log = ship::SharedLog::new(file::AuditFile::open(&d).unwrap());
        let next = std::sync::Mutex::new(given.into_iter());
        let witness = || next.lock().unwrap().next().unwrap();
        serve_logger(&mut crate::ipc::Channel::new(far), &log, &witness).unwrap();
    });
    let mut c = LoggerClient::new(near);
    assert_eq!(c.witness().unwrap(), answers[0]);
    assert_eq!(c.witness().unwrap(), answers[1]);
    assert_eq!(c.witness().unwrap(), answers[2]);
    // A long reason is cut, not refused.
    let long = c.witness().unwrap().unwrap_err();
    assert!(
        long.len() < 200 && long.starts_with("xxx"),
        "{}",
        long.len()
    );
    drop(c);
    server.join().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

// ---- crash tests: the logger killed at each step of a write ----

/// One unsigned entry chained onto the file's head.
#[cfg(unix)]
fn next_stored(f: &file::AuditFile, op: &str) -> Stored {
    Stored {
        entry: entry(&f.head(), op).encode().unwrap(),
        sig: None,
    }
}

/// Runs only as the crashing child: one more entry onto the log the
/// parent prepared, with `OPENVAULT_FAILPOINT` set.
#[cfg(unix)]
#[test]
#[ignore = "run by the logger crash test as a child process"]
fn logger_crash_child() {
    let Ok(dir) = std::env::var("OV_AUDIT_CRASH_DIR") else {
        return;
    };
    let mut f = file::AuditFile::open(std::path::Path::new(&dir)).unwrap();
    let s = next_stored(&f, "third");
    let _ = f.append(&s);
    // Reaching here means the failpoint never fired.
    std::process::exit(42);
}

#[cfg(unix)]
#[test]
fn the_logger_killed_mid_write_leaves_a_sound_log() {
    // (failpoint, is the third entry there afterwards?) A process crash
    // keeps what reached the page cache, so only a torn write loses it.
    let points = [
        ("audit.torn", false),
        ("audit.before_sync", true),
        ("audit.after_sync", true),
    ];
    let exe = std::env::current_exe().unwrap();
    for (point, kept) in points {
        let dir = tmpdir("audit-crash");
        let mut f = file::AuditFile::open(&dir).unwrap();
        for op in ["first", "second"] {
            let s = next_stored(&f, op);
            f.append(&s).unwrap();
        }
        drop(f);
        let status = std::process::Command::new(&exe)
            .args([
                "audit::tests::logger_crash_child",
                "--exact",
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env("OV_AUDIT_CRASH_DIR", &dir)
            .env("OPENVAULT_FAILPOINT", point)
            .status()
            .unwrap();
        assert!(
            !status.success() && status.code() != Some(42),
            "{point}: child did not crash ({status})"
        );
        // Reopened: the chain checks, a torn tail is cut.
        let mut f = file::AuditFile::open(&dir).unwrap_or_else(|e| panic!("{point}: {e:?}"));
        let want = if kept { 3 } else { 2 };
        assert_eq!(f.head().next_seq, want, "{point}");
        // The logger carries on: the next entry chains on.
        let s = next_stored(&f, "after");
        f.append(&s).unwrap();
        drop(f);
        let f = file::AuditFile::open(&dir).unwrap();
        assert_eq!(f.head().next_seq, want + 1, "{point}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

// ---- a crash between a commit and its log entry ----

/// A keeper over `audit` (a logger thread on that directory) runs `f`
/// with its recorder; the logger stops when the recorder is dropped.
#[cfg(unix)]
fn with_recorder<R>(
    audit: &std::path::Path,
    f: impl FnOnce(&mut recorder::Recorder<std::os::unix::net::UnixStream>) -> R,
) -> R {
    use std::os::unix::net::UnixStream;
    let (near, far) = UnixStream::pair().unwrap();
    let d = audit.to_path_buf();
    let server = std::thread::spawn(move || {
        let log = ship::SharedLog::new(file::AuditFile::open(&d).unwrap());
        let witness = || Ok(None);
        serve_logger_for_test(far, &log, &witness);
    });
    let mut rec = recorder::Recorder::open(chan::LoggerClient::new(near)).unwrap();
    let out = f(&mut rec);
    drop(rec);
    server.join().unwrap();
    out
}

#[cfg(unix)]
fn serve_logger_for_test(
    far: std::os::unix::net::UnixStream,
    log: &ship::SharedLog,
    witness: &dyn Fn() -> chan::WitnessAnswer,
) {
    chan::serve_logger(&mut crate::ipc::Channel::new(far), log, witness).unwrap();
}

/// The whole log under `dir`, checked from its first entry, and its
/// entries.
#[cfg(unix)]
fn verify_dir(
    dir: &std::path::Path,
    apk: &crypto::sign::DualPublicKey,
    rpk: &crypto::sign::DualPublicKey,
) -> (Result<Report, AuditError>, Vec<Entry>) {
    let bytes = std::fs::read(dir.join(file::AUDIT_DIR).join(file::LOG_FILE)).unwrap();
    let rep = verify_file(&bytes, apk, rpk).map(|(r, torn)| {
        assert!(!torn);
        r
    });
    let mut entries = Vec::new();
    file::parse_log(&bytes, |_, s| {
        entries.push(Entry::decode(&s.entry)?);
        Ok(())
    })
    .unwrap();
    (rep, entries)
}

/// A keeper that stopped after committing a write but before logging it
/// leaves the store one root ahead of the log. The next keeper logs that
/// root, says it was unlogged, and the chain verifies again, also after
/// later writes; without the catch-up, the log would never verify again.
#[cfg(unix)]
#[test]
fn a_root_committed_but_not_logged_is_logged_by_the_next_keeper() {
    let dir = tmpdir("unlogged-root");
    let data = dir.join("data");
    let audit = dir.join("logger");
    std::fs::create_dir(&audit).unwrap();
    let (_shares, v) =
        crate::service::initialise(&data, 2, 3, 1, &["vault.test".to_string()]).unwrap();
    let (apk, rpk) = (v.audit_public().clone(), v.root_public().clone());
    let mut state: crate::admin::State =
        crate::admin::State::Unsealed(v, crate::agents::Agents::new());
    let name = proto::SecretName::new("app/k").unwrap();
    let put = |state: &mut crate::admin::State, value: &[u8]| {
        state
            .vault_mut()
            .unwrap()
            .put(&name, value, [0; 32], 2)
            .unwrap();
    };

    // Keeper 1 logs a write, then commits another and stops before
    // logging it.
    with_recorder(&audit, |rec| {
        put(&mut state, b"one");
        rec.event(&mut state, "test", None, 2).unwrap();
        put(&mut state, b"two");
        drop(state.vault_mut().unwrap().take_new_roots());
    });
    let store_root = state
        .vault_mut()
        .unwrap()
        .root()
        .unwrap()
        .unwrap()
        .body
        .counter;
    let (rep, _) = verify_dir(&audit, &apk, &rpk);
    assert_eq!(
        rep.unwrap().last_root,
        Some(store_root - 1),
        "the log is one root behind"
    );

    // Keeper 2: its first entry while unsealed catches up.
    with_recorder(&audit, |rec| {
        rec.event(&mut state, "unseal-test", None, 3).unwrap();
    });
    let (rep, entries) = verify_dir(&audit, &apk, &rpk);
    assert_eq!(rep.unwrap().last_root, Some(store_root));
    let ops: Vec<&str> = entries.iter().map(|e| e.op.as_str()).collect();
    let n = ops.len();
    assert_eq!(
        &ops[n - 3..],
        [OP_ROOT, recorder::OP_ROOT_UNLOGGED, "unseal-test"]
    );
    assert_eq!(entries[n - 2].version, Some(store_root));

    // Later writes chain on, and a keeper with nothing to catch up adds
    // nothing.
    with_recorder(&audit, |rec| {
        put(&mut state, b"three");
        rec.event(&mut state, "test", None, 4).unwrap();
    });
    let (rep, entries) = verify_dir(&audit, &apk, &rpk);
    assert_eq!(rep.unwrap().last_root, Some(store_root + 1));
    let unlogged = entries
        .iter()
        .filter(|e| e.op == recorder::OP_ROOT_UNLOGGED)
        .count();
    assert_eq!(unlogged, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A roots-elsewhere entry: roots `first..=last` were logged on another node.
fn elsewhere_entry(head: &Head, first: u64, last: u64) -> Entry {
    Entry {
        op: OP_ROOTS_ELSEWHERE.to_owned(),
        name: None,
        version: Some(first),
        decision: Decision::Info,
        detail: last.to_be_bytes().to_vec(),
        who: "vaultd".to_owned(),
        ..entry(head, OP_ROOTS_ELSEWHERE)
    }
}

#[test]
fn roots_logged_elsewhere_bridge_a_gap_and_nothing_else() {
    let k = keys();
    // root 1, root 2, then 3..=5 elsewhere, then root `next`.
    let log_with = |first: u64, last: u64, next: u64| {
        let (mut log, mut h) = (Vec::new(), Head::EMPTY);
        for c in [1, 2] {
            let e = root_entry(&h, &k, c);
            push(&mut log, &mut h, &k, &e, true);
        }
        let e = elsewhere_entry(&h, first, last);
        push(&mut log, &mut h, &k, &e, true);
        let e = root_entry(&h, &k, next);
        push(&mut log, &mut h, &k, &e, true);
        log
    };
    let rep = verify(&log_with(3, 5, 6), k.audit.public(), k.root.public()).unwrap();
    assert_eq!((rep.roots, rep.last_root, rep.elsewhere), (3, Some(6), 3));
    // It must start right after the last root, end before the next, and
    // not run backwards.
    for (first, last, next) in [(4, 5, 6), (2, 5, 6), (3, 5, 7), (3, 5, 5), (5, 3, 6)] {
        assert!(
            matches!(
                verify(
                    &log_with(first, last, next),
                    k.audit.public(),
                    k.root.public()
                ),
                Err(AuditError::Root(_))
            ),
            "{first}..={last} then {next}"
        );
    }
    // A gap with no entry is still refused.
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    for c in [1, 2, 6] {
        let e = root_entry(&h, &k, c);
        push(&mut log, &mut h, &k, &e, true);
    }
    assert!(matches!(
        verify(&log, k.audit.public(), k.root.public()),
        Err(AuditError::Root(_))
    ));
}

#[cfg(unix)]
#[test]
fn roots_committed_without_this_log_are_noted_before_the_next_root() {
    // As on a standby promoted to primary: several roots reached the store
    // that this log never held (the standby logs none it receives). The
    // next keeper notes them as logged elsewhere, then logs the store's
    // root, and the chain verifies; with a new write instead, the note
    // goes before the write's root.
    for with_write in [false, true] {
        let dir = tmpdir(if with_write {
            "elsewhere-write"
        } else {
            "elsewhere"
        });
        let data = dir.join("data");
        let audit = dir.join("logger");
        std::fs::create_dir(&audit).unwrap();
        let (_shares, v) =
            crate::service::initialise(&data, 2, 3, 1, &["vault.test".to_string()]).unwrap();
        let (apk, rpk) = (v.audit_public().clone(), v.root_public().clone());
        let mut state: crate::admin::State =
            crate::admin::State::Unsealed(v, crate::agents::Agents::new());
        let name = proto::SecretName::new("app/k").unwrap();
        let put = |state: &mut crate::admin::State, value: &[u8]| {
            state
                .vault_mut()
                .unwrap()
                .put(&name, value, [0; 32], 2)
                .unwrap();
        };
        with_recorder(&audit, |rec| {
            put(&mut state, b"logged");
            rec.event(&mut state, "test", None, 2).unwrap();
        });
        let (rep, _) = verify_dir(&audit, &apk, &rpk);
        let logged = rep.unwrap().last_root.unwrap();
        for i in 0..4u8 {
            put(&mut state, &[i]);
            drop(state.vault_mut().unwrap().take_new_roots());
        }
        let store = |state: &mut crate::admin::State| {
            state
                .vault_mut()
                .unwrap()
                .root()
                .unwrap()
                .unwrap()
                .body
                .counter
        };
        let ahead = store(&mut state);
        assert_eq!(ahead, logged + 4);

        with_recorder(&audit, |rec| {
            if with_write {
                put(&mut state, b"new");
            }
            rec.event(&mut state, "first", None, 3).unwrap();
        });
        let (rep, entries) = verify_dir(&audit, &apk, &rpk);
        let rep = rep.unwrap();
        let top = store(&mut state);
        assert_eq!(rep.last_root, Some(top));
        let ops: Vec<&str> = entries.iter().map(|e| e.op.as_str()).collect();
        let n = ops.len();
        assert_eq!(&ops[n - 3..], [OP_ROOTS_ELSEWHERE, OP_ROOT, "first"]);
        let gap = &entries[n - 3];
        let last_missing = if with_write { ahead } else { ahead - 1 };
        assert_eq!(gap.version, Some(logged + 1));
        assert_eq!(gap.detail, last_missing.to_be_bytes());
        assert_eq!(rep.elsewhere, last_missing - logged);
        assert!(!ops.contains(&recorder::OP_ROOT_UNLOGGED));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A log of `n` roots after `prefix`: root counters run on from the
/// prefix's last root (`first`), one `get` after each.
fn extend(prefix: &[Stored], k: &Keys, first: u64, n: u64) -> Vec<Stored> {
    let mut log = prefix.to_vec();
    let mut h = Head::EMPTY;
    for s in &log {
        h.append(&s.entry).unwrap();
    }
    for c in first..first + n {
        let e = root_entry(&h, k, c);
        push(&mut log, &mut h, k, &e, true);
        let e = entry(&h, "get");
        push(&mut log, &mut h, k, &e, true);
    }
    log
}

fn counter_of(s: &Stored) -> u64 {
    Entry::decode(&s.entry).unwrap().version.unwrap()
}

/// The standby's log after it took over: the seed, an entry of its own
/// (so it parts from the primary's there), then roots on from 3 (the
/// primary's next) to 5.
fn took_over(seed: &[Stored], k: &Keys) -> Vec<Stored> {
    let mut log = seed.to_vec();
    let mut h = Head::EMPTY;
    for s in &log {
        h.append(&s.entry).unwrap();
    }
    let e = entry(&h, "promote");
    push(&mut log, &mut h, k, &e, true);
    extend(&log, k, 3, 3)
}

/// The witness ranks roots by the counter inside the signed root, which
/// is what the keeper checks, not by the entry's version (unchecked): a
/// client with a logger key that branches in an old genuine root with a
/// huge version, or a junk root entry, doesn't change the answer, and
/// neither survives a reopen as the answer.
#[test]
fn a_root_entry_with_a_false_version_is_not_the_witness() {
    use collect::Collector;
    let k = keys();
    let primary = extend(&[], &k, 1, 4); // roots 1-4
    let dir = tmpdir("coll-false-version");
    let mut c = Collector::open(&dir).unwrap();
    c.append(primary.clone()).unwrap();
    assert_eq!(counter_of(c.latest_root().unwrap()), 4);
    let old = Entry::decode(&primary[2].entry).unwrap(); // root 2
    assert_eq!(old.version, Some(2));
    let forge = |detail: Vec<u8>| {
        let (mut log, mut h) = (Vec::new(), Head::EMPTY);
        let e = Entry {
            op: OP_ROOT.to_owned(),
            name: None,
            version: Some(u64::MAX),
            decision: Decision::Info,
            detail,
            who: "vaultd".to_owned(),
            ..entry(&h, OP_ROOT)
        };
        push(&mut log, &mut h, &k, &e, false);
        log
    };
    c.branch(0, 0, forge(old.detail.clone())).unwrap();
    c.branch(0, 0, forge(b"not a root".to_vec())).unwrap();
    assert_eq!(c.heads().len(), 3);
    let root = |c: &Collector| {
        let e = Entry::decode(&c.latest_root().unwrap().entry).unwrap();
        crate::root::SignedRoot::decode(&e.detail)
            .unwrap()
            .body
            .counter
    };
    assert_eq!(root(&c), 4);
    drop(c);
    assert_eq!(root(&Collector::open(&dir).unwrap()), 4);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The newest root is kept in `audit/witness` too: with the chains moved
/// aside (the way out of a full collector) the collector still answers
/// it, not "seen nothing"; a damaged witness file is ignored; and a chain
/// holding a newer root wins.
#[test]
fn the_witness_survives_the_chains_moved_aside() {
    use collect::{Collector, WITNESS_FILE};
    let k = keys();
    let log = extend(&[], &k, 1, 4); // roots 1-4
    let dir = tmpdir("coll-witness");
    let adir = dir.join(file::AUDIT_DIR);
    Collector::open(&dir).unwrap().append(log.clone()).unwrap();
    let counter = |c: &Collector| c.latest_root().map(counter_of);
    let aside = dir.join("aside");
    std::fs::create_dir(&aside).unwrap();
    std::fs::rename(adir.join(file::LOG_FILE), aside.join("log")).unwrap();
    assert_eq!(counter(&Collector::open(&dir).unwrap()), Some(4));
    // A newer root on the fresh chain 0 replaces it, in the file too.
    let mut c = Collector::open(&dir).unwrap();
    c.append(extend(&[], &k, 5, 1)).unwrap();
    drop(c);
    std::fs::rename(adir.join(file::LOG_FILE), aside.join("log2")).unwrap();
    assert_eq!(counter(&Collector::open(&dir).unwrap()), Some(5));
    std::fs::write(adir.join(WITNESS_FILE), b"junk").unwrap();
    std::fs::remove_file(adir.join(file::LOG_FILE)).unwrap();
    assert_eq!(counter(&Collector::open(&dir).unwrap()), None);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The collector after a takeover (N83): the standby's log, seeded from
/// the primary's at entry 4, then its own roots, becomes a branch; the
/// newest root across both chains is the witness; it all survives a
/// reopen; and a branch can't be made by an entry that doesn't differ.
#[test]
fn collector_keeps_a_branch_after_a_takeover() {
    use collect::{Collector, MAX_CHAINS};
    let k = keys();
    let seed = extend(&[], &k, 1, 2); // 4 entries, roots 1-2
    let primary = extend(&seed, &k, 3, 2); // roots 3-4, 8 entries
    let standby = took_over(&seed, &k); // 11 entries, roots 3-5
    let dir = tmpdir("coll-branch");
    let mut c = Collector::open(&dir).unwrap();
    c.append_at(0, 0, primary.clone()).unwrap();
    assert_eq!(counter_of(c.latest_root().unwrap()), 4);

    // The same entry at the fork point isn't a fork; an append that
    // isn't at the end is refused, never made a branch.
    assert!(matches!(
        c.branch(0, 4, primary[4..].to_vec()),
        Err(file::FileError::Refused(_))
    ));
    assert!(matches!(
        c.append_at(0, 4, standby[4..6].to_vec()),
        Err(file::FileError::Refused(_))
    ));
    assert_eq!(c.heads().len(), 1);

    assert_eq!(c.branch(0, 4, standby[4..6].to_vec()).unwrap(), 1);
    c.append_at(1, 6, standby[6..].to_vec()).unwrap();
    let mut h = Head::EMPTY;
    for s in &standby {
        h.append(&s.entry).unwrap();
    }
    let mut p = Head::EMPTY;
    for s in &primary {
        p.append(&s.entry).unwrap();
    }
    assert_eq!(c.heads(), vec![p, h]);
    assert_eq!(counter_of(c.latest_root().unwrap()), 5);
    assert_eq!(c.entry_hash(1, 3).unwrap(), c.entry_hash(0, 3).unwrap());
    assert_ne!(c.entry_hash(1, 4).unwrap(), c.entry_hash(0, 4).unwrap());
    assert_eq!(c.entry_hash(1, 11).unwrap(), None);
    drop(c);

    // A branch is an ordinary log file: it verifies on its own.
    let (rep, torn) = verify_file(
        &std::fs::read(dir.join("audit").join("log.1")).unwrap(),
        k.audit.public(),
        k.root.public(),
    )
    .unwrap();
    assert!(!torn);
    assert_eq!((rep.entries, rep.last_root), (11, Some(5)));

    // Reopened: both chains, the same witness; a half-made branch from a
    // crash is gone.
    std::fs::write(dir.join("audit").join("log.2.tmp"), b"half").unwrap();
    let mut c = Collector::open(&dir).unwrap();
    assert_eq!(c.heads(), vec![p, h]);
    assert_eq!(counter_of(c.latest_root().unwrap()), 5);
    assert!(!dir.join("audit").join("log.2.tmp").exists());

    // At most MAX_CHAINS: each fork from entry 0 is a new chain, then no
    // more.
    for n in 2..MAX_CHAINS {
        let other = extend(&[], &keys(), 1, 1);
        assert_eq!(c.branch(0, 0, other).unwrap(), n);
    }
    assert!(matches!(
        c.branch(0, 0, extend(&[], &keys(), 1, 1)),
        Err(file::FileError::Refused(_))
    ));
    std::fs::remove_dir_all(dir).unwrap();
}

/// The shipper on a collector with chains, end to end over the
/// protocol: the primary ships; the standby (ahead: a prefix) writes
/// nothing; after it takes over it ships as a branch; and against a
/// 0.0.2 collector (which drops a connection on `C_VERSION`) it ships to
/// the one chain as before; one dropped `C_VERSION` on a collector with
/// chains doesn't leave it in 0.0.2 mode.
#[cfg(unix)]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one shipper harness, one case after another"
)]
fn shipper_branches_after_a_takeover_and_talks_to_an_old_collector() {
    use collect::Collector;
    use ship::{SharedLog, ShipError};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let k = keys();
    let seed = extend(&[], &k, 1, 2);
    let primary = extend(&seed, &k, 3, 2);
    let standby = took_over(&seed, &k);
    // Every directory under one, removed at the end.
    let base = tmpdir("ship-b");
    let sub = |name: &str| {
        let d = base.join(name);
        std::fs::create_dir(&d).unwrap();
        d
    };
    let shared = |entries: &[Stored], name: &str| {
        let l = Arc::new(SharedLog::new(file::AuditFile::open(&sub(name)).unwrap()));
        for s in entries {
            l.append(s).unwrap();
        }
        l
    };
    let total = |c: &Mutex<Collector>| -> (usize, u64) {
        let g = c.lock().unwrap();
        (g.heads().len(), g.heads().iter().map(|h| h.next_seq).sum())
    };
    // Ship `log` to `coll` until `done` or 10 s; the first `old`
    // connections that ask `C_VERSION` are dropped, as 0.0.2 does
    // (`usize::MAX`: a 0.0.2 collector; 1: one network failure).
    let ship_until = |log: Arc<SharedLog>,
                      coll: &Arc<Mutex<Collector>>,
                      old: usize,
                      done: &dyn Fn((usize, u64), usize) -> bool|
     -> Vec<String> {
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let (c2, s2, r2) = (coll.clone(), stop.clone(), reports.clone());
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let t = std::thread::spawn(move || {
            let connect = || {
                let (a, b) = UnixStream::pair()?;
                let c3 = c2.clone();
                let d3 = dropped.clone();
                std::thread::spawn(move || {
                    let mut ch = crate::ipc::Channel::new(b);
                    while let Ok(Some((op, body))) = ch.recv() {
                        if op >= collect::C_VERSION
                            && d3
                                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                                    (n < old).then(|| n.saturating_add(1))
                                })
                                .is_ok()
                        {
                            return; // 0.0.2: unknown op, connection dropped
                        }
                        let Ok((code, reply)) = c3.lock().unwrap().handle(op, &body) else {
                            return;
                        };
                        if ch.send(code, &reply).is_err() {
                            return;
                        }
                    }
                });
                Ok(a)
            };
            let report = |e: &ShipError| r2.lock().unwrap().push(e.to_string());
            ship::run(
                &log,
                connect,
                report,
                Duration::from_millis(50),
                &s2,
                &ship::ShipStatus::default(),
            );
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(total(coll), reports.lock().unwrap().len()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        reports.lock().unwrap().clone()
    };

    let coll = Arc::new(Mutex::new(Collector::open(&sub("c")).unwrap()));
    let r = ship_until(shared(&primary, "ship-b-p"), &coll, 0, &|t, _| t == (1, 8));
    assert!(r.is_empty(), "{r:?}");
    // The standby before it takes over: its seed is a prefix.
    let r = ship_until(shared(&seed, "ship-b-s0"), &coll, 0, &|_, r| r > 0);
    assert!(r.iter().any(|m| m.contains("rolled back")), "{r:?}");
    assert_eq!(total(&coll), (1, 8));
    // After: a branch from entry 4, then caught up.
    let r = ship_until(shared(&standby, "ship-b-s"), &coll, 0, &|t, _| t == (2, 19));
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(counter_of(coll.lock().unwrap().latest_root().unwrap()), 5);
    // The old primary, back from a rollback to its seed point: a prefix of
    // both chains, so it writes nothing.
    let r = ship_until(shared(&seed, "ship-b-r"), &coll, 0, &|_, r| r > 0);
    assert!(r.iter().any(|m| m.contains("rolled back")), "{r:?}");
    assert_eq!(total(&coll), (2, 19));

    // A 0.0.2 collector: shipped to its one chain, said once.
    let old = Arc::new(Mutex::new(Collector::open(&sub("o")).unwrap()));
    let r = ship_until(shared(&primary, "ship-b-po"), &old, usize::MAX, &|t, _| {
        t == (1, 8)
    });
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("0.0.2"), "{r:?}");

    // A 0.0.3 collector whose first `C_VERSION` connection fails (the
    // network, not an old collector): the new primary after a takeover
    // asks again and branches, rather than staying in 0.0.2 mode, where
    // it would see "diverged" on chain 0 for good.
    let flaky = Arc::new(Mutex::new(Collector::open(&sub("f")).unwrap()));
    ship_until(shared(&primary, "ship-b-pf"), &flaky, 0, &|t, _| {
        t == (1, 8)
    });
    ship_until(shared(&standby, "ship-b-sf"), &flaky, 1, &|t, _| {
        t == (2, 19)
    });
    assert_eq!(total(&flaky), (2, 19));
    std::fs::remove_dir_all(base).unwrap();
}

/// Serve `coll` over one end of a socketpair, as the collector does.
#[cfg(unix)]
fn serve_pair(
    coll: &std::sync::Arc<std::sync::Mutex<collect::Collector>>,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    let (a, b) = std::os::unix::net::UnixStream::pair()?;
    let c = coll.clone();
    std::thread::spawn(move || {
        let _ = collect::serve(&c, &mut crate::ipc::Channel::new(b));
    });
    Ok(a)
}

/// A full collector (`MAX_CHAINS` chains) and a new standby, over the
/// protocol: the branch is refused as "full", not as a broken chain; the
/// shipper says so and reports `unreachable`; nothing stored changes.
#[cfg(unix)]
#[test]
fn a_full_collector_refuses_a_new_standby_and_says_why() {
    use collect::{Collector, MAX_CHAINS};
    use ship::{SharedLog, ShipState, ShipStatus};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let k = keys();
    let seed = extend(&[], &k, 1, 2);
    let primary = extend(&seed, &k, 3, 2);
    let standby = took_over(&seed, &k);
    let base = tmpdir("coll-full");
    let (cdir, sdir) = (base.join("c"), base.join("s"));
    std::fs::create_dir(&cdir).unwrap();
    std::fs::create_dir(&sdir).unwrap();
    let mut c = Collector::open(&cdir).unwrap();
    c.append_at(0, 0, primary).unwrap();
    for n in 1..MAX_CHAINS {
        assert_eq!(c.branch(0, 0, extend(&[], &keys(), 1, 1)).unwrap(), n);
    }
    let before = c.heads();
    let coll = Arc::new(Mutex::new(c));

    let log = SharedLog::new(file::AuditFile::open(&sdir).unwrap());
    for s in &standby {
        log.append(s).unwrap();
    }
    let (stop, status) = (AtomicBool::new(false), ShipStatus::default());
    let reports = Mutex::new(Vec::new());
    std::thread::scope(|sc| {
        sc.spawn(|| {
            ship::run(
                &log,
                || serve_pair(&coll),
                |e| reports.lock().unwrap().push(e.to_string()),
                Duration::from_millis(50),
                &stop,
                &status,
            );
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while reports.lock().unwrap().len() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
    });
    let r = reports.lock().unwrap().clone();
    assert!(r.len() >= 2, "{r:?}");
    assert!(
        r.iter().all(|m| m.contains("collector is full (8 chains)")),
        "{r:?}"
    );
    assert_eq!(status.get(), Some(ShipState::Unreachable));
    assert_eq!(coll.lock().unwrap().heads(), before);
    drop(coll);
    // And after a restart: the same chains, nothing half-made left over.
    assert_eq!(Collector::open(&cdir).unwrap().heads(), before);
    assert!(
        std::fs::read_dir(cdir.join("audit")).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp"))
    );
    std::fs::remove_dir_all(base).unwrap();
}

/// Two chains with a root at the same counter (only a split brain makes
/// that): the witness answers with chain 0's whichever arrived first,
/// and the same after a restart, so the answer doesn't depend on when the
/// collector last started.
#[test]
fn a_tie_between_chains_answers_the_same_before_and_after_a_restart() {
    use collect::Collector;
    let (k1, k2) = (keys(), keys());
    let a = extend(&[], &k1, 1, 2); // roots 1-2
    let b = extend(&[], &k2, 1, 2); // roots 1-2, signed apart
    assert_ne!(a[2].entry, b[2].entry);

    // Chain 0's root 2 first, then chain 1's.
    let d1 = tmpdir("coll-tie1");
    let mut c = Collector::open(&d1).unwrap();
    c.append_at(0, 0, a.clone()).unwrap();
    assert_eq!(c.branch(0, 0, b.clone()).unwrap(), 1);
    assert_eq!(c.latest_root().unwrap().entry, a[2].entry);
    drop(c);
    assert_eq!(
        Collector::open(&d1).unwrap().latest_root().unwrap().entry,
        a[2].entry
    );

    // Chain 1's root 2 first, then chain 0's.
    let d2 = tmpdir("coll-tie2");
    let mut c = Collector::open(&d2).unwrap();
    c.append_at(0, 0, a[..2].to_vec()).unwrap();
    assert_eq!(c.branch(0, 0, b.clone()).unwrap(), 1);
    assert_eq!(c.latest_root().unwrap().entry, b[2].entry);
    c.append_at(0, 2, a[2..].to_vec()).unwrap();
    assert_eq!(c.latest_root().unwrap().entry, a[2].entry);
    drop(c);
    assert_eq!(
        Collector::open(&d2).unwrap().latest_root().unwrap().entry,
        a[2].entry
    );

    // A higher counter on any chain still wins.
    let mut c = Collector::open(&d2).unwrap();
    let b3 = extend(&b, &k2, 3, 1);
    c.append_at(1, 4, b3[4..].to_vec()).unwrap();
    assert_eq!(counter_of(c.latest_root().unwrap()), 3);
    assert_eq!(c.latest_root().unwrap().entry, b3[4].entry);
    std::fs::remove_dir_all(d1).unwrap();
    std::fs::remove_dir_all(d2).unwrap();
}

/// Runs only as the crashing child: one branch onto the collector the
/// parent prepared, with `OPENVAULT_FAILPOINT` set.
#[cfg(unix)]
#[test]
#[ignore = "run by the collector branch crash test as a child process"]
fn collector_branch_crash_child() {
    let Ok(dir) = std::env::var("OV_COLLECT_CRASH_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let raw = std::fs::read(dir.join("batch")).unwrap();
    let n: usize = std::fs::read_to_string(dir.join("count"))
        .unwrap()
        .parse()
        .unwrap();
    let batch = chan::decode_stored_all(&raw, n).unwrap();
    let mut c = collect::Collector::open(&dir.join("c")).unwrap();
    let _ = c.branch(0, 4, batch);
    // Reaching here means the failpoint never fired.
    std::process::exit(42);
}

/// The collector killed halfway through making a branch: before the
/// branch is renamed into place it is as if never begun (the half-made
/// file is removed at open, and the branch can be made again); after,
/// the branch is whole. Chain 0 is untouched either way.
#[cfg(unix)]
#[test]
fn the_collector_killed_while_making_a_branch_leaves_no_half_branch() {
    use collect::Collector;
    let k = keys();
    let seed = extend(&[], &k, 1, 2);
    let primary = extend(&seed, &k, 3, 2);
    let standby = took_over(&seed, &k);
    let batch = standby[4..].to_vec();
    let head_of = |log: &[Stored]| {
        let mut h = Head::EMPTY;
        for s in log {
            h.append(&s.entry).unwrap();
        }
        h
    };
    let (p, h) = (head_of(&primary), head_of(&standby));
    let exe = std::env::current_exe().unwrap();
    // (failpoint, is the branch there after the crash?)
    let points = [
        ("collect.branch_copied", false),
        ("collect.branch_before_rename", false),
        ("collect.branch_after_rename", true),
    ];
    for (point, made) in points {
        let base = tmpdir("coll-crash");
        let cdir = base.join("c");
        std::fs::create_dir(&cdir).unwrap();
        Collector::open(&cdir)
            .unwrap()
            .append_at(0, 0, primary.clone())
            .unwrap();
        let mut raw = Vec::new();
        for s in &batch {
            raw.extend_from_slice(&s.encode().unwrap());
        }
        std::fs::write(base.join("batch"), raw).unwrap();
        std::fs::write(base.join("count"), batch.len().to_string()).unwrap();
        let status = std::process::Command::new(&exe)
            .args([
                "audit::tests::collector_branch_crash_child",
                "--exact",
                "--ignored",
                "--test-threads=1",
                "-q",
            ])
            .env("OV_COLLECT_CRASH_DIR", &base)
            .env("OPENVAULT_FAILPOINT", point)
            .status()
            .unwrap();
        assert!(
            !status.success() && status.code() != Some(42),
            "{point}: child did not crash ({status})"
        );
        let tmp = cdir.join("audit").join("log.1.tmp");
        assert_eq!(tmp.exists(), !made, "{point}");
        let mut c = Collector::open(&cdir).unwrap_or_else(|e| panic!("{point}: {e:?}"));
        assert!(!tmp.exists(), "{point}");
        if made {
            assert_eq!(c.heads(), vec![p, h], "{point}");
        } else {
            assert_eq!(c.heads(), vec![p], "{point}");
            assert_eq!(c.branch(0, 4, batch.clone()).unwrap(), 1, "{point}");
        }
        assert_eq!(counter_of(c.latest_root().unwrap()), 5, "{point}");
        drop(c);
        let c = Collector::open(&cdir).unwrap();
        assert_eq!(c.heads(), vec![p, h], "{point}");
        std::fs::remove_dir_all(base).unwrap();
    }
}

/// The witness keeps the root with the highest counter inside the signed
/// root (what the keeper checks), not the last to arrive nor the entry's
/// unchecked version: a client with a logger key that appends an old
/// genuine root, under its own version or a huge one, doesn't change the
/// answer, before or after a reopen.
#[test]
fn an_old_root_appended_later_is_not_the_witness() {
    use collect::Collector;
    let k = keys();
    let (mut log, mut h) = (Vec::new(), Head::EMPTY);
    for c in 1..=4 {
        let e = root_entry(&h, &k, c);
        push(&mut log, &mut h, &k, &e, true);
    }
    let old = Entry::decode(&log[1].entry).unwrap(); // root 2
    for version in [2, u64::MAX] {
        let e = Entry {
            version: Some(version),
            detail: old.detail.clone(),
            ..root_entry(&h, &k, 2)
        };
        push(&mut log, &mut h, &k, &e, false);
    }
    let dir = tmpdir("coll-old-root");
    let mut c = Collector::open(&dir).unwrap();
    c.append(log).unwrap();
    let counter = |c: &Collector| {
        let e = Entry::decode(&c.latest_root().unwrap().entry).unwrap();
        crate::root::SignedRoot::decode(&e.detail)
            .unwrap()
            .body
            .counter
    };
    assert_eq!(counter(&c), 4);
    drop(c);
    assert_eq!(counter(&Collector::open(&dir).unwrap()), 4);
    std::fs::remove_dir_all(dir).unwrap();
}
