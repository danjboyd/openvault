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
            last_root: Some(2)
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
    // (given the collector's entry count and the number of reports);
    // returns what it reported.
    let ship_until = |log: Arc<SharedLog>, until: &dyn Fn(u64, usize) -> bool| -> Vec<String> {
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let (c2, s2, r2) = (coll.clone(), stop.clone(), reports.clone());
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
            ship::run(&log, connect, report, Duration::from_millis(50), &s2);
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !until(
            coll.lock().unwrap().head().next_seq,
            reports.lock().unwrap().len(),
        ) && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        reports.lock().unwrap().clone()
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
    let r = ship_until(vault.clone(), &|n, _| n == 4);
    writer.join().unwrap();
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(coll.lock().unwrap().head(), vault.head().unwrap());

    // Shipper down while an entry is written; restarted, it resumes from
    // the collector's head: nothing resent, nothing missed.
    vault.append(&entries[4]).unwrap();
    let r = ship_until(vault.clone(), &|n, _| n == 5);
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(coll.lock().unwrap().head(), vault.head().unwrap());
    assert_eq!(coll.lock().unwrap().latest_root(), Some(&entries[3]));

    // A vault whose log is shorter (rolled back) or different: reported,
    // and the collector is left as it was.
    let short = Arc::new(SharedLog::new(
        file::AuditFile::open(&tmpdir("ship-s")).unwrap(),
    ));
    for s in &entries[..3] {
        short.append(s).unwrap();
    }
    let r = ship_until(short, &|_, r| r > 0);
    assert!(r.iter().any(|m| m.contains("rolled back")), "{r:?}");
    let other = Arc::new(SharedLog::new(
        file::AuditFile::open(&tmpdir("ship-o")).unwrap(),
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
    let r = ship_until(other, &|_, r| r > 0);
    assert!(r.iter().any(|m| m.contains("differs")), "{r:?}");
    assert_eq!(coll.lock().unwrap().head(), vault.head().unwrap());
    std::fs::remove_dir_all(vdir).unwrap();
    std::fs::remove_dir_all(cdir).unwrap();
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
