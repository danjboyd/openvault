//! The store's open path (rc-0.0.3 streams the log entry by entry):
//! - raw bytes as a log, with no root: open never panics;
//! - up to 8 writes (values or deletes of 4 names, each the name's next
//!   version, sealed from the input's bytes), each committed under a
//!   signed root, then arbitrary bytes on the end of the log (a torn
//!   tail): open succeeds, keeps every committed record exactly, and scrub
//!   agrees.
#![no_main]

use crypto::keys::Key32;
use crypto::record::RecordAad;
use crypto::sign::DualSigningKey;
use proto::SecretName;
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;
use vaultd::root::RootBody;
use vaultd::store::Store;
use vaultd::store::record::{RECORD_FORMAT, Record};

fn key() -> &'static DualSigningKey {
    static K: OnceLock<DualSigningKey> = OnceLock::new();
    K.get_or_init(|| DualSigningKey::from_seeds(&[9u8; 64]).unwrap())
}

fn dir() -> PathBuf {
    let d = PathBuf::from(format!("/dev/shm/ov-fuzz-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn commit(s: &mut Store) {
    let root = RootBody {
        tree_size: s.tree_size(),
        merkle_root: s.merkle_root(),
        counter: s.next_counter(),
        timestamp: 1_800_000_000,
    }
    .sign(key())
    .unwrap();
    s.commit_root(&root).unwrap();
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let d = dir();
    if mode & 1 == 0 {
        std::fs::write(d.join(vaultd::store::log::LOG_FILE), rest).unwrap();
        let _ = Store::open(&d, key().public());
        return;
    }
    // op u8 | len u8 | plaintext, up to 8 times; what's left is the torn
    // tail. op & 3 picks the name, op & 4 makes it a delete.
    let names: Vec<SecretName> = ["app/a", "app/b", "db/c", "x"]
        .iter()
        .map(|n| SecretName::new(n).unwrap())
        .collect();
    let mk = Key32::from_slice(&[4u8; 32]).unwrap();
    let mut kept = Vec::new();
    let mut r = rest;
    {
        let mut s = Store::open(&d, key().public()).unwrap();
        while kept.len() < 8 {
            let Some((&[op, n], tail)) = r.split_first_chunk::<2>() else { break };
            let Some((pt, tail)) = tail.split_at_checked(usize::from(n)) else { break };
            r = tail;
            let name = &names[usize::from(op & 3)];
            let version = s.next_version(name);
            let rec = if op & 4 != 0 {
                Record::tombstone(name, version, [1u8; 32], 1_800_000_000)
            } else {
                let aad = RecordAad {
                    format_version: RECORD_FORMAT,
                    name: name.as_str(),
                    version,
                    policy_hash: &[1u8; 32],
                };
                // Empty or oversized secrets are refused by design.
                let Ok(sealed) = crypto::record::seal(&mk, &aad, pt) else { continue };
                Record::value(name, version, [1u8; 32], 1_800_000_000, &sealed).unwrap()
            };
            if s.append(&rec).is_ok() {
                commit(&mut s);
                kept.push(rec.encode());
            }
        }
    }
    let log = d.join(vaultd::store::log::LOG_FILE);
    if log.exists() {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(r).unwrap();
    }
    let s = Store::open(&d, key().public()).expect("a torn tail after committed records must open");
    assert_eq!(s.committed_size(), kept.len() as u64);
    for (i, enc) in kept.iter().enumerate() {
        assert_eq!(&s.record(i as u64).unwrap().encode(), enc, "record {i} changed");
    }
    s.scrub().expect("scrub after a torn tail");
});
