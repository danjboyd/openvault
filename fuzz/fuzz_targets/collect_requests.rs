//! The collector with several chains (rc-0.0.3, DECISIONS N83). The
//! input is a sequence of requests to a collector on disk:
//! - raw requests (any op, any body) through `handle`: never a panic;
//! - appends and branches of entries from a few logs that share
//!   prefixes, at chain numbers and positions from the input.
//!
//! After every request: at most `MAX_CHAINS` chains; the witness is the
//! root with the highest signed counter across every chain's entries,
//! counting only root entries whose version agrees with it. At the end, a
//! reopened collector has the same heads and the same witness.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;
use vaultd::audit::collect::{Collector, MAX_CHAINS};
use vaultd::audit::{Decision, Entry, GENESIS, Head, OP_ROOT, Stored, entry_hash};

fn dir() -> PathBuf {
    let d = PathBuf::from(format!("/dev/shm/ov-fuzz-collect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Four logs of 12 entries: log 0; log 1 parts from it at 4; log 2 at 8;
/// log 3 at 0. Every third entry is a root, a really signed one; counters
/// rise along each log (a log's own entries get counters from 10 * its
/// number up). Log 3's roots claim a version 100 above their signed
/// counter (as an attacker's copy might): they must never be the witness.
fn logs() -> &'static [Vec<Stored>] {
    static L: OnceLock<Vec<Vec<Stored>>> = OnceLock::new();
    L.get_or_init(|| {
        let fork = [12usize, 4, 8, 0];
        let mut out: Vec<Vec<Stored>> = Vec::new();
        for (n, &at) in fork.iter().enumerate() {
            let mut log: Vec<Stored> = out.first().map_or_else(Vec::new, |l| l[..at].to_vec());
            let mut h = Head { next_seq: 0, prev: GENESIS };
            for s in &log {
                h.append(&s.entry).unwrap();
            }
            while log.len() < 12 {
                let i = log.len() as u64;
                let root = i % 3 == 2;
                let n64 = n as u64;
                let (detail, version) = if root {
                    let signed = vaultd::root::RootBody {
                        tree_size: i,
                        merkle_root: [0; 32],
                        counter: 10 * n64 + i,
                        timestamp: 1,
                    }
                    .sign(key())
                    .unwrap();
                    let (d, v) = vaultd::audit::root_detail(&signed);
                    (d, if n == 3 { v + 100 } else { v })
                } else {
                    (Vec::new(), 0)
                };
                let e = Entry {
                    seq: h.next_seq,
                    prev: h.prev,
                    time: 1_700_000_000 + i,
                    request: [u8::try_from(n).unwrap(); 16],
                    who: format!("node{n}"),
                    op: if root { OP_ROOT.into() } else { "get".into() },
                    name: None,
                    version: Some(version),
                    decision: Decision::Info,
                    detail,
                };
                let bytes = e.encode().unwrap();
                h.append(&bytes).unwrap();
                log.push(Stored { entry: bytes, sig: None });
            }
            out.push(log);
        }
        out
    })
}

fn key() -> &'static crypto::sign::DualSigningKey {
    static K: OnceLock<crypto::sign::DualSigningKey> = OnceLock::new();
    K.get_or_init(|| crypto::sign::DualSigningKey::generate().unwrap())
}

/// A root entry's signed counter, if its version agrees with it.
fn counter(s: &Stored) -> Option<u64> {
    let e = Entry::decode(&s.entry).ok().filter(|e| e.op == OP_ROOT)?;
    let n = vaultd::root::SignedRoot::decode(&e.detail).ok()?.body.counter;
    (e.version == Some(n)).then_some(n)
}

/// The highest root counter in any chain, read back entry by entry.
fn best_root(c: &mut Collector) -> Option<u64> {
    let mut best = None;
    for (i, h) in c.heads().into_iter().enumerate() {
        for seq in 0..h.next_seq {
            let hash = c.entry_hash(i, seq).unwrap().unwrap();
            // Find the entry by its hash among the logs' entries.
            let s = logs().iter().flatten().find(|s| entry_hash(&s.entry) == hash);
            if let Some(n) = s.and_then(counter) {
                best = best.max(Some(n));
            }
        }
    }
    best
}

fuzz_target!(|data: &[u8]| {
    let d = dir();
    let mut c = Collector::open(&d).unwrap();
    let mut it = data.chunks(4).take(48);
    while let Some(op) = it.next() {
        match op {
            [0, rop, rest @ ..] => {
                // A raw request: the next chunk and this one's rest as body.
                let mut body = rest.to_vec();
                if let Some(more) = it.next() {
                    body.extend_from_slice(more);
                }
                let _ = c.handle(*rop, &body);
            }
            [k, chain, from, len] => {
                let log = &logs()[usize::from(*k % 4)];
                let chain = usize::from(*chain % 9);
                let from = usize::from(*from % 13);
                let len = usize::from(*len % 5);
                let batch = log.get(from..(from + len).min(log.len())).unwrap_or(&[]).to_vec();
                let from = from as u64;
                if k & 0x80 == 0 {
                    let _ = c.append_at(chain, from, batch);
                } else {
                    let _ = c.branch(chain, from, batch);
                }
            }
            _ => break,
        }
        assert!(c.heads().len() <= MAX_CHAINS);
        let want = best_root(&mut c);
        assert_eq!(c.latest_root().and_then(counter), want);
    }
    let (heads, root) = (c.heads(), c.latest_root().cloned());
    drop(c);
    let c = Collector::open(&d).unwrap();
    assert_eq!(c.heads(), heads);
    assert_eq!(c.latest_root().and_then(counter), root.as_ref().and_then(counter));
    let _ = std::fs::remove_dir_all(&d);
});
