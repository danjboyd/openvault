//! A standby fed any sequence of replication messages (valid, stale,
//! reordered, corrupted) from its primary's node certificate: never
//! panics, only ever holds a root the primary signed, reopens cleanly,
//! and then takes the primary's ordinary catch-up.
#![no_main]

use crypto::sign::DualSigningKey;
use libfuzzer_sys::fuzz_target;
use proto::vault::{ReplAppend, ReplHello, ReplPhase, ReplRoot, VaultMsg};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use vaultd::replica::{Standing, apply, standing};
use vaultd::root::{RootBody, SignedRoot};
use vaultd::store::Store;
use crypto::record::RecordAad;
use vaultd::store::record::{RECORD_FORMAT, Record};

const RID: [u8; 16] = [7; 16];

/// The primary's history, built once: six writes, each with its root.
struct Fixture {
    pk: crypto::sign::DualPublicKey,
    recs: Vec<Record>,
    roots: Vec<SignedRoot>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let k = DualSigningKey::generate().unwrap();
        let dir = tmp();
        let mut pri = Store::open(&dir, k.public()).unwrap();
        let mut recs = Vec::new();
        let mut roots = Vec::new();
        for i in 0..6u8 {
            let name = proto::SecretName::new(&format!("n/{}", i % 3)).unwrap();
            let v = pri.next_version(&name);
            let ph = [1u8; 32];
            let aad = RecordAad {
                format_version: RECORD_FORMAT,
                name: name.as_str(),
                version: v,
                policy_hash: &ph,
            };
            let mk = crypto::keys::Key32::from_slice(&[4u8; 32]).unwrap();
            let sealed = crypto::record::seal(&mk, &aad, &[i; 8]).unwrap();
            let r = Record::value(&name, v, ph, 1_800_000_000, &sealed).unwrap();
            pri.append(&r).unwrap();
            let root = RootBody {
                tree_size: pri.tree_size(),
                merkle_root: pri.merkle_root(),
                counter: pri.next_counter(),
                timestamp: 1_800_000_000,
            }
            .sign(&k)
            .unwrap();
            pri.commit_root(&root).unwrap();
            recs.push(r);
            roots.push(root);
        }
        drop(pri);
        let _ = std::fs::remove_dir_all(&dir);
        Fixture {
            pk: k.public().clone(),
            recs,
            roots,
        }
    })
}

fn tmp() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "ov-fuzz-repl-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn append(index: u64, r: &Record, catchup: bool) -> VaultMsg {
    VaultMsg::ReplAppend(ReplAppend {
        request_id: RID,
        index,
        catchup,
        record: r.encode(),
    })
}

fn root(phase: ReplPhase, r: &SignedRoot) -> VaultMsg {
    VaultMsg::ReplRoot(ReplRoot {
        request_id: RID,
        phase,
        root: r.encode(),
    })
}

fn flip(mut b: Vec<u8>, at: u8, bit: u8) -> Vec<u8> {
    let i = usize::from(at) * b.len() / 256;
    b[i] ^= 1 << (bit % 8);
    b
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let dir = tmp();
    let mut sb = Store::open(&dir, &f.pk).unwrap();
    for (step, op) in data.chunks_exact(4).take(64).enumerate() {
        let (i, j) = (usize::from(op[1]) % f.recs.len(), usize::from(op[2]) % f.roots.len());
        let msg = match op[0] % 10 {
            0 => append(i as u64, &f.recs[i], false),
            1 => append(i as u64, &f.recs[i], true),
            2 => append(u64::from(op[3] % 8), &f.recs[i], op[3] & 0x80 != 0),
            3 => root(ReplPhase::Commit, &f.roots[j]),
            4 => root(ReplPhase::CatchupBegin, &f.roots[j]),
            5 => root(ReplPhase::CatchupFinish, &f.roots[j]),
            6 => VaultMsg::ReplHello(ReplHello { request_id: RID }),
            7 => VaultMsg::ReplRoot(ReplRoot {
                request_id: RID,
                phase: ReplPhase::Commit,
                root: flip(f.roots[j].encode(), op[3], op[1]),
            }),
            8 => VaultMsg::ReplAppend(ReplAppend {
                request_id: RID,
                index: i as u64,
                catchup: op[3] & 1 == 0,
                record: flip(f.recs[i].encode(), op[3], op[2]),
            }),
            // The standby restarts.
            _ => {
                drop(sb);
                sb = Store::open(&dir, &f.pk)
                    .unwrap_or_else(|e| panic!("step {step}: reopen: {e:?}"));
                continue;
            }
        };
        apply(&mut sb, &msg);
        if let Some(r) = sb.root() {
            assert!(f.roots.contains(r), "step {step}: a root never signed");
        }
    }
    // The primary's catch-up, as it runs after any hello: none when the
    // standby already holds its root (the fuzzed writes may have got it
    // there), and never a standby ahead or on another history.
    let target = f.roots.last().unwrap();
    let ok = |m: VaultMsg, sb: &mut Store| {
        let (reply, _) = apply(sb, &m);
        assert!(matches!(reply, VaultMsg::ReplState(_)), "catch-up refused: {reply:?}");
    };
    match standing(Some(target), sb.root()) {
        Standing::Current => {}
        Standing::Behind { from } => {
            ok(root(ReplPhase::CatchupBegin, target), &mut sb);
            for (idx, r) in f.recs.iter().enumerate().skip(usize::try_from(from).unwrap()) {
                ok(append(idx as u64, r, true), &mut sb);
            }
            ok(root(ReplPhase::CatchupFinish, target), &mut sb);
        }
        s => panic!("the standby holds only roots the primary signed, yet is {s:?}"),
    }
    assert_eq!(sb.root(), Some(target));
    drop(sb);
    let _ = std::fs::remove_dir_all(&dir);
});
