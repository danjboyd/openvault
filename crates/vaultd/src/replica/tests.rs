use super::*;
use crate::keeper::ceremony;
use crate::root::RootBody;
use crate::store::Store;
use crypto::sign::DualSigningKey;
use proto::vault::{ReplAppend, ReplHello, ReplRoot};
use std::path::PathBuf;

const RID: [u8; 16] = [7; 16];

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir(tag: &str) -> Dir {
    let p = std::env::temp_dir().join(format!(
        "ov-replica-{tag}-{}",
        u64::from_be_bytes(crypto::rng::array())
    ));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

fn rec(name: &str, v: u64, body: &[u8]) -> Record {
    crate::store::tests::value(name, v, body)
}

/// A primary store with its root key, and an empty standby store on the
/// same key (as `vaultd init` copied to the standby host).
fn pair(tag: &str) -> (Dir, Dir, DualSigningKey, Store, Store) {
    let (p, s) = (dir(&format!("{tag}-p")), dir(&format!("{tag}-s")));
    let k = DualSigningKey::generate().unwrap();
    let pri = Store::open(&p.0, k.public()).unwrap();
    let sb = Store::open(&s.0, k.public()).unwrap();
    (p, s, k, pri, sb)
}

fn sign(st: &Store, k: &DualSigningKey) -> SignedRoot {
    RootBody {
        tree_size: st.tree_size(),
        merkle_root: st.merkle_root(),
        counter: st.next_counter(),
        timestamp: 1_800_000_000,
    }
    .sign(k)
    .unwrap()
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

fn ok_state(m: &VaultMsg) -> &ReplState {
    match m {
        VaultMsg::ReplState(s) => s,
        other => panic!("not a state: {other:?}"),
    }
}

fn is_err(m: &VaultMsg, c: ErrorCode) -> bool {
    matches!(m, VaultMsg::Error(e) if e.code == c)
}

/// The primary's write path, one write: append, sign, commit; the
/// standby gets the record, answers its tree, then gets the root.
fn write(pri: &mut Store, sb: &mut Store, k: &DualSigningKey, r: &Record) {
    let idx = pri.append(r).unwrap();
    let (reply, _) = apply(sb, &append(idx, r, false));
    let st = ok_state(&reply);
    assert_eq!(
        (st.tree_size, st.merkle_root),
        (pri.tree_size(), pri.merkle_root())
    );
    let sr = sign(pri, k);
    pri.commit_root(&sr).unwrap();
    let (reply, applied) = apply(sb, &root(ReplPhase::Commit, &sr));
    assert_eq!(applied, Applied::Root);
    assert_eq!(ok_state(&reply).root, sr.encode());
}

#[test]
fn a_standby_follows_the_primary_write_by_write() {
    let (_p, _s, k, mut pri, mut sb) = pair("follow");
    let (hello, _) = apply(&mut sb, &VaultMsg::ReplHello(ReplHello { request_id: RID }));
    assert_eq!(ok_state(&hello).tree_size, 0);
    assert!(ok_state(&hello).root.is_empty());
    for (i, r) in [
        rec("a", 1, b"one"),
        rec("b", 1, b"two"),
        rec("a", 2, b"three"),
    ]
    .iter()
    .enumerate()
    {
        write(&mut pri, &mut sb, &k, r);
        assert_eq!(sb.committed_size(), i as u64 + 1);
    }
    assert_eq!(sb.root(), pri.root());
    assert_eq!(sb.list(""), pri.list(""));
}

#[test]
fn a_standby_refuses_what_the_root_key_did_not_sign_or_out_of_order() {
    let (_p, _s, k, mut pri, mut sb) = pair("refuse");
    write(&mut pri, &mut sb, &k, &rec("a", 1, b"one"));
    // Wrong index.
    let r = rec("b", 1, b"two");
    let (reply, _) = apply(&mut sb, &append(5, &r, false));
    assert!(is_err(&reply, ErrorCode::BAD_REQUEST), "{reply:?}");
    // A root signed by another key, over the right tree.
    apply(&mut sb, &append(1, &r, false));
    pri.append(&r).unwrap();
    let other = DualSigningKey::generate().unwrap();
    let forged = sign(&pri, &other);
    let (reply, _) = apply(&mut sb, &root(ReplPhase::Commit, &forged));
    assert!(is_err(&reply, ErrorCode::DENIED), "{reply:?}");
    // A root that skips a counter.
    let mut body = sign(&pri, &k).body;
    body.counter += 1;
    let (reply, _) = apply(&mut sb, &root(ReplPhase::Commit, &body.sign(&k).unwrap()));
    assert!(is_err(&reply, ErrorCode::BAD_REQUEST), "{reply:?}");
    // The right one still commits.
    let sr = sign(&pri, &k);
    pri.commit_root(&sr).unwrap();
    let (reply, _) = apply(&mut sb, &root(ReplPhase::Commit, &sr));
    assert_eq!(ok_state(&reply).root, sr.encode());
    // Not a replication message.
    let (reply, _) = apply(
        &mut sb,
        &VaultMsg::AdminStatus(proto::vault::AdminSimple { request_id: RID }),
    );
    assert!(is_err(&reply, ErrorCode::BAD_REQUEST), "{reply:?}");
}

#[test]
fn a_record_the_primary_never_signed_is_replaced_by_the_next_write() {
    let (p, _s, k, mut pri, mut sb) = pair("crash");
    write(&mut pri, &mut sb, &k, &rec("a", 1, b"one"));
    // The primary sends a record, then crashes before signing.
    let lost = rec("b", 1, b"lost");
    let idx = pri.append(&lost).unwrap();
    apply(&mut sb, &append(idx, &lost, false));
    drop(pri);
    let mut pri = Store::open(&p.0, k.public()).unwrap();
    // After restart it writes something else at the same index.
    write(&mut pri, &mut sb, &k, &rec("c", 1, b"instead"));
    assert_eq!(sb.root(), pri.root());
    assert!(sb.latest(&crate::store::tests::name("b")).is_none());
}

#[test]
fn a_standby_far_behind_catches_up_as_a_stream() {
    let (_p, _s, k, mut pri, mut sb) = pair("catchup");
    write(&mut pri, &mut sb, &k, &rec("a", 1, b"one"));
    // The standby misses three writes (and holds a stray pending one).
    let stray = rec("z", 1, b"stray");
    apply(&mut sb, &append(1, &stray, false));
    let missed = [
        rec("b", 1, b"two"),
        rec("a", 2, b"three"),
        rec("c", 1, b"four"),
    ];
    for r in &missed {
        pri.append(r).unwrap();
        let sr = sign(&pri, &k);
        pri.commit_root(&sr).unwrap();
    }
    let target = pri.root().unwrap().clone();
    let (hello, _) = apply(&mut sb, &VaultMsg::ReplHello(ReplHello { request_id: RID }));
    let from = ok_state(&hello).tree_size;
    assert_eq!(from, 2, "the stray pending record shows");
    // A root the primary's key didn't sign changes nothing: the pending
    // record is discarded only for a real catch-up.
    let other = DualSigningKey::generate().unwrap();
    let forged = sign(&pri, &other);
    let (reply, _) = apply(&mut sb, &root(ReplPhase::CatchupBegin, &forged));
    assert!(matches!(reply, VaultMsg::Error(_)));
    let (hello, _) = apply(&mut sb, &VaultMsg::ReplHello(ReplHello { request_id: RID }));
    assert_eq!(
        ok_state(&hello).tree_size,
        2,
        "still pending after a forged begin"
    );
    let (reply, _) = apply(&mut sb, &root(ReplPhase::CatchupBegin, &target));
    ok_state(&reply);
    for i in 1..pri.tree_size() {
        let r = pri.record(i).unwrap();
        let (reply, _) = apply(&mut sb, &append(i, &r, true));
        ok_state(&reply);
    }
    let (reply, applied) = apply(&mut sb, &root(ReplPhase::CatchupFinish, &target));
    assert_eq!(applied, Applied::Root);
    assert_eq!(ok_state(&reply).root, target.encode());
    assert_eq!(sb.list(""), pri.list(""));
}

#[test]
fn a_standby_on_the_wrong_keeper_key_is_refused_at_the_first_root() {
    // A standby initialised for another vault: the first root is refused.
    let (_p, s, k, mut pri, _sb) = pair("wrongkey");
    let other = ceremony(2, 3, 1, b"k").unwrap().1;
    let mut sb = Store::open(&s.0, other.root_public()).unwrap();
    let r = rec("a", 1, b"one");
    let idx = pri.append(&r).unwrap();
    apply(&mut sb, &append(idx, &r, false));
    let sr = sign(&pri, &k);
    let (reply, _) = apply(&mut sb, &root(ReplPhase::Commit, &sr));
    assert!(is_err(&reply, ErrorCode::DENIED), "{reply:?}");
}

// ---- the primary's side, through Vault::commit ----

mod primary {
    use super::super::*;
    use crate::admin::NO_POLICY;
    use crate::service::{self, ServiceError, Vault};
    use crate::store::Store;
    use proto::SecretName;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Up,
        Down,
        /// Records arrive; ordinary roots are lost (catch-up's arrive).
        LoseRoots,
        /// Records arrive; every root is lost.
        LoseAllRoots,
        /// Hellos answered; the write's record is lost.
        LoseAppends,
    }

    #[derive(Debug)]
    struct Shared {
        store: Store,
        mode: Mode,
    }

    #[derive(Debug, Clone)]
    struct Fake(Arc<Mutex<Shared>>);

    impl Link for Fake {
        fn call(&mut self, req: &VaultMsg) -> Result<VaultMsg, LinkDown> {
            let mut g = self.0.lock().unwrap();
            let lost = match (g.mode, req) {
                (Mode::Down, _)
                | (Mode::LoseAppends, VaultMsg::ReplAppend(_))
                | (Mode::LoseAllRoots, VaultMsg::ReplRoot(_)) => true,
                (Mode::LoseRoots, VaultMsg::ReplRoot(r)) => r.phase == ReplPhase::Commit,
                _ => false,
            };
            if lost {
                return Err(LinkDown);
            }
            Ok(apply(&mut g.store, req).0)
        }
    }

    impl Fake {
        fn set(&self, m: Mode) {
            self.0.lock().unwrap().mode = m;
        }
        fn root(&self) -> Option<SignedRoot> {
            self.0.lock().unwrap().store.root().cloned()
        }
        fn list(&self) -> Vec<(SecretName, u64)> {
            self.0.lock().unwrap().store.list("")
        }
    }

    struct Dirs(PathBuf, PathBuf);
    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ov-repl-{tag}-{}",
            u64::from_be_bytes(crypto::rng::array())
        ))
    }

    /// An initialised primary and a standby copied from it.
    fn setup(tag: &str) -> (Dirs, Vault, Fake) {
        let (d, v, fake, _) = setup_shares(tag);
        (d, v, fake)
    }

    fn setup_shares(tag: &str) -> (Dirs, Vault, Fake, Vec<memlock::LockedBuf>) {
        let d = Dirs(tmp(&format!("{tag}-p")), tmp(&format!("{tag}-s")));
        let (shares, v) = service::initialise(&d.0, 2, 3, 1, &["vault.test".into()]).unwrap();
        copy(&d.0, &d.1);
        let store = Store::open(&d.1, v.root_public()).unwrap();
        let fake = Fake(Arc::new(Mutex::new(Shared {
            store,
            mode: Mode::Up,
        })));
        (d, v, fake, shares)
    }

    fn n(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    fn root_of(v: &mut Vault) -> Option<SignedRoot> {
        v.storage_mut().root().unwrap()
    }

    fn list_of(v: &mut Vault) -> Vec<(SecretName, u64)> {
        v.storage_mut().list("").unwrap()
    }

    #[test]
    fn every_write_reaches_the_standby_before_it_is_confirmed() {
        let (_d, mut v, fake) = setup("write");
        v.set_link(Box::new(fake.clone()));
        for (i, s) in ["a", "b", "a"].iter().enumerate() {
            v.put(&n(s), format!("v{i}").as_bytes(), NO_POLICY, 2)
                .unwrap();
            assert_eq!(fake.root(), root_of(&mut v));
        }
        assert_eq!(fake.list(), list_of(&mut v));
    }

    #[test]
    fn no_standby_no_write_and_nothing_halts() {
        let (_d, mut v, fake) = setup("down");
        v.set_link(Box::new(fake.clone()));
        v.put(&n("a"), b"one", NO_POLICY, 2).unwrap();
        let before = root_of(&mut v);
        fake.set(Mode::Down);
        assert_eq!(
            v.put(&n("b"), b"two", NO_POLICY, 3),
            Err(ServiceError::StandbyUnavailable)
        );
        assert!(!v.is_halted());
        assert_eq!(root_of(&mut v), before);
        // Lost at the record itself, after the primary appended it: the
        // primary undoes its append; nothing halts.
        fake.set(Mode::LoseAppends);
        assert_eq!(
            v.put(&n("b"), b"two", NO_POLICY, 3),
            Err(ServiceError::StandbyUnavailable)
        );
        assert!(!v.is_halted());
        assert_eq!(root_of(&mut v), before);
        let t = v.storage_mut().tree_state().unwrap();
        assert_eq!(Some(t.tree_size), before.as_ref().map(|r| r.body.tree_size));
        fake.set(Mode::Up);
        v.put(&n("b"), b"two", NO_POLICY, 3).unwrap();
        assert_eq!(fake.root(), root_of(&mut v));
        assert!(v.get(&n("b"), None).is_ok());
    }

    #[test]
    fn a_write_is_confirmed_only_once_the_standby_holds_its_root() {
        let (_d, mut v, fake) = setup("lostroot");
        v.set_link(Box::new(fake.clone()));
        // The root is lost, but the catch-up right after brings the
        // standby level: confirmed.
        fake.set(Mode::LoseRoots);
        v.put(&n("a"), b"one", NO_POLICY, 2).unwrap();
        assert_eq!(fake.root(), root_of(&mut v));
        // No root gets through: committed here, not confirmed (N52).
        fake.set(Mode::LoseAllRoots);
        assert!(matches!(
            v.put(&n("c"), b"three", NO_POLICY, 2),
            Err(service::ServiceError::NotReplicated)
        ));
        assert_ne!(fake.root(), root_of(&mut v));
        assert!(v.get(&n("c"), None).is_ok());
        fake.set(Mode::Up);
        v.put(&n("b"), b"two", NO_POLICY, 3).unwrap();
        assert_eq!(fake.root(), root_of(&mut v));
        assert_eq!(fake.list(), list_of(&mut v));
    }

    #[test]
    fn a_standby_behind_is_caught_up_and_one_ahead_refuses_writes() {
        let (d, mut v, fake, shares) = setup_shares("behind");
        // Writes before the standby was linked.
        for s in ["a", "b", "c"] {
            v.put(&n(s), b"x", NO_POLICY, 2).unwrap();
        }
        v.set_link(Box::new(fake.clone()));
        v.put(&n("d"), b"y", NO_POLICY, 3).unwrap();
        assert_eq!(fake.root(), root_of(&mut v));
        assert_eq!(fake.list(), list_of(&mut v));
        // The primary restored from an older copy: the standby is ahead.
        let old = tmp("old");
        copy(&d.0, &old);
        v.put(&n("e"), b"z", NO_POLICY, 4).unwrap();
        drop(v);
        let mut sv = service::SealedVault::open(&old).unwrap();
        sv.submit(shares[0].as_slice()).unwrap();
        sv.submit(shares[1].as_slice()).unwrap();
        let mut rolled = sv.unseal().map_err(|e| e.1).unwrap();
        rolled.set_link(Box::new(fake.clone()));
        let ahead = fake.root();
        assert_eq!(
            rolled.put(&n("f"), b"over", NO_POLICY, 5),
            Err(ServiceError::RolledBack)
        );
        assert_eq!(fake.root(), ahead, "the standby is never written over");
        drop(rolled);
        std::fs::remove_dir_all(&old).unwrap();
    }

    #[test]
    fn standing_compares_counters_and_roots() {
        let (_d, mut v, _fake) = setup("standing");
        let r1 = root_of(&mut v);
        v.put(&n("a"), b"x", NO_POLICY, 2).unwrap();
        let r2 = root_of(&mut v);
        assert_eq!(standing(r2.as_ref(), r2.as_ref()), Standing::Current);
        assert_eq!(standing(r1.as_ref(), r2.as_ref()), Standing::Ahead);
        assert!(matches!(
            standing(r2.as_ref(), r1.as_ref()),
            Standing::Behind { .. }
        ));
        assert_eq!(standing(r2.as_ref(), None), Standing::Behind { from: 0 });
        // Same counter, another root: two histories.
        let (_d2, mut w, _f2) = setup("standing2");
        w.put(&n("b"), b"x", NO_POLICY, 2).unwrap();
        let other = root_of(&mut w);
        assert_eq!(standing(r2.as_ref(), other.as_ref()), Standing::Diverged);
    }
}

/// A standby fed a random mix of valid, stale, reordered and corrupted
/// replication messages: after every step it holds only a root the
/// primary signed (or none), it reopens cleanly, and at the end the
/// primary's ordinary catch-up brings it level.
#[test]
fn a_standby_survives_any_order_of_messages() {
    let (_p, sdir, key, mut pri, _) = pair("chaos");
    let mut recs = Vec::new();
    let mut roots = Vec::new();
    for i in 0..6u64 {
        let name = format!("n{}", i % 3);
        let v = pri.next_version(&crate::store::tests::name(&name));
        let r = rec(&name, v, format!("v{i}").as_bytes());
        pri.append(&r).unwrap();
        let sr = sign(&pri, &key);
        pri.commit_root(&sr).unwrap();
        recs.push(r);
        roots.push(sr);
    }
    let pk = key.public().clone();
    let seed: [u8; 8] = crypto::rng::array();
    let mut state = u64::from_be_bytes(seed) | 1;
    let mut next = |n: usize| {
        // xorshift: reproducible from the printed seed.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % n as u64).unwrap()
    };
    let corrupt = |mut b: Vec<u8>, at: usize| {
        let i = at % b.len();
        b[i] ^= 0x40;
        b
    };
    let mut sb = Store::open(&sdir.0, &pk).unwrap();
    for step in 0..400 {
        let ri = next(recs.len());
        let rj = next(roots.len());
        let msg = match next(9) {
            0 => append(ri as u64, &recs[ri], false),
            1 => append(ri as u64, &recs[ri], true),
            2 => append(next(8) as u64, &recs[ri], false),
            3 => root(ReplPhase::Commit, &roots[rj]),
            4 => root(ReplPhase::CatchupBegin, &roots[rj]),
            5 => root(ReplPhase::CatchupFinish, &roots[rj]),
            6 => VaultMsg::ReplHello(ReplHello { request_id: RID }),
            7 => VaultMsg::ReplRoot(ReplRoot {
                request_id: RID,
                phase: ReplPhase::Commit,
                root: corrupt(roots[rj].encode(), next(4000)),
            }),
            _ => VaultMsg::ReplAppend(ReplAppend {
                request_id: RID,
                index: ri as u64,
                catchup: next(2) == 0,
                record: corrupt(recs[ri].encode(), next(4000)),
            }),
        };
        apply(&mut sb, &msg);
        if let Some(r) = sb.root() {
            assert!(
                roots.contains(r),
                "seed {seed:?} step {step}: a root never signed"
            );
        }
        if step % 40 == 39 {
            drop(sb);
            sb = Store::open(&sdir.0, &pk)
                .unwrap_or_else(|e| panic!("seed {seed:?} step {step}: reopen: {e:?}"));
        }
    }
    // The primary's catch-up, as sync_standby runs it.
    let target = roots.last().unwrap();
    let from = sb.root().map_or(0, |r| r.body.tree_size);
    let ok = |m: VaultMsg, sb: &mut Store| {
        let (reply, _) = apply(sb, &m);
        assert!(
            matches!(reply, VaultMsg::ReplState(_)),
            "seed {seed:?}: catch-up refused: {reply:?}"
        );
    };
    ok(root(ReplPhase::CatchupBegin, target), &mut sb);
    for (idx, r) in recs.iter().enumerate().skip(usize::try_from(from).unwrap()) {
        ok(append(idx as u64, r, true), &mut sb);
    }
    ok(root(ReplPhase::CatchupFinish, target), &mut sb);
    assert_eq!(sb.root(), Some(target));
}

#[test]
fn a_catch_up_cut_short_by_the_primary_does_not_wedge_the_standby() {
    let (_p, _s, k, mut pri, mut sb) = pair("wedge");
    let recs = [
        rec("a", 1, b"one"),
        rec("b", 1, b"two"),
        rec("c", 1, b"three"),
    ];
    for r in &recs {
        pri.append(r).unwrap();
        let sr = sign(&pri, &k);
        pri.commit_root(&sr).unwrap();
    }
    let target = pri.root().unwrap().clone();
    // The primary begins a catch-up, sends one record and dies.
    ok_state(&apply(&mut sb, &root(ReplPhase::CatchupBegin, &target)).0);
    ok_state(&apply(&mut sb, &append(0, &recs[0], true)).0);
    // Restarted, it says hello and begins again: the standby must follow.
    ok_state(&apply(&mut sb, &VaultMsg::ReplHello(ReplHello { request_id: RID })).0);
    let (reply, _) = apply(&mut sb, &root(ReplPhase::CatchupBegin, &target));
    ok_state(&reply);
    for (i, r) in recs.iter().enumerate() {
        ok_state(&apply(&mut sb, &append(i as u64, r, true)).0);
    }
    ok_state(&apply(&mut sb, &root(ReplPhase::CatchupFinish, &target)).0);
    assert_eq!(sb.root(), Some(&target));
    // And an ordinary write after a catch-up cut short works too.
    let (_p2, _s2, k2, mut pri2, mut sb2) = pair("wedge2");
    let r = rec("a", 1, b"one");
    pri2.append(&r).unwrap();
    let sr = sign(&pri2, &k2);
    pri2.commit_root(&sr).unwrap();
    ok_state(&apply(&mut sb2, &root(ReplPhase::CatchupBegin, &sr)).0);
    // The primary gave up on the catch-up and writes record 0 itself.
    let (reply, _) = apply(&mut sb2, &append(0, &r, false));
    ok_state(&reply);
}

#[test]
fn an_unsealed_standbys_ledger_advances_by_the_new_records_only() {
    use crate::ledger::Ledger;
    let (_p, _s, k, mut pri, mut sb) = pair("advance");
    write(&mut pri, &mut sb, &k, &rec("a", 1, b"one"));
    write(&mut pri, &mut sb, &k, &rec("b", 1, b"two"));
    let mut l = Ledger::rebuild(&mut sb, k.public()).unwrap();
    for r in [rec("a", 2, b"three"), rec("c", 1, b"four")] {
        write(&mut pri, &mut sb, &k, &r);
        l.advance(&mut sb, k.public()).unwrap();
        let full = Ledger::rebuild(&mut sb, k.public()).unwrap();
        assert_eq!(l.tree(), full.tree());
        assert_eq!(l.next_counter().unwrap(), full.next_counter().unwrap());
    }
    let name = |n: &str| crate::store::tests::name(n);
    assert_eq!(l.latest(&name("a")), Some(2));
    assert_eq!(l.latest(&name("c")), Some(1));

    // A ledger whose history the store doesn't extend (here: another
    // vault's) falls back to a full rebuild, not a wrong view.
    let (_p2, _s2, k2, mut other, mut osb) = pair("advance-other");
    write(&mut other, &mut osb, &k2, &rec("z", 1, b"elsewhere"));
    let mut stale = Ledger::rebuild(&mut osb, k2.public()).unwrap();
    stale.advance(&mut sb, k.public()).unwrap();
    assert_eq!(
        stale.tree(),
        Ledger::rebuild(&mut sb, k.public()).unwrap().tree()
    );
    assert_eq!(stale.latest(&name("z")), None);
}
