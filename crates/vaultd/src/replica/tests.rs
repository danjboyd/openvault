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
