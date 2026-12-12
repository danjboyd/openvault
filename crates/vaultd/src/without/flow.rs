//! The whole N40 flow, keeper side: refused with no witness, two admins
//! approve, unseal, confirm, then the witness comes back.

use crate::adminseal;
use crate::root::SignedRoot;
use crate::service::{self, SealedVault, ServiceError};
use crate::witness::{Seen, Witness, Witnesses};
use proto::SecretName;
use proto::vault::{AdminUnsealWithout, VaultMsg};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;

/// A witness whose answer the test sets.
#[derive(Clone)]
struct Remote(Arc<Mutex<Seen>>);

impl Witness for Remote {
    fn name(&self) -> String {
        "test collector".into()
    }
    fn latest(&mut self) -> Seen {
        self.0.lock().unwrap().clone()
    }
}

struct Admin {
    key: Zeroizing<Vec<u8>>,
    cert: Vec<u8>,
}

impl Admin {
    fn new(v: &mut service::Vault, name: &str) -> Self {
        let (key, spki) = crate::pki::generate_admin_key().unwrap();
        let cert = v.issue_admin(name, &spki, NOW).unwrap();
        Self { key, cert }
    }

    fn approval(&self, counter: u64, at: u64) -> VaultMsg {
        let mut req = VaultMsg::AdminUnsealWithout(AdminUnsealWithout {
            request_id: crypto::rng::array(),
            counter,
            issued_at: at,
            auth: adminseal::unsigned(),
        });
        adminseal::sign_request(&mut req, |label, msg| {
            crate::adminsig::sign(&self.key, &self.cert, label, msg)
        })
        .unwrap();
        req
    }
}

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

struct Setup {
    dir: std::path::PathBuf,
    shares: Vec<memlock::LockedBuf>,
    alice: Admin,
    bob: Admin,
    carol: Admin,
    /// The newest root before the copy was rolled back.
    newer: SignedRoot,
}

/// A vault whose allowlist has alice and bob (carol has a certificate
/// but isn't listed). Its data directory is then rolled back one write.
fn setup() -> Setup {
    let r: [u8; 8] = crypto::rng::array();
    let dir = std::env::temp_dir().join(format!("ov-without-{}", u64::from_be_bytes(r)));
    let (shares, mut v) = service::initialise(&dir, 2, 3, NOW - 10, &["v.test".into()]).unwrap();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    let carol = Admin::new(&mut v, "carol");
    crate::admins::create(
        &mut v,
        &[
            ("alice".into(), alice.cert.clone()),
            ("bob".into(), bob.cert.clone()),
        ],
        NOW,
    )
    .unwrap();
    v.put(&n("db/pw"), b"one", [0; 32], NOW).unwrap();
    drop(v);
    let old = dir.with_extension("old");
    copy_dir(&dir, &old);
    let sv = SealedVault::open(&dir).unwrap();
    let mut v = unseal_plain(sv, &shares);
    v.put(&n("db/pw"), b"two", [0; 32], NOW).unwrap();
    let newer = v.root().unwrap().unwrap();
    drop(v);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::rename(&old, &dir).unwrap();
    Setup {
        dir,
        shares,
        alice,
        bob,
        carol,
        newer,
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn unseal_plain(mut sv: SealedVault, shares: &[memlock::LockedBuf]) -> service::Vault {
    sv.submit(shares[0].as_slice()).unwrap();
    sv.submit(shares[1].as_slice()).unwrap();
    sv.unseal().map_err(|b| b.1).unwrap()
}

fn sealed(s: &Setup, seen: &Arc<Mutex<Seen>>) -> SealedVault {
    let w = Witnesses::new(vec![Box::new(Remote(seen.clone()))], false);
    SealedVault::open(&s.dir).unwrap().with_witnesses(w)
}

fn try_unseal(
    mut sv: SealedVault,
    shares: &[memlock::LockedBuf],
) -> Result<service::Vault, Box<(SealedVault, ServiceError)>> {
    sv.submit(shares[0].as_slice()).unwrap();
    sv.submit(shares[1].as_slice()).unwrap();
    sv.unseal()
}

#[test]
fn two_admins_unseal_without_witnesses_and_the_witness_is_asked_after() {
    let s = setup();
    let seen = Arc::new(Mutex::new(Seen::Unreachable("down".into())));
    let mut sv = sealed(&s, &seen);
    let counter = sv_counter(&s);
    // No witness: refused.
    let (mut sv2, e) = *try_unseal(sv, &s.shares).err().unwrap();
    assert_eq!(e, ServiceError::NoWitness);
    // Gates while sealed: stale, wrong counter.
    assert_eq!(
        sv2.approve_without(&s.alice.approval(counter, NOW - 3600), NOW),
        Err(ServiceError::Policy)
    );
    assert_eq!(
        sv2.approve_without(&s.alice.approval(counter + 1, NOW), NOW),
        Err(ServiceError::Policy)
    );
    // One admin, twice, is one.
    assert_eq!(
        sv2.approve_without(&s.alice.approval(counter, NOW), NOW),
        Ok(1)
    );
    assert_eq!(
        sv2.approve_without(&s.alice.approval(counter, NOW), NOW),
        Ok(1)
    );
    let (sv3, e) = *try_unseal(sv2, &s.shares).err().unwrap();
    assert_eq!(e, ServiceError::NoWitness);
    sv = sv3;
    assert_eq!(
        sv.approve_without(&s.bob.approval(counter, NOW), NOW),
        Ok(2)
    );
    let mut v = try_unseal(sv, &s.shares).ok().unwrap();
    v.confirm_without(NOW).unwrap();
    assert!(!v.is_halted());
    assert_eq!(v.get(&n("db/pw"), None).unwrap().value.as_slice(), b"one");
    // Witness still down: keeps serving. Writes are remembered.
    v.witness_recheck_if_due(NOW);
    v.put(&n("db/pw"), b"three", [0; 32], NOW).unwrap();
    // It comes back holding the root from before the rollback: halt.
    *seen.lock().unwrap() = Seen::Root(s.newer.clone());
    v.witness_recheck_if_due(NOW + 30);
    assert!(!v.is_halted(), "asked again before the minute was up");
    v.witness_recheck_if_due(NOW + 61);
    assert!(v.is_halted());
    drop(v);
    std::fs::remove_dir_all(&s.dir).unwrap();
}

#[test]
fn a_witness_that_comes_back_with_our_own_root_agrees() {
    let s = setup();
    let seen = Arc::new(Mutex::new(Seen::Unreachable("down".into())));
    let mut sv = sealed(&s, &seen);
    let counter = sv_counter(&s);
    sv.approve_without(&s.alice.approval(counter, NOW), NOW)
        .unwrap();
    sv.approve_without(&s.bob.approval(counter, NOW), NOW)
        .unwrap();
    let mut v = try_unseal(sv, &s.shares).ok().unwrap();
    v.confirm_without(NOW).unwrap();
    // Two writes: the second's root has the same counter as the lost one,
    // but it is ours, so the witness agrees.
    v.put(&n("db/pw"), b"three", [0; 32], NOW).unwrap();
    v.put(&n("db/pw"), b"four", [0; 32], NOW).unwrap();
    *seen.lock().unwrap() = Seen::Root(v.root().unwrap().unwrap());
    v.witness_recheck_if_due(NOW);
    assert!(!v.is_halted());
    // Done: never asked again, even with a bad answer later.
    *seen.lock().unwrap() = Seen::Root(s.newer.clone());
    v.witness_recheck_if_due(NOW + 3600);
    assert!(!v.is_halted());
    drop(v);
    std::fs::remove_dir_all(&s.dir).unwrap();
}

#[test]
fn an_unlisted_admins_approval_halts_after_unseal() {
    let s = setup();
    let seen = Arc::new(Mutex::new(Seen::Unreachable("down".into())));
    let mut sv = sealed(&s, &seen);
    let counter = sv_counter(&s);
    // Carol's certificate is from the CA, so the sealed gate passes; she
    // isn't on the (sealed) allowlist.
    sv.approve_without(&s.alice.approval(counter, NOW), NOW)
        .unwrap();
    assert_eq!(
        sv.approve_without(&s.carol.approval(counter, NOW), NOW),
        Ok(2)
    );
    let mut v = try_unseal(sv, &s.shares).ok().unwrap();
    assert_eq!(v.confirm_without(NOW), Err(ServiceError::AdminAuth));
    assert!(v.is_halted());
    drop(v);
    std::fs::remove_dir_all(&s.dir).unwrap();
}

/// The root counter of the rolled-back copy.
fn sv_counter(s: &Setup) -> u64 {
    let sv = SealedVault::open(&s.dir).unwrap();
    unseal_plain(sv, &s.shares)
        .root()
        .unwrap()
        .unwrap()
        .body
        .counter
}
