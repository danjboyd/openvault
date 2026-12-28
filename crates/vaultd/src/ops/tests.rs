use super::*;
use crate::service;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

fn vault() -> (std::path::PathBuf, Vault) {
    let r: [u8; 8] = crypto::rng::array();
    let dir = std::env::temp_dir().join(format!("ov-ops-{}", u64::from_be_bytes(r)));
    let (_s, v) = service::initialise(&dir, 2, 3, NOW - 10, &["vault.test".to_string()]).unwrap();
    (dir, v)
}

struct Admin {
    key: Zeroizing<Vec<u8>>,
    cert: Vec<u8>,
}

impl Admin {
    fn new(v: &mut Vault, name: &str) -> Self {
        let (key, spki) = crate::pki::generate_admin_key().unwrap();
        let cert = v.issue_admin(name, &spki, NOW).unwrap();
        Self { key, cert }
    }

    /// Another name for the same key.
    fn alias(&self, v: &mut Vault, name: &str) -> Self {
        let spki = crate::pki::spki_of_key(&self.key).unwrap();
        Self {
            key: self.key.clone(),
            cert: v.issue_admin(name, &spki, NOW).unwrap(),
        }
    }

    fn sign(&self, label: &str, msg: &[u8]) -> AdminAuth {
        crate::adminsig::sign(&self.key, &self.cert, label, msg).unwrap()
    }

    fn delete(
        &self,
        a: &mut Agents,
        v: &mut Vault,
        name: &str,
        at: u64,
    ) -> Result<([u8; 16], u64), ServiceError> {
        let op = Op::Delete(n(name));
        let auth = self.sign(OP_LABEL, &op_message(at, &op.encode().unwrap()));
        request(a, v, op, at, &auth, NOW)
    }

    fn policy(
        &self,
        a: &mut Agents,
        v: &mut Vault,
        text: &[u8],
        at: u64,
    ) -> Result<([u8; 16], u64), ServiceError> {
        let auth = self.sign(
            crate::adminsig::POLICY_LABEL,
            &crate::adminsig::policy_message(at, text),
        );
        let op = Op::Policy {
            text: text.to_vec(),
            issued_at: at,
        };
        request(a, v, op, at, &auth, NOW)
    }

    fn approve(
        &self,
        a: &mut Agents,
        v: &mut Vault,
        op_id: &[u8; 16],
        now: u64,
    ) -> Result<Done, ServiceError> {
        let review = pending(a, v, NOW)
            .unwrap()
            .iter()
            .find(|p| p.op_id == *op_id)
            .map_or([0; 32], |p| p.review);
        let auth = self.sign(APPROVE_OP_LABEL, &approve_op_message(op_id, &review));
        approve(a, v, op_id, &review, &auth, now)
    }
}

#[test]
fn delete_needs_a_second_different_admin_once() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    v.put(&n("db/pw"), b"hunter2", [0; 32], NOW).unwrap();

    let (id, expires) = alice.delete(&mut a, &mut v, "db/pw", NOW).unwrap();
    assert_eq!(expires, NOW + OP_SECS);
    // Nothing happens until it is approved.
    assert!(v.get(&n("db/pw"), None).is_ok());
    let list = pending(&mut a, &mut v, NOW).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].requested_by, "alice");
    assert_eq!(list[0].summary, "delete db/pw");
    // The requester can't approve their own operation.
    assert_eq!(
        alice.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::AdminAuth)
    );
    // Another admin can.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id, NOW),
        Ok(Done::Deleted(n("db/pw")))
    );
    assert_eq!(v.get(&n("db/pw"), None).err(), Some(ServiceError::NotFound));
    // Once only: it is gone from the list and can't be approved again.
    assert!(pending(&mut a, &mut v, NOW).unwrap().is_empty());
    assert_eq!(
        bob.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::NotFound)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_op_lapses_if_the_clock_goes_back_but_not_for_an_ntp_step() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    v.put(&n("db/pw"), b"hunter2", [0; 32], NOW).unwrap();
    alice.delete(&mut a, &mut v, "db/pw", NOW).unwrap();
    // A step back of a minute (NTP): still pending.
    assert_eq!(pending(&mut a, &mut v, NOW - 60).unwrap().len(), 1);
    // The clock went back a week: an op made "next week" can't still be
    // live for 8 days, so it has lapsed and is cleared (N81).
    assert!(
        pending(&mut a, &mut v, NOW - 7 * 86_400)
            .unwrap()
            .is_empty()
    );
    assert!(pending(&mut a, &mut v, NOW).unwrap().is_empty());
    assert!(v.get(&n("db/pw"), None).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_nightly_backup_still_runs_after_the_clock_goes_back() {
    let (dir, mut v) = vault();
    let bundles =
        || std::fs::read_dir(dir.join(crate::backup::BACKUP_DIR)).map_or(0, Iterator::count);
    v.put(&n("db/pw"), b"one", [0; 32], NOW).unwrap();
    v.backups_if_due(NOW);
    assert_eq!(bundles(), 1);
    v.put(&n("db/pw"), b"two", [0; 32], NOW + 60).unwrap();
    // Not due an hour later...
    v.backups_if_due(NOW + 3600);
    assert_eq!(bundles(), 1);
    // ...nor after an NTP step back...
    v.backups_if_due(NOW - 60);
    assert_eq!(bundles(), 1);
    // ...but a clock a week behind the last backup must not hold off the
    // next one for a week (N81).
    v.backups_if_due(NOW - 7 * 86_400);
    assert_eq!(bundles(), 2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn bad_requests_and_approvals_are_refused() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    v.put(&n("db/pw"), b"hunter2", [0; 32], NOW).unwrap();

    // A request signed over another name is refused.
    let op = Op::Delete(n("db/other"));
    let auth = alice.sign(OP_LABEL, &op_message(NOW, &op.encode().unwrap()));
    assert_eq!(
        request(&mut a, &mut v, Op::Delete(n("db/pw")), NOW, &auth, NOW).err(),
        Some(ServiceError::AdminAuth)
    );
    // Stale or future requests (held back by a frontend) are refused.
    assert_eq!(
        alice.delete(&mut a, &mut v, "db/pw", NOW - 301).err(),
        Some(ServiceError::Stale)
    );
    assert_eq!(
        alice.delete(&mut a, &mut v, "db/pw", NOW + 301).err(),
        Some(ServiceError::Stale)
    );
    // A secret that doesn't exist, or a reserved one, can't be deleted.
    assert_eq!(
        alice.delete(&mut a, &mut v, "db/none", NOW).err(),
        Some(ServiceError::NotFound)
    );
    assert_eq!(
        alice.delete(&mut a, &mut v, "sys/policy", NOW).err(),
        Some(ServiceError::NotFound)
    );
    // A bad policy never becomes pending.
    assert_eq!(
        alice.policy(&mut a, &mut v, b"secret {", NOW).err(),
        Some(ServiceError::Policy)
    );
    assert!(pending(&mut a, &mut v, NOW).unwrap().is_empty());

    let (id, _) = alice.delete(&mut a, &mut v, "db/pw", NOW).unwrap();
    // An approval over another review hash, or a forged one, is refused,
    // and leaves the operation pending.
    let auth = bob.sign(APPROVE_OP_LABEL, &approve_op_message(&id, &[1; 32]));
    assert_eq!(
        approve(&mut a, &mut v, &id, &[1; 32], &auth, NOW),
        Err(ServiceError::AdminAuth)
    );
    let review = pending(&mut a, &mut v, NOW).unwrap()[0].review;
    let mut forged = bob.sign(APPROVE_OP_LABEL, &approve_op_message(&id, &review));
    if let Some(b) = forged.signature.last_mut() {
        *b ^= 1;
    }
    assert_eq!(
        approve(&mut a, &mut v, &id, &review, &forged, NOW),
        Err(ServiceError::AdminAuth)
    );
    assert_eq!(pending(&mut a, &mut v, NOW).unwrap().len(), 1);
    // After 24 hours it has lapsed.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id, NOW + OP_SECS),
        Err(ServiceError::NotFound)
    );
    assert!(pending(&mut a, &mut v, NOW + OP_SECS).unwrap().is_empty());
    assert!(v.get(&n("db/pw"), None).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn policy_push_waits_for_approval_and_still_refuses_rollback() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    let p1 = b"secret \"a\" { allow host h1 tier T3 }";
    let p2 = b"secret \"a\" { }\nsecret \"b\" { }";

    let (id1, _) = alice.policy(&mut a, &mut v, p1, NOW).unwrap();
    // Signed later, approved first.
    let (id2, _) = alice.policy(&mut a, &mut v, p2, NOW + 1).unwrap();
    let list = pending(&mut a, &mut v, NOW).unwrap();
    assert_eq!(list.len(), 2);
    assert!(
        list.iter()
            .any(|p| p.op_id == id1 && p.summary.ends_with("grants change for: a"))
    );
    assert!(v.latest_version(&n(crate::agents::POLICY_NAME)).is_none());
    // Approved hours later: freshness was checked when it started.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id2, NOW + 7200),
        Ok(Done::Policy(vec![n("a"), n("b")]))
    );
    // The older one would roll the policy back: refused, and consumed.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id1, NOW + 7200),
        Err(ServiceError::Stale)
    );
    assert!(pending(&mut a, &mut v, NOW + 7200).unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pending_record_round_trips_and_rejects_junk() {
    let p = Pending {
        op_id: [3; 16],
        requested_by: "alice".into(),
        requester_cert: [4; 32],
        requester_key: [5; 32],
        expires_at: 9,
        approved_by: Some("bob".into()),
        op: Op::Policy {
            text: b"x".to_vec(),
            issued_at: 7,
        },
    };
    let b = p.encode().unwrap();
    assert_eq!(Pending::decode(&b).unwrap(), p);
    assert!(Pending::decode(b.get(..b.len() - 1).unwrap()).is_err());
    let mut v2 = b.clone();
    v2[0] = 1;
    assert!(Pending::decode(&v2).is_err());
    let mut extra = b;
    extra.push(0);
    assert!(Pending::decode(&extra).is_err());
}

#[test]
fn break_glass_read_is_released_to_the_asker_once() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    v.put(&n("db/pw"), b"hunter2", [0; 32], NOW).unwrap();
    let ask = |a: &mut Agents, v: &mut Vault| {
        let op = Op::Get {
            name: n("db/pw"),
            version: None,
        };
        let auth = alice.sign(OP_LABEL, &op_message(NOW, &op.encode().unwrap()));
        request(a, v, op, NOW, &auth, NOW)
    };
    let collect_as = |who: &Admin, v: &mut Vault, id: &[u8; 16], name: &str| {
        let key = crypto::e2e::AgentKemSecret::generate().unwrap();
        let pk = key.public_key().unwrap();
        let auth = who.sign(COLLECT_LABEL, &collect_message(id, NOW, &pk));
        collect(v, id, &n(name), NOW, &auth, &pk, NOW)
    };
    let (id, _) = ask(&mut a, &mut v).unwrap();
    // Not before approval.
    assert_eq!(
        collect_as(&alice, &mut v, &id, "db/pw").err(),
        Some(ServiceError::NotFound)
    );
    assert_eq!(
        alice.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::AdminAuth)
    );
    assert_eq!(bob.approve(&mut a, &mut v, &id, NOW), Ok(Done::Released));
    // Approved once; listed as waiting for alice.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::NotFound)
    );
    let list = pending(&mut a, &mut v, NOW).unwrap();
    assert!(
        list[0]
            .summary
            .contains("approved by bob; waiting for alice")
    );
    // Only alice, only for that secret, only once.
    assert_eq!(
        collect_as(&bob, &mut v, &id, "db/pw").err(),
        Some(ServiceError::AdminAuth)
    );
    assert_eq!(
        collect_as(&alice, &mut v, &id, "db/other").err(),
        Some(ServiceError::NotFound)
    );
    let s = collect_as(&alice, &mut v, &id, "db/pw").unwrap();
    assert_eq!(s.value.as_slice(), b"hunter2");
    assert_eq!(
        collect_as(&alice, &mut v, &id, "db/pw").err(),
        Some(ServiceError::NotFound)
    );
    assert!(pending(&mut a, &mut v, NOW).unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

fn op_auth(who: &Admin, op: &Op) -> AdminAuth {
    who.sign(OP_LABEL, &op_message(NOW, &op.encode().unwrap()))
}

fn ask(a: &mut Agents, v: &mut Vault, who: &Admin, op: Op) -> Result<[u8; 16], ServiceError> {
    let auth = op_auth(who, &op);
    request(a, v, op, NOW, &auth, NOW).map(|(id, _)| id)
}

#[test]
fn admins_are_added_and_removed_two_person() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    // Without a list (a vault from before step 8) admins can't be changed.
    let (carol_key, carol_spki) = crate::pki::generate_admin_key().unwrap();
    let add_carol = || Op::AdminAdd {
        name: "carol".into(),
        spki: carol_spki.clone(),
    };
    assert_eq!(
        ask(&mut a, &mut v, &alice, add_carol()).err(),
        Some(ServiceError::Policy)
    );
    admins::create(
        &mut v,
        &[
            ("alice".into(), alice.cert.clone()),
            ("bob".into(), bob.cert.clone()),
        ],
        NOW,
    )
    .unwrap();
    // Two admins: neither can be removed (no lockout).
    assert_eq!(
        ask(&mut a, &mut v, &alice, Op::AdminRemove("bob".into())).err(),
        Some(ServiceError::Policy)
    );
    // A listed name, a bad name or a bad key can't be added.
    for bad in [
        Op::AdminAdd {
            name: "bob".into(),
            spki: carol_spki.clone(),
        },
        Op::AdminAdd {
            name: "Carol!".into(),
            spki: carol_spki.clone(),
        },
        Op::AdminAdd {
            name: "carol".into(),
            spki: b"junk".to_vec(),
        },
    ] {
        assert_eq!(
            ask(&mut a, &mut v, &alice, bad).err(),
            Some(ServiceError::Policy)
        );
    }
    // Alice asks, bob approves: carol is issued a listed certificate.
    let id = ask(&mut a, &mut v, &alice, add_carol()).unwrap();
    assert!(
        pending(&mut a, &mut v, NOW).unwrap()[0]
            .summary
            .starts_with("add admin carol with key sha256 ")
    );
    assert_eq!(bob.approve(&mut a, &mut v, &id, NOW), Ok(Done::Admins));
    let list = admins::load(&mut v).unwrap().unwrap();
    assert_eq!(list.len(), 3);
    let carol = Admin {
        key: carol_key,
        cert: list[2].cert_der.clone(),
    };
    assert_eq!(
        crate::tls::admin_name(&carol.cert).as_deref(),
        Some("carol")
    );
    // Carol can act; a certificate the CA issued but nobody listed can't.
    v.put(&n("x"), b"1", [0; 32], NOW).unwrap();
    assert!(carol.delete(&mut a, &mut v, "x", NOW).is_ok());
    let stray = Admin::new(&mut v, "dave");
    assert_eq!(
        stray.delete(&mut a, &mut v, "x", NOW).err(),
        Some(ServiceError::AdminAuth)
    );
    // Carol asks for something, then is removed (alice and bob): her
    // signatures stop working at once and her pending request can't be
    // approved.
    let (carols, _) = carol.delete(&mut a, &mut v, "x", NOW + 1).unwrap();
    let id = ask(&mut a, &mut v, &alice, Op::AdminRemove("carol".into())).unwrap();
    assert_eq!(bob.approve(&mut a, &mut v, &id, NOW), Ok(Done::Admins));
    assert_eq!(admins::load(&mut v).unwrap().unwrap().len(), 2);
    assert_eq!(
        carol.delete(&mut a, &mut v, "x", NOW).err(),
        Some(ServiceError::AdminAuth)
    );
    assert_eq!(
        bob.approve(&mut a, &mut v, &carols, NOW),
        Err(ServiceError::AdminAuth)
    );
    assert!(v.get(&n("x"), None).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn one_key_under_two_names_is_one_admin() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let alice2 = alice.alias(&mut v, "alice2");
    let bob = Admin::new(&mut v, "bob");
    v.put(&n("db/pw"), b"x", [0; 32], NOW).unwrap();
    // Without a list both certificates verify, but they are one key.
    let (id, _) = alice.delete(&mut a, &mut v, "db/pw", NOW).unwrap();
    assert_eq!(
        alice2.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::AdminAuth)
    );
    // The list refuses one key under two names, at init and at add.
    let both = [
        ("alice".to_string(), alice.cert.clone()),
        ("alice2".to_string(), alice2.cert.clone()),
    ];
    assert_eq!(
        admins::create(&mut v, &both, NOW).err(),
        Some(ServiceError::Policy)
    );
    admins::create(
        &mut v,
        &[
            ("alice".into(), alice.cert.clone()),
            ("bob".into(), bob.cert.clone()),
        ],
        NOW,
    )
    .unwrap();
    let spki = crate::pki::spki_of_key(&alice.key).unwrap();
    assert_eq!(
        ask(
            &mut a,
            &mut v,
            &bob,
            Op::AdminAdd {
                name: "alice2".into(),
                spki
            }
        )
        .err(),
        Some(ServiceError::Policy)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn replays_and_floods_are_refused() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    for i in 0..=MAX_PENDING_PER_ADMIN {
        v.put(&n(&format!("s/{i}")), b"x", [0; 32], NOW).unwrap();
    }
    // The same signed request twice: one record.
    let op = Op::Delete(n("s/0"));
    let auth = op_auth(&alice, &op);
    let (id, _) = request(&mut a, &mut v, op.clone(), NOW, &auth, NOW).unwrap();
    assert_eq!(
        request(&mut a, &mut v, op.clone(), NOW, &auth, NOW).err(),
        Some(ServiceError::Stale)
    );
    // Still refused once it has been approved and run.
    assert_eq!(
        bob.approve(&mut a, &mut v, &id, NOW),
        Ok(Done::Deleted(n("s/0")))
    );
    v.put(&n("s/0"), b"again", [0; 32], NOW).unwrap();
    assert_eq!(
        request(&mut a, &mut v, op, NOW, &auth, NOW).err(),
        Some(ServiceError::Stale)
    );
    // At most MAX_PENDING_PER_ADMIN pending per admin; others unaffected.
    for i in 1..=MAX_PENDING_PER_ADMIN {
        alice
            .delete(&mut a, &mut v, &format!("s/{i}"), NOW)
            .unwrap();
    }
    assert_eq!(
        alice.delete(&mut a, &mut v, "s/0", NOW + 1).err(),
        Some(ServiceError::TooManyPending)
    );
    assert!(bob.delete(&mut a, &mut v, "s/0", NOW).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_approver_reviews_the_record_itself() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    v.put(&n("db/pw"), b"one", [0; 32], NOW).unwrap();
    v.put(&n("db/pw"), b"two", [0; 32], NOW).unwrap();
    // A read of "latest" is pinned to the version current at request.
    let id = ask(
        &mut a,
        &mut v,
        &alice,
        Op::Get {
            name: n("db/pw"),
            version: None,
        },
    )
    .unwrap();
    let (rec, summary) = record(&mut a, &mut v, &id, NOW).unwrap();
    let p = Pending::decode(&rec).unwrap();
    assert_eq!(p.op_id, id);
    assert_eq!(
        p.op,
        Op::Get {
            name: n("db/pw"),
            version: Some(2)
        }
    );
    assert_eq!(p.requested_by, "alice");
    assert!(summary.contains("version 2"), "{summary}");
    // The hash the approver computes is the one the vault checks.
    let listed = pending(&mut a, &mut v, NOW).unwrap();
    assert_eq!(listed[0].review, review_of(&rec));
    // Unknown and lapsed operations have no record.
    assert_eq!(
        record(&mut a, &mut v, &[9; 16], NOW).err(),
        Some(ServiceError::NotFound)
    );
    assert_eq!(
        record(&mut a, &mut v, &id, NOW + OP_SECS).err(),
        Some(ServiceError::NotFound)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_removed_admins_requests_stay_dead_if_the_name_returns() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    let carol = Admin::new(&mut v, "carol");
    admins::create(
        &mut v,
        &[
            ("alice".into(), alice.cert.clone()),
            ("bob".into(), bob.cert.clone()),
            ("carol".into(), carol.cert.clone()),
        ],
        NOW,
    )
    .unwrap();
    v.put(&n("db/pw"), b"x", [0; 32], NOW).unwrap();
    let (old, _) = carol.delete(&mut a, &mut v, "db/pw", NOW).unwrap();
    let rm = ask(&mut a, &mut v, &alice, Op::AdminRemove("carol".into())).unwrap();
    assert_eq!(bob.approve(&mut a, &mut v, &rm, NOW), Ok(Done::Admins));
    // A different person is added under the old name.
    let (_k, spki) = crate::pki::generate_admin_key().unwrap();
    let add = ask(
        &mut a,
        &mut v,
        &alice,
        Op::AdminAdd {
            name: "carol".into(),
            spki,
        },
    )
    .unwrap();
    assert_eq!(bob.approve(&mut a, &mut v, &add, NOW), Ok(Done::Admins));
    assert_eq!(
        bob.approve(&mut a, &mut v, &old, NOW),
        Err(ServiceError::AdminAuth)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_restore_needs_two_admins_and_rolls_back_under_a_newer_root() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    v.put(&n("db/pw"), b"one", [0; 32], NOW).unwrap();
    let at = v.backup_now(NOW).unwrap();
    v.put(&n("db/pw"), b"two", [0; 32], NOW).unwrap();
    v.put(&n("app/new"), b"later", [0; 32], NOW).unwrap();
    let before = v.root().unwrap().unwrap().body.counter;
    // No such backup: refused at the request.
    assert_eq!(
        ask(&mut a, &mut v, &alice, Op::Restore(at + 1000)),
        Err(ServiceError::Store(crate::store::StoreError::NotFound))
    );
    let id = ask(&mut a, &mut v, &alice, Op::Restore(at)).unwrap();
    let list = pending(&mut a, &mut v, NOW).unwrap();
    assert!(
        list[0]
            .summary
            .starts_with(&format!("restore the database from backup {at}"))
    );
    // Not yet; not by the asker.
    assert_eq!(v.get(&n("db/pw"), None).unwrap().value.as_slice(), b"two");
    assert_eq!(
        alice.approve(&mut a, &mut v, &id, NOW),
        Err(ServiceError::AdminAuth)
    );
    let Ok(Done::Restored(names)) = bob.approve(&mut a, &mut v, &id, NOW) else {
        panic!("not restored");
    };
    // Agents are told to drop every name the vault held before.
    assert!(names.contains(&n("db/pw")) && names.contains(&n("app/new")));
    // Rolled back, under a newer root.
    assert_eq!(v.get(&n("db/pw"), None).unwrap().value.as_slice(), b"one");
    assert_eq!(
        v.get(&n("app/new"), None).err(),
        Some(ServiceError::NotFound)
    );
    // (The pending record and its removal took two roots; the restore
    // is the next.)
    assert_eq!(v.root().unwrap().unwrap().body.counter, before + 3);
    // It serves and takes writes from there, and scrubs clean.
    v.put(&n("db/pw"), b"three", [0; 32], NOW).unwrap();
    v.scrub(NOW).unwrap();
    // The operation is gone with the history it was written in.
    assert!(pending(&mut a, &mut v, NOW).unwrap().is_empty());
    drop(v);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_requester_cancels_their_own_op_and_frees_the_slot() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let alice = Admin::new(&mut v, "alice");
    let bob = Admin::new(&mut v, "bob");
    let alias = alice.alias(&mut v, "alice2");
    for i in 0..=MAX_PENDING_PER_ADMIN {
        v.put(&n(&format!("s/{i}")), b"x", [0; 32], NOW).unwrap();
    }
    let mut ids = Vec::new();
    for i in 0..MAX_PENDING_PER_ADMIN {
        ids.push(
            alice
                .delete(&mut a, &mut v, &format!("s/{i}"), NOW)
                .unwrap()
                .0,
        );
    }
    let last = format!("s/{MAX_PENDING_PER_ADMIN}");
    assert_eq!(
        alice.delete(&mut a, &mut v, &last, NOW).err(),
        Some(ServiceError::TooManyPending)
    );
    // The plain metrics file counts them, with when each was asked.
    let pending_file = || std::fs::read_to_string(dir.join(crate::store::PENDING_FILE)).unwrap();
    assert_eq!(
        pending_file(),
        format!("{NOW}\n").repeat(MAX_PENDING_PER_ADMIN)
    );
    let by = |who: &Admin, v: &mut Vault, id: &[u8; 16], now: u64| {
        cancel(
            v,
            id,
            &who.sign(CANCEL_OP_LABEL, &cancel_op_message(id)),
            now,
        )
    };
    // Only the admin who asked: not another admin, not the same key under
    // another name, not a signature under another label or over another op.
    assert_eq!(by(&bob, &mut v, &ids[0], NOW), Err(ServiceError::AdminAuth));
    assert_eq!(
        by(&alias, &mut v, &ids[0], NOW),
        Err(ServiceError::AdminAuth)
    );
    let wrong_label = alice.sign(APPROVE_OP_LABEL, &cancel_op_message(&ids[0]));
    assert_eq!(
        cancel(&mut v, &ids[0], &wrong_label, NOW),
        Err(ServiceError::AdminAuth)
    );
    let other_op = alice.sign(CANCEL_OP_LABEL, &cancel_op_message(&ids[1]));
    assert_eq!(
        cancel(&mut v, &ids[0], &other_op, NOW),
        Err(ServiceError::AdminAuth)
    );
    // Alice withdraws one: it's gone, nothing ran, and her slot is free.
    assert_eq!(by(&alice, &mut v, &ids[0], NOW), Ok(()));
    assert_eq!(pending_file().lines().count(), MAX_PENDING_PER_ADMIN - 1);
    assert!(v.get(&n("s/0"), None).is_ok());
    assert_eq!(
        by(&alice, &mut v, &ids[0], NOW),
        Err(ServiceError::NotFound)
    );
    assert_eq!(
        bob.approve(&mut a, &mut v, &ids[0], NOW),
        Err(ServiceError::NotFound)
    );
    assert!(alice.delete(&mut a, &mut v, &last, NOW).is_ok());
    // A lapsed op can't be cancelled (it's swept instead).
    assert_eq!(
        by(&alice, &mut v, &ids[1], NOW + OP_SECS),
        Err(ServiceError::NotFound)
    );
    // The others are untouched and still approvable.
    assert_eq!(
        bob.approve(&mut a, &mut v, &ids[1], NOW),
        Ok(Done::Deleted(n("s/1")))
    );
    std::fs::remove_dir_all(dir).unwrap();
}
