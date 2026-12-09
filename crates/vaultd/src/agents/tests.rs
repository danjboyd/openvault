use super::*;
use crate::service;
use crypto::e2e::AgentKemSecret;
use crypto::ident::IdentityKey;

struct Host {
    ident: IdentityKey,
    kem: AgentKemSecret,
}

impl Host {
    fn new() -> Self {
        Self {
            ident: IdentityKey::generate().unwrap(),
            kem: AgentKemSecret::generate().unwrap(),
        }
    }

    fn evidence(&self, code: &[u8]) -> Vec<u8> {
        let mut ev = code.to_vec();
        ev.extend_from_slice(&self.ident.public_key());
        ev.extend_from_slice(&self.kem.public_key().unwrap());
        ev
    }

    fn sign(&self, id: &[u8; 16], nonce: &[u8; 32], evidence: &[u8]) -> Vec<u8> {
        let mut t = id.to_vec();
        t.extend_from_slice(nonce);
        t.extend_from_slice(&sha512_256(&[evidence]));
        self.ident.sign(ATTEST_LABEL, &t).unwrap()
    }
}

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

fn vault() -> (std::path::PathBuf, Vault) {
    let r: [u8; 8] = crypto::rng::array();
    let dir = std::env::temp_dir().join(format!("ov-agents-{}", u64::from_be_bytes(r)));
    let (_s, v) = service::initialise(&dir, 2, 3, 1, &["vault.test".to_string()]).unwrap();
    (dir, v)
}

const NOW: u64 = 1_800_000_000;

/// Enroll and approve `host` as `hostname`; returns the enrollment ID.
fn enroll(a: &mut Agents, v: &mut Vault, h: &Host, hostname: &str) -> [u8; 16] {
    let NewEnrollment { id, code, .. } = a.begin(v, hostname, Tier::T1, NOW).unwrap();
    let nonce = a.challenge(id, NOW);
    let ev = h.evidence(code.as_slice());
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::NeedsApproval
    );
    let pend = Agents::pending(v).unwrap();
    assert!(
        pend.iter()
            .any(|p| p.enrollment_id == id && p.hostname == hostname)
    );
    Agents::approve(v, &id, NOW).unwrap();
    id
}

fn renew(a: &mut Agents, v: &mut Vault, h: &Host, id: &[u8; 16]) -> Attest {
    let nonce = a.challenge(*id, NOW);
    let sig = h.sign(id, &nonce, &[]);
    a.attest(v, &nonce, EvidenceKind::Possession, &sig, &[], NOW)
        .unwrap()
}

#[test]
fn enroll_approve_renew_fetch_revoke() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let id = enroll(&mut a, &mut v, &h, "web01");

    let Attest::Cert(der) = renew(&mut a, &mut v, &h, &id) else {
        panic!("no certificate");
    };
    assert_eq!(
        crate::tls::agent_id(&der),
        Some(id),
        "certificate names the enrollment"
    );

    v.put(&n("db/password"), b"hunter2", [0; 32], NOW).unwrap();
    // No policy yet: default deny.
    let rid = [7u8; 16];
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            None,
            "billing",
            "/usr/bin/api",
            NOW
        )
        .unwrap(),
        Fetched::Denied
    ));
    let pol = br#"secret "db/password" { allow host web01 account "billing" tier T3 lease soft 10m hard 1h }"#;
    a.push_policy(&mut v, pol, NOW).unwrap();
    match a
        .fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            None,
            "billing",
            "/usr/bin/api",
            NOW,
        )
        .unwrap()
    {
        Fetched::Secret {
            version,
            wrapped,
            soft_expiry,
            hard_expiry,
        } => {
            assert_eq!((soft_expiry, hard_expiry), (NOW + 600, NOW + 3600));
            let ctx = e2e::Context {
                request_id: &rid,
                enrollment_id: &id,
                name: "db/password",
                version,
            };
            let pt = e2e::open_from_vault(&h.kem, &ctx, &wrapped).unwrap();
            assert_eq!(pt.as_slice(), b"hunter2");
            // Bound to the request: another request ID can't open it.
            let other = e2e::Context {
                request_id: &[8u8; 16],
                ..ctx
            };
            assert!(e2e::open_from_vault(&h.kem, &other, &wrapped).is_err());
        }
        other => panic!("{other:?}"),
    }
    // Wrong account: denied by the vault.
    assert!(matches!(
        a.fetch(&mut v, &id, &rid, &n("db/password"), None, "root", "", NOW)
            .unwrap(),
        Fetched::Denied
    ));
    // Reserved names are never served.
    assert!(matches!(
        a.fetch(&mut v, &id, &rid, &n(POLICY_NAME), None, "billing", "", NOW)
            .unwrap(),
        Fetched::Denied
    ));

    Agents::revoke(&mut v, &id, NOW).unwrap();
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            None,
            "billing",
            "",
            NOW
        )
        .unwrap(),
        Fetched::Revoked
    ));
    assert_eq!(renew(&mut a, &mut v, &h, &id), Attest::Revoked);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn bad_enrollments_are_denied() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let NewEnrollment { id, code, expires } = a.begin(&mut v, "web02", Tier::T3, NOW).unwrap();

    // Wrong code.
    let nonce = a.challenge(id, NOW);
    let ev = h.evidence(&[0u8; CODE_LEN]);
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::Denied
    );
    // Nonce is single use.
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::Denied
    );
    // Right code, signature by a different key.
    let nonce = a.challenge(id, NOW);
    let ev = h.evidence(code.as_slice());
    let sig = Host::new().sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::Denied
    );
    // Expired code.
    let nonce = a.challenge(id, expires);
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, expires)
            .unwrap(),
        Attest::Denied
    );
    // Stale nonce.
    let nonce = a.challenge(id, NOW);
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            NOW + NONCE_SECS
        )
        .unwrap(),
        Attest::Denied
    );
    // Unknown enrollment.
    let nonce = a.challenge([9; 16], NOW);
    let sig = h.sign(&[9; 16], &nonce, &ev);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::Denied
    );
    // Pending hosts get no certificate; approve only works on pending.
    assert_eq!(
        Agents::approve(&mut v, &id, NOW),
        Err(ServiceError::NotFound)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn code_is_single_use() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let NewEnrollment { id, code, .. } = a.begin(&mut v, "web03", Tier::T3, NOW).unwrap();
    let ev = h.evidence(code.as_slice());
    let nonce = a.challenge(id, NOW);
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev, NOW)
            .unwrap(),
        Attest::NeedsApproval
    );
    // A second host with the same code can't replace the keys.
    let h2 = Host::new();
    let ev2 = h2.evidence(code.as_slice());
    let nonce = a.challenge(id, NOW);
    let sig = h2.sign(&id, &nonce, &ev2);
    assert_eq!(
        a.attest(&mut v, &nonce, EvidenceKind::Possession, &sig, &ev2, NOW)
            .unwrap(),
        Attest::NeedsApproval,
        "state stays pending with the first host's keys"
    );
    Agents::approve(&mut v, &id, NOW).unwrap();
    assert!(matches!(renew(&mut a, &mut v, &h2, &id), Attest::Denied));
    assert!(matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reserved_policy_and_bad_policy_refused() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    assert_eq!(
        a.push_policy(
            &mut v,
            b"secret \"sys/policy\" { allow host h1 tier T3 }",
            NOW
        ),
        Err(ServiceError::Policy)
    );
    assert_eq!(
        a.push_policy(&mut v, b"nonsense", NOW),
        Err(ServiceError::Policy)
    );
    assert_eq!(a.push_policy(&mut v, b"secret \"a\" { }", NOW).unwrap(), 1);
    // A fresh Agents reloads the stored policy.
    let mut b = Agents::new();
    assert!(b.current_policy(&mut v).unwrap().is_some());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn enrollment_record_round_trips_and_rejects_junk() {
    let e = Enrollment {
        id: [1; 16],
        hostname: "h1".into(),
        max_tier: Tier::T2,
        state: State::Active,
        code_hash: [2; 32],
        code_expires: 5,
        identity: vec![4; 65],
        kem: vec![5; e2e::PUBLIC_KEY_LEN],
        location: Location::Oci,
    };
    let b = e.encode().unwrap();
    assert_eq!(Enrollment::decode(&b).unwrap(), e);
    let mut trailing = b.clone();
    trailing.push(0);
    assert!(Enrollment::decode(&trailing).is_err());
    assert!(Enrollment::decode(&b[..b.len() - 1]).is_err());
}
