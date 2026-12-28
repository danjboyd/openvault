use super::*;
use crate::service;
use crypto::e2e::AgentKemSecret;
use crypto::ident::IdentityKey;
use zeroize::Zeroizing;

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
    let (_s, v) = service::initialise(&dir, 2, 3, NOW - 10, &["vault.test".to_string()]).unwrap();
    (dir, v)
}

const NOW: u64 = 1_800_000_000;

/// An admin key and certificate issued by this vault's CA.
struct Admin {
    key: Zeroizing<Vec<u8>>,
    cert: Vec<u8>,
}

impl Admin {
    fn new(v: &mut Vault) -> Self {
        let (key, spki) = crate::pki::generate_admin_key().unwrap();
        let cert = v.issue_admin("alice", &spki, NOW).unwrap();
        Self { key, cert }
    }

    /// Approve, signing the hostname and tier the record holds.
    fn approve(&self, v: &mut Vault, id: &[u8; 16], fp: &[u8; 32]) -> Result<(), ServiceError> {
        let e = load(v, id).unwrap().unwrap();
        self.approve_as(v, id, fp, &e.hostname, e.max_tier)
    }

    fn approve_as(
        &self,
        v: &mut Vault,
        id: &[u8; 16],
        fp: &[u8; 32],
        hostname: &str,
        tier: Tier,
    ) -> Result<(), ServiceError> {
        let auth = adminsig::sign(
            &self.key,
            &self.cert,
            adminsig::APPROVE_LABEL,
            &adminsig::approve_message(id, fp, hostname, tier, &review_of(v, id)),
        )
        .unwrap();
        Agents::approve(v, id, fp, &auth, NOW)
    }

    fn push(
        &self,
        a: &mut Agents,
        v: &mut Vault,
        text: &[u8],
        at: u64,
    ) -> Result<Vec<SecretName>, ServiceError> {
        let auth = adminsig::sign(
            &self.key,
            &self.cert,
            adminsig::POLICY_LABEL,
            &adminsig::policy_message(at, text),
        )
        .unwrap();
        a.push_policy(v, text, at, &auth, NOW)
    }
}

/// The review hash `pending` shows for `id` (zero if it isn't listed).
fn review_of(v: &mut Vault, id: &[u8; 16]) -> [u8; 32] {
    Agents::new()
        .pending(v, NOW)
        .unwrap()
        .iter()
        .find(|p| p.enrollment_id == *id)
        .map_or([0; 32], |p| p.review)
}

fn fp(h: &Host) -> [u8; 32] {
    adminsig::key_fingerprint(&h.ident.public_key())
}

/// Enroll and approve `host` as `hostname`; returns the enrollment ID.
fn enroll(a: &mut Agents, v: &mut Vault, h: &Host, hostname: &str) -> [u8; 16] {
    let NewEnrollment { id, code, .. } = a.begin(v, hostname, Tier::T1, NOW).unwrap();
    let nonce = a.challenge(id, NOW);
    let ev = h.evidence(code.as_slice());
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(v, &nonce, EvidenceKind::Possession, &sig, &ev, &[], NOW)
            .unwrap(),
        Attest::NeedsApproval
    );
    let pend = a.pending(v, NOW).unwrap();
    let p = pend
        .iter()
        .find(|p| p.enrollment_id == id && p.hostname == hostname)
        .unwrap();
    // Possession only: T3, and the label claims no hardware it can't
    // check (a Secure Enclave key looks the same; docs/m7-plan.md).
    assert_eq!(p.evidence_tier, Some(Tier::T3));
    assert!(
        p.summary.contains("no hardware attestation"),
        "{}",
        p.summary
    );
    assert!(p.summary.ends_with(", T3"), "{}", p.summary);
    Admin::new(v).approve(v, &id, &fp(h)).unwrap();
    id
}

fn renew(a: &mut Agents, v: &mut Vault, h: &Host, id: &[u8; 16]) -> Attest {
    let nonce = a.challenge(*id, NOW);
    let sig = h.sign(id, &nonce, &[]);
    a.attest(v, &nonce, EvidenceKind::Possession, &sig, &[], &[], NOW)
        .unwrap()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one end-to-end scenario")]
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
    let admin = Admin::new(&mut v);
    assert_eq!(
        admin.push(&mut a, &mut v, pol, NOW).unwrap(),
        vec![n("db/password")],
        "agents are told to drop the newly granted name"
    );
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
    // Only the latest live version is served: not a rotated-out one, and
    // nothing once deleted.
    v.put(&n("db/password"), b"hunter3", [0; 32], NOW).unwrap();
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            Some(1),
            "billing",
            "/usr/bin/api",
            NOW
        )
        .unwrap(),
        Fetched::Denied
    ));
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            Some(2),
            "billing",
            "/usr/bin/api",
            NOW
        )
        .unwrap(),
        Fetched::Secret { version: 2, .. }
    ));
    v.delete(&n("db/password"), NOW).unwrap();
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &rid,
            &n("db/password"),
            Some(2),
            "billing",
            "/usr/bin/api",
            NOW
        )
        .unwrap(),
        Fetched::Denied
    ));
    v.put(&n("db/password"), b"hunter4", [0; 32], NOW).unwrap();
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
#[allow(clippy::too_many_lines, reason = "one table of refusals")]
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
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    // A nonce for another enrollment, or a forged one, is refused.
    let mut forged = a.challenge(id, NOW);
    forged[31] ^= 1;
    let sig = h.sign(&id, &forged, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &forged,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    // A nonce from another keeper process (restart) is refused.
    let other = Agents::new().challenge(id, NOW);
    let sig = h.sign(&id, &other, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &other,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    // Right code, signature by a different key.
    let nonce = a.challenge(id, NOW);
    let ev = h.evidence(code.as_slice());
    let sig = Host::new().sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    // Expired code.
    let nonce = a.challenge(id, expires);
    let sig = h.sign(&id, &nonce, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            expires
        )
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
            &[],
            NOW + NONCE_SECS
        )
        .unwrap(),
        Attest::Denied
    );
    // Unknown enrollment.
    let nonce = a.challenge([9; 16], NOW);
    let sig = h.sign(&[9; 16], &nonce, &ev);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    // Approve only works on pending.
    assert_eq!(
        Admin::new(&mut v).approve(&mut v, &id, &fp(&h)),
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
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev,
            &[],
            NOW
        )
        .unwrap(),
        Attest::NeedsApproval
    );
    // A second host with the same code can't replace the keys, and isn't
    // told "submitted" either.
    let h2 = Host::new();
    let ev2 = h2.evidence(code.as_slice());
    let nonce = a.challenge(id, NOW);
    let sig = h2.sign(&id, &nonce, &ev2);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &ev2,
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied,
        "state stays pending with the first host's keys"
    );
    let admin = Admin::new(&mut v);
    // Approving the wrong key's fingerprint is refused.
    assert_eq!(
        admin.approve(&mut v, &id, &fp(&h2)),
        Err(ServiceError::AdminAuth)
    );
    // A signature by a key whose certificate isn't from this CA is refused.
    let foreign = crate::pki::Ca::generate(NOW).unwrap();
    let (k2, s2) = crate::pki::generate_admin_key().unwrap();
    let c2 = foreign.issue_admin("mallory", &s2, NOW).unwrap();
    let forged = adminsig::sign(
        &k2,
        &c2,
        adminsig::APPROVE_LABEL,
        &adminsig::approve_message(&id, &fp(&h), "web03", Tier::T3, &review_of(&mut v, &id)),
    )
    .unwrap();
    assert_eq!(
        Agents::approve(&mut v, &id, &fp(&h), &forged, NOW),
        Err(ServiceError::AdminAuth)
    );
    // An approval for the name the admin meant fails if the record was
    // relabelled (by a frontend rewriting the unsigned ENROLL_BEGIN).
    assert_eq!(
        admin.approve_as(&mut v, &id, &fp(&h), "db-prod", Tier::T3),
        Err(ServiceError::AdminAuth)
    );
    assert_eq!(
        admin.approve_as(&mut v, &id, &fp(&h), "web03", Tier::T1),
        Err(ServiceError::AdminAuth)
    );
    admin.approve(&mut v, &id, &fp(&h)).unwrap();
    assert!(matches!(renew(&mut a, &mut v, &h2, &id), Attest::Denied));
    assert!(matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reserved_policy_and_bad_policy_refused() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let admin = Admin::new(&mut v);
    assert_eq!(
        admin.push(
            &mut a,
            &mut v,
            b"secret \"sys/policy\" { allow host h1 tier T3 }",
            NOW
        ),
        Err(ServiceError::Policy)
    );
    assert_eq!(
        admin.push(&mut a, &mut v, b"nonsense", NOW),
        Err(ServiceError::Policy)
    );
    let p1 = b"secret \"a\" { allow host h1 tier T3 }";
    assert_eq!(admin.push(&mut a, &mut v, p1, NOW).unwrap(), vec![n("a")]);
    // Replaying it (same or older issue time) is refused, as is a future time.
    assert_eq!(
        admin.push(&mut a, &mut v, p1, NOW),
        Err(ServiceError::Stale)
    );
    assert_eq!(
        admin.push(
            &mut a,
            &mut v,
            b"secret \"b\" { }",
            NOW + POLICY_CLOCK_SKEW + 1
        ),
        Err(ServiceError::Stale)
    );
    // So is a stale one held back and applied later.
    let auth = adminsig::sign(
        &admin.key,
        &admin.cert,
        adminsig::POLICY_LABEL,
        &adminsig::policy_message(NOW + 1, b"secret \"b\" { }"),
    )
    .unwrap();
    assert_eq!(
        a.push_policy(
            &mut v,
            b"secret \"b\" { }",
            NOW + 1,
            &auth,
            NOW + 1 + POLICY_CLOCK_SKEW + 1
        ),
        Err(ServiceError::Stale)
    );
    // A signature over different text is refused.
    let auth = adminsig::sign(
        &admin.key,
        &admin.cert,
        adminsig::POLICY_LABEL,
        &adminsig::policy_message(NOW + 1, b"secret \"b\" { }"),
    )
    .unwrap();
    assert_eq!(
        a.push_policy(&mut v, b"secret \"c\" { }", NOW + 1, &auth, NOW),
        Err(ServiceError::AdminAuth)
    );
    // Changing a's grant and adding b reports both.
    assert_eq!(
        admin
            .push(
                &mut a,
                &mut v,
                b"secret \"a\" { }\nsecret \"b\" { }",
                NOW + 2
            )
            .unwrap(),
        vec![n("a"), n("b")]
    );
    // A fresh Agents reloads the stored policy.
    let mut b = Agents::new();
    b.sync(&mut v).unwrap();
    assert!(matches!(b.synced, Synced::Version(_)));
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
        tpm: None,
        review_nonce: [6; 16],
    };
    let b = e.encode().unwrap();
    assert_eq!(Enrollment::decode(&b).unwrap(), e);
    let mut trailing = b.clone();
    trailing.push(0);
    assert!(Enrollment::decode(&trailing).is_err());
    assert!(Enrollment::decode(&b[..b.len() - 1]).is_err());
    // With TPM evidence, suspended.
    let t = Enrollment {
        state: State::Suspended,
        tpm: Some(TpmRecord {
            ek_public: vec![1; 280],
            ak_public: vec![2; 88],
            ek_cert: vec![3; 900],
            golden_mask: 0x395,
            golden: [4; 32],
            checked: Tier::T1,
            seen: Some([5; 32]),
        }),
        ..e.clone()
    };
    let b = t.encode().unwrap();
    assert_eq!(Enrollment::decode(&b).unwrap(), t);
    for n in 0..b.len() {
        assert!(Enrollment::decode(&b[..n]).is_err());
    }
    // An M2 (version 1) record still loads: no TPM part, zero review nonce.
    let mut v1 = vec![1u8];
    let b = e.encode().unwrap();
    let loc_end = b.len() - 1 - 16 - 1; // .. location | nonce | tpm tag
    v1.extend_from_slice(&b[1..=loc_end]);
    let old = Enrollment::decode(&v1).unwrap();
    assert_eq!(old.review_nonce, [0; 16]);
    assert_eq!(old.tpm, None);
    assert_eq!(old.location, Location::Oci);
}

/// A TPM host's renewal: possession alone is a downgrade and refused; a
/// quote that doesn't match the golden PCRs suspends it (tier none, no
/// fetch); an approval signed before the suspension can't lift it; a fresh
/// one adopts the new values. The TPM checks themselves are covered by
/// `tpm_attest` and tools/m3-tpm with real quotes; here the quote is junk.
#[test]
#[allow(clippy::many_single_char_names, reason = "test")]
fn tpm_host_suspends_and_old_approvals_do_not_replay() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let admin = Admin::new(&mut v);
    let id = enroll(&mut a, &mut v, &h, "web01");
    // The approval that was just accepted, kept by a hostile frontend.
    let e = load(&mut v, &id).unwrap().unwrap();
    // Make the record a TPM host's, as a TPM enrollment would have.
    let mut e = e;
    e.tpm = Some(TpmRecord {
        ek_public: vec![1; 10],
        ak_public: vec![2; 10],
        ek_cert: Vec::new(),
        golden_mask: tpm_attest::pcr_mask(),
        golden: [7; 32],
        checked: Tier::T3,
        seen: None,
    });
    save(&mut v, &e, NOW).unwrap();
    assert_eq!(e.tier(), Some(PTier::T3));

    // Possession only: refused, and nothing changes.
    assert_eq!(renew(&mut a, &mut v, &h, &id), Attest::Denied);
    assert_eq!(load(&mut v, &id).unwrap().unwrap().state, State::Active);

    // A quote that fails (here: unparseable) under a valid identity
    // signature suspends the host.
    let tpm_renew = |a: &mut Agents, v: &mut Vault| {
        let nonce = a.challenge(id, NOW);
        let ev = TpmEvidence {
            ident_sig: h.sign(&id, &nonce, &[]),
            quote_attest: vec![0xff; 40],
            quote_sig: vec![0; 10],
        };
        a.attest(
            v,
            &nonce,
            EvidenceKind::TpmQuote,
            &ev.encode().unwrap(),
            &[],
            &[],
            NOW,
        )
        .unwrap()
    };
    assert_eq!(tpm_renew(&mut a, &mut v), Attest::Suspended);
    let s = load(&mut v, &id).unwrap().unwrap();
    assert_eq!(s.state, State::Suspended);
    assert_eq!(s.tier(), None);
    assert_eq!(s.tpm.as_ref().unwrap().seen, Some([0; 32]));
    v.put(&n("db/password"), b"hunter2", [0; 32], NOW).unwrap();
    assert!(matches!(
        a.fetch(
            &mut v,
            &id,
            &[1; 16],
            &n("db/password"),
            None,
            "www",
            "",
            NOW
        )
        .unwrap(),
        Fetched::Denied
    ));
    // Still suspended on the next try; a forged identity signature learns
    // nothing.
    assert_eq!(tpm_renew(&mut a, &mut v), Attest::Suspended);
    let other = Host::new();
    let nonce = a.challenge(id, NOW);
    let ev = TpmEvidence {
        ident_sig: other.sign(&id, &nonce, &[]),
        ..TpmEvidence::default()
    };
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::TpmQuote,
            &ev.encode().unwrap(),
            &[],
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );

    // An approval over the record as it was before the suspension (what a
    // frontend could have kept) is refused.
    let old_review = e.review().unwrap();
    let replay = adminsig::sign(
        &admin.key,
        &admin.cert,
        adminsig::APPROVE_LABEL,
        &adminsig::approve_message(&id, &fp(&h), "web01", Tier::T1, &old_review),
    )
    .unwrap();
    assert_eq!(
        Agents::approve(&mut v, &id, &fp(&h), &replay, NOW),
        Err(ServiceError::AdminAuth)
    );
    // A fresh approval adopts the new measurements.
    admin.approve(&mut v, &id, &fp(&h)).unwrap();
    let r = load(&mut v, &id).unwrap().unwrap();
    assert_eq!(r.state, State::Active);
    let t = r.tpm.unwrap();
    assert_eq!((t.golden, t.seen), ([0; 32], None));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A software-key host can't renew with TPM evidence, and possession
/// evidence with an activation field is refused.
#[test]
#[allow(clippy::many_single_char_names, reason = "test")]
fn evidence_kinds_do_not_mix() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let id = enroll(&mut a, &mut v, &h, "web02");
    let nonce = a.challenge(id, NOW);
    let ev = TpmEvidence {
        ident_sig: h.sign(&id, &nonce, &[]),
        ..TpmEvidence::default()
    };
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::TpmQuote,
            &ev.encode().unwrap(),
            &[],
            &[],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    let sig = h.sign(&id, &nonce, &[]);
    assert_eq!(
        a.attest(
            &mut v,
            &nonce,
            EvidenceKind::Possession,
            &sig,
            &[],
            &[1; 32],
            NOW
        )
        .unwrap(),
        Attest::Denied
    );
    assert!(matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A policy process that can be taken down and brought back.
struct Flaky {
    inner: authz::Local,
    down: std::sync::Arc<core::sync::atomic::AtomicBool>,
}

impl Flaky {
    fn is_down(&self) -> bool {
        self.down.load(core::sync::atomic::Ordering::SeqCst)
    }
}

impl Authorizer for Flaky {
    fn load(&mut self, text: &[u8]) -> Result<Vec<SecretName>, authz::Reject> {
        if self.is_down() {
            // Like a restarted process, it may have lost what it held.
            self.inner = authz::Local::default();
            return Err(authz::Reject::Unavailable);
        }
        self.inner.load(text)
    }

    fn check(&mut self, text: &[u8]) -> Result<Vec<SecretName>, authz::Reject> {
        if self.is_down() {
            return Err(authz::Reject::Unavailable);
        }
        self.inner.check(text)
    }

    fn authorize(
        &mut self,
        name: &SecretName,
        who: &Requester<'_>,
    ) -> Result<Option<policy::Lease>, authz::Reject> {
        if self.is_down() {
            return Err(authz::Reject::Unavailable);
        }
        self.inner.authorize(name, who)
    }
}

#[test]
fn policy_process_failure_denies_and_resyncs() {
    use core::sync::atomic::Ordering;
    let (dir, mut v) = vault();
    let down = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let flaky = Flaky {
        inner: authz::Local::default(),
        down: down.clone(),
    };
    let mut a = Agents::with(Box::new(tpm_attest::Local), Box::new(flaky));
    let h = Host::new();
    let id = enroll(&mut a, &mut v, &h, "web01");
    v.put(&n("db/password"), b"hunter2", [0; 32], NOW).unwrap();
    let admin = Admin::new(&mut v);
    let pol = br#"secret "db/password" { allow host web01 account "billing" tier T3 }"#;
    admin.push(&mut a, &mut v, pol, NOW).unwrap();
    let fetch = |a: &mut Agents, v: &mut Vault| {
        matches!(
            a.fetch(
                v,
                &id,
                &[7; 16],
                &n("db/password"),
                None,
                "billing",
                "",
                NOW
            )
            .unwrap(),
            Fetched::Secret { .. }
        )
    };
    assert!(fetch(&mut a, &mut v));

    // Down: fetches are denied and a push fails without being stored.
    down.store(true, Ordering::SeqCst);
    assert!(!fetch(&mut a, &mut v));
    assert_eq!(
        admin.push(&mut a, &mut v, b"", NOW + 1),
        Err(ServiceError::Policy)
    );
    assert_eq!(a.synced, Synced::Unknown);

    // Back: the keeper reloads the stored policy, which still grants.
    down.store(false, Ordering::SeqCst);
    assert!(fetch(&mut a, &mut v));
    assert!(matches!(a.synced, Synced::Version(_)));
    // And a fresh keeper (restarted set) picks it up from the store.
    let mut b = Agents::new();
    assert!(fetch(&mut b, &mut v));
    // The same push now goes through and denies.
    assert_eq!(
        admin.push(&mut a, &mut v, b"", NOW + 1),
        Ok(vec![n("db/password")])
    );
    assert!(!fetch(&mut a, &mut v));
    assert!(!fetch(&mut b, &mut v));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A clone claim from the frontend suspends the host instead of revoking
/// it (N61): no certificates or secrets until an admin re-approves, and a
/// revoked host stays revoked.
#[test]
fn clone_claim_suspends_and_admin_reapproval_restores() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let id = enroll(&mut a, &mut v, &h, "web01");
    assert!(matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));

    assert!(Agents::suspend(&mut v, &id, NOW).unwrap());
    assert_eq!(load(&mut v, &id).unwrap().unwrap().state, State::Suspended);
    assert!(
        !Agents::suspend(&mut v, &id, NOW).unwrap(),
        "already suspended"
    );
    assert!(!matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));
    let rid = [7; 16];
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
        Fetched::Denied
    ));
    assert!(
        a.pending(&mut v, NOW)
            .unwrap()
            .iter()
            .any(|p| p.enrollment_id == id),
        "listed for review"
    );

    Admin::new(&mut v).approve(&mut v, &id, &fp(&h)).unwrap();
    assert!(matches!(renew(&mut a, &mut v, &h, &id), Attest::Cert(_)));

    Agents::revoke(&mut v, &id, NOW).unwrap();
    assert!(!Agents::suspend(&mut v, &id, NOW).unwrap());
    assert_eq!(load(&mut v, &id).unwrap().unwrap().state, State::Revoked);
    assert!(matches!(
        Agents::suspend(&mut v, &[0xEE; 16], NOW),
        Err(ServiceError::NotFound)
    ));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A self-signed CA certificate, PEM, as an EK CA bundle holds.
fn ca_pem() -> String {
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.self_signed(&kp).unwrap().pem()
}

#[test]
fn ekca_push_is_signed_fresh_and_parses() {
    let (dir, mut v) = vault();
    let admin = Admin::new(&mut v);
    let push = |v: &mut Vault, who: &Admin, bundle: &[u8], at: u64, now: u64| {
        let auth = adminsig::sign(
            &who.key,
            &who.cert,
            adminsig::EKCA_LABEL,
            &adminsig::ekca_message(at, bundle),
        )
        .unwrap();
        Agents::push_ekca(v, bundle, at, &auth, now)
    };
    let one = ca_pem();
    let two = format!("{}{}", ca_pem(), ca_pem());
    // Junk, a PEM block that isn't a certificate, and a damaged one: refused
    // before the signature is even looked at.
    for bad in [
        &b"not pem at all"[..],
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    ] {
        assert_eq!(
            push(&mut v, &admin, bad, NOW, NOW),
            Err(ServiceError::Policy),
            "{bad:?}"
        );
    }
    // A signature under another label, or over another bundle, is refused.
    let other = adminsig::sign(
        &admin.key,
        &admin.cert,
        adminsig::POLICY_LABEL,
        &adminsig::ekca_message(NOW, one.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        Agents::push_ekca(&mut v, one.as_bytes(), NOW, &other, NOW),
        Err(ServiceError::AdminAuth)
    );
    let wrong = adminsig::sign(
        &admin.key,
        &admin.cert,
        adminsig::EKCA_LABEL,
        &adminsig::ekca_message(NOW, two.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        Agents::push_ekca(&mut v, one.as_bytes(), NOW, &wrong, NOW),
        Err(ServiceError::AdminAuth)
    );
    // Outside the clock window either way: stale.
    assert_eq!(
        push(
            &mut v,
            &admin,
            one.as_bytes(),
            NOW - POLICY_CLOCK_SKEW - 1,
            NOW
        ),
        Err(ServiceError::Stale)
    );
    assert_eq!(
        push(
            &mut v,
            &admin,
            one.as_bytes(),
            NOW + POLICY_CLOCK_SKEW + 1,
            NOW
        ),
        Err(ServiceError::Stale)
    );
    // A good one is stored; the same or an older time again is a replay.
    assert_eq!(push(&mut v, &admin, one.as_bytes(), NOW, NOW), Ok(()));
    assert_eq!(ekca(&mut v).unwrap(), one.as_bytes());
    assert_eq!(
        push(&mut v, &admin, two.as_bytes(), NOW, NOW),
        Err(ServiceError::Stale)
    );
    assert_eq!(
        push(&mut v, &admin, two.as_bytes(), NOW - 1, NOW),
        Err(ServiceError::Stale)
    );
    // A newer one replaces it; an empty bundle (trust no EK CA) is allowed.
    assert_eq!(
        push(&mut v, &admin, two.as_bytes(), NOW + 1, NOW + 1),
        Ok(())
    );
    assert_eq!(ekca(&mut v).unwrap(), two.as_bytes());
    assert_eq!(push(&mut v, &admin, b"", NOW + 2, NOW + 2), Ok(()));
    assert!(ekca(&mut v).unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Makes the `quote` field for a nonce and evidence.
type Quote<'a> = &'a dyn Fn(&[u8; 32], &[u8]) -> Vec<u8>;

#[test]
fn malformed_evidence_is_denied_and_revoke_is_idempotent() {
    let (dir, mut v) = vault();
    let mut a = Agents::new();
    let h = Host::new();
    let NewEnrollment { id, code, .. } = a.begin(&mut v, "web02", Tier::T1, NOW).unwrap();
    let ev = h.evidence(code.as_slice());
    let mut try_once = |kind, quote: Quote<'_>, ev: &[u8], act: &[u8]| {
        let nonce = a.challenge(id, NOW);
        a.attest(&mut v, &nonce, kind, &quote(&nonce, ev), ev, act, NOW)
            .unwrap()
    };
    let signed = |nonce: &[u8; 32], ev: &[u8]| h.sign(&id, nonce, ev);
    let junk = |_: &[u8; 32], _: &[u8]| vec![1u8; 40];
    // MDM attestation isn't accepted at all; TPM evidence that doesn't
    // parse is refused before anything else.
    assert_eq!(
        try_once(EvidenceKind::MdmAttestation, &signed, &ev, &[]),
        Attest::Denied
    );
    assert_eq!(
        try_once(EvidenceKind::TpmQuote, &junk, &ev, &[]),
        Attest::Denied
    );
    // Possession with an activation, with a trailing TPM part, or cut
    // short: denied, even though correctly signed.
    assert_eq!(
        try_once(EvidenceKind::Possession, &signed, &ev, b"x"),
        Attest::Denied
    );
    let mut long = ev.clone();
    long.extend_from_slice(b"tpm part");
    assert_eq!(
        try_once(EvidenceKind::Possession, &signed, &long, &[]),
        Attest::Denied
    );
    assert_eq!(
        try_once(EvidenceKind::Possession, &signed, &ev[..ev.len() - 1], &[]),
        Attest::Denied
    );
    // None of that used up the code: the real evidence still enrolls.
    assert_eq!(
        try_once(EvidenceKind::Possession, &signed, &ev, &[]),
        Attest::NeedsApproval
    );
    Admin::new(&mut v).approve(&mut v, &id, &fp(&h)).unwrap();
    // Revoking twice is fine, and the host stays revoked; an unknown ID is
    // NotFound.
    assert_eq!(Agents::revoke(&mut v, &id, NOW), Ok(()));
    assert_eq!(Agents::revoke(&mut v, &id, NOW), Ok(()));
    assert_eq!(renew(&mut a, &mut v, &h, &id), Attest::Revoked);
    assert_eq!(
        Agents::revoke(&mut v, &[9; 16], NOW),
        Err(ServiceError::NotFound)
    );
    std::fs::remove_dir_all(dir).unwrap();
}
