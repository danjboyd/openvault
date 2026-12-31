//! M2 acceptance (spec § Milestones): "Fetch from a Rust app in under 1 ms on
//! cache hit; caller identity enforced; cache purge on INVALIDATE." Plus
//! revocation reaching a connected agent.
//!
//! Everything runs in this process: vaultd's keeper state behind the real
//! hybrid-TLS frontend, a really enrolled agent, its local socket, and the
//! Rust client.
// The Unix socket and peer credentials; Windows is checked on the host
// (docs/m5-plan.md W4).
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test"
)]

use openvault_agent::identity::Identity;
use openvault_agent::link::{self, Server};
use openvault_agent::{Agent, AgentError, local};
use proto::SecretName;
use proto::vault::{
    AdminApproveOp, AdminById, AdminEnrollApproval, AdminEnrollBegin, AdminPolicyPush, AdminSimple,
    ErrorCode, Tier, VaultMsg,
};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vaultd::admin::State;
use vaultd::adminseal::KeeperPub;
use vaultd::tls::{self, Client, Hub};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn wait_for(what: &str, f: impl Fn() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn admin_call(c: &mut Client, m: &VaultMsg) -> VaultMsg {
    c.call(m).unwrap()
}

/// A sealed, signed put (or rotate) from the admin `(key, cert)`.
fn put(
    k: &KeeperPub,
    (key, cert): (&[u8], &[u8]),
    t: u64,
    rotate: bool,
    rid: u8,
    name: &str,
    v: &[u8],
) -> VaultMsg {
    let m =
        vaultd::adminseal::put_message(k, [rid; 16], SecretName::new(name).unwrap(), v, t, rotate)
            .unwrap();
    vaultd::adminseal::signed_with(key, cert, m).unwrap()
}

#[test]
fn m2_acceptance() {
    scenario(None);
}

/// The same scenario with the identity in a "Secure Enclave": the macOS
/// path (M7) through `vault-fake-se-helper`, the helper's stand-in.
#[test]
fn m7_acceptance_secure_enclave_helper() {
    scenario(Some(Path::new(env!("CARGO_BIN_EXE_vault-fake-se-helper"))));
}

/// The point seen at enrollment is pinned: a helper (or key blob)
/// answering for another key is refused at load, before any TLS.
#[test]
fn m7_secure_enclave_point_is_pinned() {
    let helper = Path::new(env!("CARGO_BIN_EXE_vault-fake-se-helper"));
    let r: [u8; 8] = crypto::rng::array();
    let dir = std::env::temp_dir().join(format!("ov-m7-pin-{}", u64::from_be_bytes(r)));
    let ident = Identity::generate_se([9; 16], helper, &dir).unwrap();
    ident.save(&dir).unwrap();
    drop(ident);
    assert!(Identity::load(&dir).is_ok(), "reload with the same key");
    let mut other = std::fs::read(dir.join("se-point")).unwrap();
    other[64] ^= 1;
    std::fs::write(dir.join("se-point"), &other).unwrap();
    assert!(
        matches!(Identity::load(&dir), Err(AgentError::State(m)) if m.contains("point changed")),
        "a different point must be refused"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::arithmetic_side_effects,
    reason = "one end-to-end scenario"
)]
fn scenario(se_helper: Option<&Path>) {
    let t = now();
    let r: [u8; 8] = crypto::rng::array();
    let tag = u64::from_be_bytes(r);
    let dir = std::env::temp_dir().join(format!("ov-m2-{tag}-{}", se_helper.is_some()));
    let (_shares, mut vault) =
        vaultd::service::initialise(&dir, 2, 3, t, &["vault.test".to_string()]).unwrap();
    let read = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let ca_der = read(vaultd::service::CA_CERT);
    let kp = KeeperPub::load(&dir).unwrap();
    let (akey, spki) = vaultd::pki::generate_admin_key().unwrap();
    let acert = vault.issue_admin("alice", &spki, t).unwrap();
    let (bkey, bspki) = vaultd::pki::generate_admin_key().unwrap();
    let bcert = vault.issue_admin("bob", &bspki, t).unwrap();

    // vaultd: keeper state behind the hybrid-TLS frontend.
    let state = Arc::new(Mutex::new(State::Unsealed(
        vault,
        vaultd::agents::Agents::new(),
    )));
    let hub = Arc::new(Hub::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let scfg = tls::server_config(
        &ca_der,
        &read(vaultd::service::TLS_CERT),
        &read(vaultd::service::TLS_KEY),
    )
    .unwrap();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let (scfg, st, hub) = (scfg.clone(), state.clone(), hub.clone());
            std::thread::spawn(move || {
                let _ = tls::serve(tcp.unwrap(), scfg, &st, &hub, now);
            });
        }
    });
    let mut admin = Client::connect(
        TcpStream::connect(addr).unwrap(),
        tls::client_config(&ca_der, &acert, &akey).unwrap(),
        "vault.test",
    )
    .unwrap();

    // Who this test process is, as the agent will see it.
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    let me = sandbox::user_name(sandbox::peer_cred(&a).unwrap().uid).unwrap();
    let app_rule = if cfg!(target_os = "linux") {
        let exe = std::env::current_exe().unwrap();
        format!(" app {:?}", exe.to_str().unwrap())
    } else {
        // No executable path off Linux (agent::caller): match the account only.
        String::new()
    };
    let policy = format!(
        "secret \"app/key\" {{\n allow host web01 account {me:?}{app_rule} tier T3\n lease soft 5m hard 1h\n}}\n\
         secret \"app/other\" {{\n allow host web01 account {me:?} app \"/usr/bin/someone-else\" tier T3\n}}\n"
    );
    let VaultMsg::AdminPendingOp(op) = admin_call(
        &mut admin,
        &VaultMsg::AdminPolicyPush(AdminPolicyPush {
            request_id: [1; 16],
            issued_at: t,
            auth: vaultd::adminsig::sign(
                &akey,
                &acert,
                vaultd::adminsig::POLICY_LABEL,
                &vaultd::adminsig::policy_message(t, policy.as_bytes()),
            )
            .unwrap(),
            policy: policy.into_bytes(),
        }),
    ) else {
        panic!("policy push is not pending");
    };
    // Bob, a second admin, approves it (two-person, M3 step 6).
    let mut bob = Client::connect(
        TcpStream::connect(addr).unwrap(),
        tls::client_config(&ca_der, &bcert, &bkey).unwrap(),
        "vault.test",
    )
    .unwrap();
    let VaultMsg::AdminOpList(list) = admin_call(
        &mut bob,
        &VaultMsg::AdminOpsPending(AdminSimple {
            request_id: [1; 16],
        }),
    ) else {
        panic!("no op list");
    };
    let review = list.entries.first().unwrap().review;
    assert!(matches!(
        admin_call(
            &mut bob,
            &VaultMsg::AdminApprove(AdminApproveOp {
                request_id: [1; 16],
                op_id: op.op_id,
                review,
                auth: vaultd::adminsig::sign(
                    &bkey,
                    &bcert,
                    vaultd::ops::APPROVE_OP_LABEL,
                    &vaultd::ops::approve_op_message(&op.op_id, &review),
                )
                .unwrap(),
            })
        ),
        VaultMsg::AdminOk(_)
    ));
    assert!(matches!(
        admin_call(
            &mut admin,
            &put(&kp, (&akey, &acert), t, false, 2, "app/key", b"v1")
        ),
        VaultMsg::AdminOk(_)
    ));
    assert!(matches!(
        admin_call(
            &mut admin,
            &put(&kp, (&akey, &acert), t, false, 3, "app/other", b"x")
        ),
        VaultMsg::AdminOk(_)
    ));

    // Enrollment: admin issues a code, the host submits keys, admin approves.
    let VaultMsg::AdminEnrollCode(code) = admin_call(
        &mut admin,
        &vaultd::adminseal::signed_with(
            &akey,
            &acert,
            VaultMsg::AdminEnrollBegin(AdminEnrollBegin {
                request_id: [4; 16],
                hostname: "web01".into(),
                max_tier: Tier::T3,
                issued_at: t,
                auth: vaultd::adminseal::unsigned(),
            }),
        )
        .unwrap(),
    ) else {
        panic!("no enrollment code");
    };
    let server = Server {
        addr: addr.to_string(),
        name: "vault.test".into(),
        ca_der: ca_der.clone(),
        ..Server::default()
    };
    let state_dir = dir.join("agent-state");
    let ident = match se_helper {
        Some(h) => Identity::generate_se(code.enrollment_id, h, &state_dir).unwrap(),
        None => Identity::generate(code.enrollment_id).unwrap(),
    };
    assert_eq!(ident.ident.is_hardware(), se_helper.is_some());
    ident.save(&state_dir).unwrap();
    assert_eq!(
        link::enroll(&server, &ident, code.code.expose()),
        Err(AgentError::Refused(ErrorCode::NEEDS_APPROVAL))
    );
    assert_eq!(
        link::renew(&server, &ident),
        Err(AgentError::Refused(ErrorCode::NEEDS_APPROVAL)),
        "no certificate before approval"
    );
    let fp = vaultd::adminsig::key_fingerprint(&ident.ident.public_key());
    let VaultMsg::AdminEnrollList(list) = admin_call(
        &mut admin,
        &VaultMsg::AdminEnrollPending(proto::vault::AdminSimple {
            request_id: [6; 16],
        }),
    ) else {
        panic!("no pending list");
    };
    let review = list
        .entries
        .iter()
        .find(|e| e.enrollment_id == code.enrollment_id)
        .unwrap()
        .review;
    assert!(matches!(
        admin_call(
            &mut admin,
            &VaultMsg::AdminEnrollApprove(AdminEnrollApproval {
                request_id: [5; 16],
                id: code.enrollment_id,
                key_fingerprint: fp,
                auth: vaultd::adminsig::sign(
                    &akey,
                    &acert,
                    vaultd::adminsig::APPROVE_LABEL,
                    &vaultd::adminsig::approve_message(
                        &code.enrollment_id,
                        &fp,
                        "web01",
                        Tier::T3,
                        &review,
                    ),
                )
                .unwrap(),
            })
        ),
        VaultMsg::AdminOk(_)
    ));

    // The agent, reloaded from its state directory as a restart would.
    let reloaded = Identity::load(&state_dir).unwrap();
    assert_eq!(reloaded.ident.public_key(), ident.ident.public_key());
    drop(ident);
    let agent = Agent::new(server, reloaded).unwrap();
    let sock = dir.join("agent.sock");
    let l = local::bind(&sock).unwrap();
    let ag = agent.clone();
    std::thread::spawn(move || local::serve(&l, &ag));
    let c = vault_client::Client::connect(&sock).unwrap();
    c.ping().unwrap();
    // A fetch the moment the agent starts, before its vault connection is
    // up (a package upgrade restarting it): the cache miss waits for the
    // connection rather than being refused.
    assert!(!agent.is_connected());
    let sup = agent.clone();
    std::thread::spawn(move || sup.supervise());

    // Cache miss, then the timed cache hits.
    let s = c.fetch("app/key").unwrap();
    assert!(agent.is_connected());
    assert!(s.expose(|b| b == b"v1"));
    assert_eq!(s.version(), 1);
    assert_eq!(agent.cached(), 1);
    let mut times = Vec::with_capacity(2000);
    for _ in 0..2000 {
        let start = Instant::now();
        let s = c.fetch("app/key").unwrap();
        times.push(start.elapsed());
        assert_eq!(s.version(), 1);
    }
    times.sort();
    let (p50, p99) = (times[times.len() / 2], times[times.len() * 99 / 100]);
    eprintln!("cache hit: p50 {p50:?}, p99 {p99:?}");
    assert!(
        p50 < Duration::from_millis(1),
        "cache hit p50 {p50:?} is not under 1 ms"
    );

    // Caller identity enforced: a secret granted to another executable.
    assert_eq!(
        c.fetch("app/other").unwrap_err(),
        vault_client::Error::Refused(ErrorCode::DENIED.0)
    );
    assert_eq!(
        c.fetch("app/missing").unwrap_err(),
        vault_client::Error::Refused(ErrorCode::DENIED.0),
        "no policy, so denied (not found is not revealed)"
    );

    // Rotate: the vault pushes INVALIDATE; the agent drops the entry at once.
    assert!(matches!(
        admin_call(
            &mut admin,
            &put(&kp, (&akey, &acert), t, true, 6, "app/key", b"v2")
        ),
        VaultMsg::AdminOk(_)
    ));
    wait_for("cache purge", || agent.cached() == 0);
    let s = c.fetch("app/key").unwrap();
    assert!(s.expose(|b| b == b"v2"));
    assert_eq!(s.version(), 2);

    // Revoke: pushed to the connected agent, which purges and refuses.
    assert!(matches!(
        admin_call(
            &mut admin,
            &vaultd::adminseal::signed_with(
                &akey,
                &acert,
                VaultMsg::AdminEnrollRevoke(AdminById {
                    request_id: [7; 16],
                    id: code.enrollment_id,
                    issued_at: t,
                    auth: vaultd::adminseal::unsigned(),
                }),
            )
            .unwrap()
        ),
        VaultMsg::AdminOk(_)
    ));
    wait_for("revocation", || agent.is_revoked());
    assert_eq!(agent.cached(), 0);
    assert_eq!(
        c.fetch("app/key").unwrap_err(),
        vault_client::Error::Refused(ErrorCode::REVOKED.0)
    );
    agent.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
