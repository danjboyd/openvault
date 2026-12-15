//! The helper protocol against an in-process stand-in (the real helper is
//! Swift and needs a Secure Enclave; `vault-fake-se-helper` is the same
//! stand-in as a program, for whole-agent runs).
#![allow(clippy::unwrap_used, reason = "tests")]

use super::*;
use crate::broker::{read_frame, write_frame};
use crypto::ident::IdentityKey;
use std::os::unix::net::UnixStream;

/// Serve `key` and `seed` like the helper: `POINT`, `SEED` once, `SIGN_MSG`;
/// anything else ends the session.
fn fake(mut s: UnixStream, key: &IdentityKey, seed: &[u8]) {
    let mut given = false;
    let point = key.public_key();
    let mut w = s.try_clone().unwrap();
    while let Ok(Some((op, body))) = read_frame(&mut s) {
        let out = match op {
            OP_POINT if body.is_empty() => point.clone(),
            OP_SEED if body.is_empty() && !given => {
                given = true;
                seed.to_vec()
            }
            OP_SIGN_MSG if !body.is_empty() && !signable(&body) => {
                write_frame(&mut w, 3, &[]).unwrap();
                continue;
            }
            OP_SIGN_MSG if !body.is_empty() => key.sign_der_raw(&body).unwrap(),
            _ => return,
        };
        write_frame(&mut w, OK, &out).unwrap();
    }
}

fn session(key: IdentityKey, seed: Vec<u8>) -> Conn {
    let (a, b) = UnixStream::pair().unwrap();
    std::thread::spawn(move || fake(b, &key, &seed));
    let w = a.try_clone().unwrap();
    Conn::from_streams(Box::new(a), Box::new(w))
}

#[test]
fn point_seed_and_signatures_through_the_helper() {
    let key = IdentityKey::generate().unwrap();
    let want: [u8; 65] = key.public_key().try_into().unwrap();
    let mut c = session(key, vec![7u8; 32]);
    let point = c.point().unwrap();
    assert_eq!(point, want);
    assert_eq!(c.seed().unwrap().as_slice(), &[7u8; 32]);
    let k = SeKey::new(c, point, PathBuf::from("/fake"));
    // A TLS 1.3 CertificateVerify content, signed as it is.
    let msg = &tls_content(32);
    let sig = k
        .sign_msg(msg, |s| {
            crypto::ident::verify_der_raw(&point, msg, s).is_ok()
        })
        .unwrap();
    assert!(crypto::ident::verify_der_raw(&point, msg, &sig).is_ok());
    // An identity signature: the helper signs the framed input, and the
    // result verifies as an ordinary `crypto::ident` signature.
    let input = crypto::ident::signing_input("attest", b"nonce").unwrap();
    let sig = k
        .sign_msg(&input, |s| {
            crypto::ident::verify(&point, "attest", b"nonce", s).is_ok()
        })
        .unwrap();
    assert!(crypto::ident::verify(&point, "attest", b"nonce", &sig).is_ok());
}

fn tls_content(hash_len: usize) -> Vec<u8> {
    let mut m = vec![0x20u8; 64];
    m.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    m.extend_from_slice(&vec![0xab; hash_len]);
    m
}

#[test]
fn only_what_the_agent_signs_is_signable() {
    assert!(signable(
        &crypto::ident::signing_input("attest", b"x").unwrap()
    ));
    assert!(signable(&crypto::ident::signing_input("a", b"").unwrap()));
    assert!(signable(&tls_content(32)));
    assert!(signable(&tls_content(48)));
    assert!(!signable(&tls_content(20)), "no such TLS 1.3 hash");
    assert!(!signable(b"any message at all"));
    assert!(!signable(b"openvault/ident/v1"), "no label length");
    assert!(!signable(b"openvault/ident/v1\x00\x00msg"), "empty label");
    assert!(
        !signable(b"openvault/ident/v1\x00\x09short"),
        "label longer than input"
    );
    let mut server = tls_content(32);
    server[64..97].copy_from_slice(b"TLS 1.3, server CertificateVerify");
    assert!(!signable(&server), "the server's context is not ours");
}

#[test]
fn the_helper_refuses_other_messages_and_the_session_goes_on() {
    let mut c = session(IdentityKey::generate().unwrap(), vec![0u8; 32]);
    assert!(matches!(
        c.sign_msg(b"attacker-chosen bytes"),
        Err(AgentError::Crypto)
    ));
    assert!(c.sign_msg(&tls_content(32)).is_ok());
}

#[test]
fn the_seed_is_given_once_and_the_session_then_ends() {
    let mut c = session(IdentityKey::generate().unwrap(), vec![1u8; 32]);
    c.seed().unwrap();
    assert!(matches!(c.seed(), Err(AgentError::State(_))));
}

#[test]
fn a_helper_answering_for_another_key_is_caught() {
    let enrolled = IdentityKey::generate().unwrap();
    let point: [u8; 65] = enrolled.public_key().try_into().unwrap();
    // The helper signs with a different key than the one enrolled.
    let c = session(IdentityKey::generate().unwrap(), vec![0u8; 32]);
    let k = SeKey::new(c, point, PathBuf::from("/fake"));
    let msg = &tls_content(48);
    let r = k.sign_msg(msg, |s| {
        crypto::ident::verify_der_raw(&point, msg, s).is_ok()
    });
    assert!(matches!(r, Err(AgentError::Crypto)));
}

#[test]
fn empty_messages_are_not_sent() {
    let mut c = session(IdentityKey::generate().unwrap(), vec![0u8; 32]);
    assert!(matches!(c.sign_msg(b""), Err(AgentError::Crypto)));
    // The session is still usable.
    c.point().unwrap();
}

#[test]
fn a_relative_helper_path_is_refused() {
    let r = Conn::spawn(Path::new("vault-se-helper"), Path::new("/tmp"));
    assert!(matches!(r, Err(AgentError::State(m)) if m.contains("absolute")));
    let r = create(Path::new("bin/vault-se-helper"), Path::new("/tmp"), b"s");
    assert!(matches!(r, Err(AgentError::State(m)) if m.contains("absolute")));
}

#[test]
fn a_missing_helper_is_a_state_error() {
    let r = Conn::spawn(Path::new("/nonexistent/vault-se-helper"), Path::new("/tmp"));
    assert!(matches!(r, Err(AgentError::State(_))));
    let r = create(
        Path::new("/nonexistent/vault-se-helper"),
        Path::new("/tmp"),
        b"s",
    );
    assert!(matches!(r, Err(AgentError::State(_))));
}

#[test]
fn an_exited_helper_is_seen_as_ended() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ov-se-ended-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let helper = dir.join("helper");
    // Stands in for a helper that serves a moment, then dies.
    std::fs::write(&helper, "#!/bin/sh\nsleep 1\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut c = Conn::spawn(&helper, &dir).unwrap();
    assert!(!c.ended());
    let k = SeKey::new(c, [4u8; 65], helper.clone());
    let start = std::time::Instant::now();
    while !k.helper_ended() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "helper not seen as ended"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    drop(k);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_session_over_streams_never_ends_by_itself() {
    let mut c = session(IdentityKey::generate().unwrap(), vec![1u8; 32]);
    assert!(!c.ended());
}
