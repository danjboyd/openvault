use super::*;

// Recorded from swtpm 0.7.1 (crates/proto/tests/fixtures/tpm, DECISIONS N17).
const FX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../proto/tests/fixtures/tpm/");
fn fx(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FX}{name}")).unwrap()
}
/// 2026-12-11, after the fixture certificates' notBefore.
const NOW: u64 = 1_797_000_000;

fn tpmt(tpm2b: &[u8]) -> Vec<u8> {
    tpm2b[2..].to_vec()
}

fn quote_evidence() -> TpmEvidence {
    TpmEvidence {
        quote_attest: fx("quote.msg"),
        quote_sig: fx("quote.sig"),
        ..TpmEvidence::default()
    }
}

fn nonce() -> [u8; 32] {
    fx("nonce.bin").try_into().unwrap()
}

#[test]
fn recorded_quote_verifies() {
    let q = verify_quote(&nonce(), &tpmt(&fx("ak.pub")), &quote_evidence()).unwrap();
    assert_eq!(q.mask, pcr_mask());
}

#[test]
fn quote_refused_for_other_nonce_key_or_bytes() {
    let ak = tpmt(&fx("ak.pub"));
    let mut n = nonce();
    n[0] ^= 1;
    assert_eq!(verify_quote(&n, &ak, &quote_evidence()), Err(Reject::Quote));
    let mut ev = quote_evidence();
    let last = ev.quote_attest.len() - 1;
    ev.quote_attest[last] ^= 1;
    assert_eq!(verify_quote(&nonce(), &ak, &ev), Err(Reject::Signature));
    // The EK is not a signing key.
    assert_eq!(
        verify_quote(&nonce(), &tpmt(&fx("ek_rsa_pub.tss")), &quote_evidence()),
        Err(Reject::Key)
    );
}

#[test]
fn ek_certificate_chain() {
    let ek = tpmt(&fx("ek_rsa_pub.tss"));
    let cert = fx("ek_rsa_cert.der");
    let mut bundle = fx("swtpm-localca-rootca-cert.pem");
    bundle.extend_from_slice(&fx("issuercert.pem"));
    assert!(ek_trusted(&cert, &ek, &bundle, NOW));
    // No bundle, no certificate, another CA, or before notBefore: untrusted.
    assert!(!ek_trusted(&cert, &ek, b"", NOW));
    assert!(!ek_trusted(b"", &ek, &bundle, NOW));
    assert!(!ek_trusted(
        &cert,
        &ek,
        &fx("swtpm-localca-rootca-cert.pem")[..0],
        NOW
    ));
    assert!(!ek_trusted(&cert, &ek, &bundle, 1_700_000_000));
    // A certificate for another key: the ECC EK's certificate presented
    // with the RSA EK.
    assert!(!ek_trusted(&fx("ek_ecc_cert.der"), &ek, &bundle, NOW));
}

#[test]
fn attest_process_answers_like_local_and_fails_closed() {
    use std::os::unix::net::UnixStream;
    let (k, a) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut chan = crate::ipc::Channel::new(a);
        serve_attest(&mut chan).unwrap();
    });
    let mut remote = AttestClient::new(k);
    let ak = tpmt(&fx("ak.pub"));
    let ok = remote.quote(&nonce(), &ak, &quote_evidence());
    assert_eq!(ok, Local.quote(&nonce(), &ak, &quote_evidence()));
    assert!(ok.is_ok());
    let mut n = nonce();
    n[0] ^= 1;
    assert_eq!(remote.quote(&n, &ak, &quote_evidence()), Err(Reject::Quote));
    let ek = tpmt(&fx("ek_rsa_pub.tss"));
    let mut bundle = fx("swtpm-localca-rootca-cert.pem");
    bundle.extend_from_slice(&fx("issuercert.pem"));
    assert!(remote.ek_trusted(&fx("ek_rsa_cert.der"), &ek, &bundle, NOW));
    assert!(!remote.ek_trusted(&fx("ek_rsa_cert.der"), &ek, b"", NOW));
    // Enrollment evidence that fails a check comes back as that reject.
    let t = TpmEnrollment {
        ek_public: ek.clone(),
        ak_public: ak.clone(),
        ident_public: ak.clone(),
        ek_cert: Vec::new(),
    };
    assert_eq!(
        remote
            .enrollment(&nonce(), &[4; 65], &t, &quote_evidence())
            .err(),
        Local
            .enrollment(&nonce(), &[4; 65], &t, &quote_evidence())
            .err()
    );
    drop(remote);
    server.join().unwrap();

    // A dead attest process: Unavailable, never the host's fault.
    let (k, a) = UnixStream::pair().unwrap();
    drop(a);
    let mut dead = AttestClient::new(k);
    assert_eq!(
        dead.quote(&nonce(), &ak, &quote_evidence()),
        Err(Reject::Unavailable)
    );
    assert!(!dead.ek_trusted(&fx("ek_rsa_cert.der"), &ek, &bundle, NOW));
}
