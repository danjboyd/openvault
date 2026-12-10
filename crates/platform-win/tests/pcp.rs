//! The PCP back end against the machine's TPM (docs/m5-plan.md W2),
//! checked with the vault's own verification code. Ignored by default:
//! run on the Windows host, elevated, after `vault-agent install` (the
//! keys are permissioned for its service account):
//!
//! `cargo test -p openvault-platform-win -- --include-ignored --test-threads 1`
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "test"
)]

use crypto::tpm::{EkPublic, make_credential, object_name, pcr_digest, replay, verify_attest_rsa};
use platform_tpm::{Blobs, ecdsa_der};
use platform_win::Pcp;
use proto::tcglog::EventLog;
use proto::tpm::{Attest, Attested, EkKey, Public, PublicKey, TpmSignature};

const PCRS: [u8; 6] = [0, 2, 4, 7, 8, 9];

fn point(p: &Public) -> [u8; 65] {
    let PublicKey::SigningP256 { x, y } = &p.key else {
        panic!("not a P-256 signing key")
    };
    let mut out = [0u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    out
}

/// Verify an AK signature: the PCP's AKs are RSA 2048 RSASSA (N42).
fn ak_verify(ak: &Public, attest: &[u8], sig: &[u8]) -> bool {
    let PublicKey::SigningRsa2048 { modulus } = &ak.key else {
        panic!("the PCP AK is not RSA 2048: {ak:?}")
    };
    let TpmSignature::RsaSsa(s) = TpmSignature::decode(sig).unwrap() else {
        panic!("not an RSASSA signature")
    };
    verify_attest_rsa(modulus, attest, &s).is_ok()
}

/// Provisioned keys, deleted when dropped (even on a failed assertion).
struct Provisioned(Pcp);

impl Drop for Provisioned {
    fn drop(&mut self) {
        self.0.delete_keys();
    }
}

#[test]
#[ignore = "needs the TPM and the installed service: docs/m5-plan.md W2"]
fn pcp_back_end_end_to_end() {
    let seed = [0x5au8; 32];
    let stored = {
        let mut p = Pcp::open("pcp").unwrap();
        p.provision(&seed).unwrap().encode().unwrap()
    };

    // Reopened by name through a fresh provider handle; the seed decrypts.
    let mut t = Provisioned(Pcp::open("pcp").unwrap());
    t.0.load(&Blobs::decode(&stored).unwrap()).unwrap();
    assert_eq!(&t.0.unseal_seed().unwrap()[..], &seed);

    let [ek_pub, ak_pub, ident_pub] = t.0.publics().unwrap();
    let hex = |b: &[u8]| {
        b.iter().fold(String::new(), |mut s, x| {
            use core::fmt::Write;
            let _ = write!(s, "{x:02x}");
            s
        })
    };
    eprintln!("ak public: {}", hex(&ak_pub));
    eprintln!("ident public: {}", hex(&ident_pub));
    let ek = Public::decode(&ek_pub).unwrap();
    let ak = Public::decode(&ak_pub).unwrap();
    let ident = Public::decode(&ident_pub).unwrap();
    for p in [&ek, &ak, &ident] {
        assert!(p.is_tpm_resident(), "{p:?} is not TPM-resident");
    }
    assert_eq!(t.0.ident_point().unwrap(), point(&ident));

    // The identity key signs what crypto::ident::verify checks.
    let msg = b"challenge";
    let digest = crypto::ident::signing_digest("attest", msg).unwrap();
    let (r, s) = t.0.sign_digest(&digest).unwrap();
    crypto::ident::verify(&point(&ident), "attest", msg, &ecdsa_der(&r, &s)).unwrap();

    // A nonce-bound quote signed by the AK, whose PCR digest matches a
    // replay of the boot's event log.
    let nonce = [9u8; 32];
    let claim = t.0.platform_claim(&nonce, &PCRS).unwrap();
    let a = Attest::decode(&claim.quote.attest).unwrap();
    assert_eq!(a.extra_data, nonce);
    let Attested::Quote { pcrs, digest } = a.attested else {
        panic!("not a quote")
    };
    assert_eq!(pcrs, 0b11_1001_0101);
    assert!(ak_verify(&ak, &claim.quote.attest, &claim.quote.signature));
    let mut forged = claim.quote.attest.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(!ak_verify(&ak, &forged, &claim.quote.signature));

    // Public data: kept as a parser fixture when asked.
    if let Ok(dir) = std::env::var("OV_SAVE_TCGLOG") {
        std::fs::write(
            std::path::Path::new(&dir).join("windows-tcglog.bin"),
            &claim.log,
        )
        .unwrap();
    }
    let log = EventLog::decode(&claim.log).unwrap();
    let replayed = replay(
        log.startup_locality,
        log.events.iter().map(|e| (e.pcr, &e.sha256)),
    );
    assert_eq!(
        pcr_digest(&replayed, pcrs),
        digest,
        "log replay != quoted PCRs"
    );
    // The log TBS returns directly is the same boot's.
    let direct = EventLog::decode(&t.0.event_log().unwrap()).unwrap();
    let again = replay(
        direct.startup_locality,
        direct.events.iter().map(|e| (e.pcr, &e.sha256)),
    );
    assert_eq!(
        pcr_digest(&again, pcrs),
        digest,
        "TBS log replay != quoted PCRs"
    );

    // Credential activation through the PCP, bound to the AK's name.
    let ek_key = match &ek.key {
        PublicKey::Ek(EkKey::Rsa2048 { modulus }) => EkPublic::Rsa2048(modulus.clone()),
        PublicKey::Ek(EkKey::EccP256 { x, y }) => EkPublic::EccP256 { x: *x, y: *y },
        PublicKey::SigningP256 { .. } | PublicKey::SigningRsa2048 { .. } => {
            panic!("EK is a signing key")
        }
    };
    let secret = [0x42u8; 16];
    let cred = make_credential(&ek_key, &object_name(&ak_pub), &secret).unwrap();
    let got =
        t.0.activate(&cred.id_object, &cred.encrypted_secret)
            .unwrap();
    assert_eq!(&got[..], &secret);
    // Bound to each key's name: the identity key's credential activates
    // through it and not through the AK, and the other way round (N43).
    let for_ident = make_credential(&ek_key, &object_name(&ident_pub), &secret).unwrap();
    assert!(
        t.0.activate(&for_ident.id_object, &for_ident.encrypted_secret)
            .is_err()
    );
    let got =
        t.0.activate_ident(&for_ident.id_object, &for_ident.encrypted_secret)
            .unwrap();
    assert_eq!(&got[..], &secret);
    assert!(
        t.0.activate_ident(&cred.id_object, &cred.encrypted_secret)
            .is_err()
    );

    // The EK certificate, if the TPM has one, is reported either way.
    match t.0.ek_certificate() {
        Some(cert) => eprintln!("EK certificate: {} bytes", cert.len()),
        None => eprintln!("no EK certificate on this TPM"),
    }
}
