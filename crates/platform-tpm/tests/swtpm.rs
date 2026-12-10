//! The TPM back end against a software TPM, checked with the vault's own
//! verification code. Run by `tools/tpm-check/run.sh`, which starts swtpm
//! and sets `TPM_TCTI`.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "test"
)]

use crypto::tpm::{EkPublic, make_credential, object_name, verify_attest};
use platform_tpm::{Blobs, Tpm, ecdsa_der};
use proto::tpm::{Attest, Attested, EcdsaSignature, EkKey, Public, PublicKey};

fn tcti() -> String {
    std::env::var("TPM_TCTI").expect("TPM_TCTI (run tools/tpm-check/run.sh)")
}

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

#[test]
#[ignore = "needs swtpm: tools/tpm-check/run.sh"]
fn back_end_end_to_end() {
    let seed = [0x5au8; 32];
    let stored = {
        let mut t = Tpm::open(&tcti()).unwrap();
        t.provision(&seed).unwrap().encode().unwrap()
    };

    // A fresh context reloads the stored objects; the seed unseals.
    let mut t = Tpm::open(&tcti()).unwrap();
    t.load(&Blobs::decode(&stored).unwrap()).unwrap();
    assert_eq!(&t.unseal_seed().unwrap()[..], &seed);

    let [ek_pub, ak_pub, ident_pub] = t.publics().unwrap();
    let ek = Public::decode(&ek_pub).unwrap();
    let ak = Public::decode(&ak_pub).unwrap();
    let ident = Public::decode(&ident_pub).unwrap();
    for p in [&ek, &ak, &ident] {
        assert!(p.is_tpm_resident());
    }
    assert_eq!(t.ident_point().unwrap(), point(&ident));

    // The identity key signs what crypto::ident::verify checks.
    let msg = b"challenge";
    let digest = crypto::ident::signing_digest("attest", msg).unwrap();
    let (r, s) = t.sign_digest(&digest).unwrap();
    crypto::ident::verify(&point(&ident), "attest", msg, &ecdsa_der(&r, &s)).unwrap();

    // A quote over the default PCR set, bound to the nonce, signed by the AK.
    let nonce = [9u8; 32];
    let q = t.quote(&nonce, &[0, 2, 4, 7, 8, 9]).unwrap();
    let a = Attest::decode(&q.attest).unwrap();
    assert_eq!(a.extra_data, nonce);
    assert!(matches!(a.attested, Attested::Quote { pcrs, .. } if pcrs == 0b11_1001_0101));
    let sig = EcdsaSignature::decode(&q.signature).unwrap();
    verify_attest(&point(&ak), &q.attest, &sig.r, &sig.s).unwrap();
    let mut forged = q.attest.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(verify_attest(&point(&ak), &forged, &sig.r, &sig.s).is_err());

    // The AK certifies the identity key: same TPM.
    let c = t.certify_ident(&nonce).unwrap();
    let a = Attest::decode(&c.attest).unwrap();
    match a.attested {
        Attested::Certify { name, .. } => assert_eq!(name, object_name(&ident_pub)),
        Attested::Quote { .. } => panic!("not a certification"),
    }
    let sig = EcdsaSignature::decode(&c.signature).unwrap();
    verify_attest(&point(&ak), &c.attest, &sig.r, &sig.s).unwrap();

    // Credential activation: the vault's MakeCredential, recovered by this
    // TPM for this AK.
    let ek_key = match &ek.key {
        PublicKey::Ek(EkKey::Rsa2048 { modulus }) => EkPublic::Rsa2048(modulus.clone()),
        PublicKey::Ek(EkKey::EccP256 { x, y }) => EkPublic::EccP256 { x: *x, y: *y },
        PublicKey::SigningP256 { .. } | PublicKey::SigningRsa2048 { .. } => {
            panic!("EK is a signing key")
        }
    };
    let secret = [0x42u8; 16];
    let cred = make_credential(&ek_key, &object_name(&ak_pub), &secret).unwrap();
    let got = t.activate(&cred.id_object, &cred.encrypted_secret).unwrap();
    assert_eq!(&got[..], &secret);
    // Bound to the AK's name: wrapped for the identity key, it fails.
    let wrong = make_credential(&ek_key, &object_name(&ident_pub), &secret).unwrap();
    assert!(
        t.activate(&wrong.id_object, &wrong.encrypted_secret)
            .is_err()
    );
}
