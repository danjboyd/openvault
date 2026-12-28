//! Known-answer tests against published vectors (spec § Testing: "Known-answer
//! tests for every crypto construction").
//!
//! Sources, all under `tests/vectors/`:
//! - Project Wycheproof (C2SP/wycheproof, Apache-2.0, see `WYCHEPROOF_LICENSE`):
//!   XChaCha20-Poly1305, HKDF-SHA-512, Ed25519, ML-DSA-65 verify and keygen,
//!   ECDSA P-256 SHA-256 verify (host identity and TLS signatures), and
//!   AES-256-CCM with a 13-byte nonce and 16-byte tag (the HSM wrap; a
//!   subset of `aes_ccm_test.json` with only those parameters).
//! - SHA-512/256: FIPS 180-4 examples ("abc", empty string).
//!
//! X-Wing vectors (draft-connolly-cfrg-xwing-kem) are checked in
//! `src/e2e.rs`, where the deterministic encapsulation hook is reachable.

// Test harness: panicking on malformed vector files is the desired outcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}

fn groups(v: &Value) -> &Vec<Value> {
    v["testGroups"].as_array().unwrap()
}

fn tests(g: &Value) -> &Vec<Value> {
    g["tests"].as_array().unwrap()
}

/// Wycheproof "acceptable" cases may go either way; only valid/invalid are
/// asserted.
fn expect(t: &Value) -> Option<bool> {
    match field(t, "result") {
        "valid" => Some(true),
        "invalid" => Some(false),
        _ => None,
    }
}

struct Count {
    name: &'static str,
    checked: usize,
    skipped: usize,
}

impl Count {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            checked: 0,
            skipped: 0,
        }
    }
    fn done(&self, min: usize) {
        eprintln!(
            "{}: {} checked, {} skipped",
            self.name, self.checked, self.skipped
        );
        assert!(
            self.checked >= min,
            "{}: only {} vectors checked",
            self.name,
            self.checked
        );
    }
}

#[test]
fn xchacha20_poly1305_wycheproof() {
    let v = load("xchacha20_poly1305_test.json");
    let mut c = Count::new("xchacha20-poly1305");
    for g in groups(&v) {
        let iv_ok = g["ivSize"].as_u64() == Some(192);
        for t in tests(g) {
            let Some(valid) = expect(t) else {
                c.skipped += 1;
                continue;
            };
            let key = hex(field(t, "key"));
            let iv = hex(field(t, "iv"));
            let aad = hex(field(t, "aad"));
            let msg = hex(field(t, "msg"));
            let mut sealed = hex(field(t, "ct"));
            sealed.extend(hex(field(t, "tag")));
            if !iv_ok {
                // Our API only accepts 24-byte nonces, by type; wrong-size
                // nonces cannot even be expressed. All such cases are invalid.
                assert!(!valid, "tc {} valid with ivSize != 192", t["tcId"]);
                assert!(<[u8; 24]>::try_from(iv.as_slice()).is_err());
                c.checked += 1;
                continue;
            }
            let iv: [u8; 24] = iv.try_into().unwrap();
            let opened = crypto::aead::open_vec(&key, &iv, &aad, &sealed);
            if valid {
                assert_eq!(&**opened.unwrap(), msg.as_slice(), "tc {}", t["tcId"]);
                let resealed = crypto::aead::seal(&key, &iv, &aad, &msg).unwrap();
                assert_eq!(resealed, sealed, "tc {}", t["tcId"]);
            } else {
                assert!(opened.is_err(), "tc {} opened but is invalid", t["tcId"]);
            }
            c.checked += 1;
        }
    }
    c.done(250);
}

#[test]
fn hkdf_sha512_wycheproof() {
    let v = load("hkdf_sha512_test.json");
    let mut c = Count::new("hkdf-sha512");
    for g in groups(&v) {
        for t in tests(g) {
            let Some(valid) = expect(t) else {
                c.skipped += 1;
                continue;
            };
            let size = usize::try_from(t["size"].as_u64().unwrap()).unwrap();
            let mut out = vec![0u8; size];
            let r = crypto::kdf::hkdf_sha512_into(
                &hex(field(t, "salt")),
                &hex(field(t, "ikm")),
                &[&hex(field(t, "info"))],
                &mut out,
            );
            if valid {
                r.unwrap();
                assert_eq!(out, hex(field(t, "okm")), "tc {}", t["tcId"]);
            } else {
                assert!(r.is_err(), "tc {} should fail", t["tcId"]);
            }
            c.checked += 1;
        }
    }
    c.done(80);
}

#[cfg(feature = "provider-aws-lc")]
#[test]
fn ed25519_wycheproof() {
    let v = load("ed25519_test.json");
    let mut c = Count::new("ed25519");
    for g in groups(&v) {
        let pk = hex(field(&g["publicKey"], "pk"));
        for t in tests(g) {
            let Some(valid) = expect(t) else {
                c.skipped += 1;
                continue;
            };
            let ok =
                crypto::sign::raw_ed25519_verify(&pk, &hex(field(t, "msg")), &hex(field(t, "sig")));
            assert_eq!(ok, valid, "tc {}", t["tcId"]);
            c.checked += 1;
        }
    }
    c.done(150);
}

#[cfg(feature = "provider-aws-lc")]
fn has_ctx(t: &Value) -> bool {
    t.get("ctx")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

#[cfg(feature = "provider-aws-lc")]
#[test]
fn mldsa65_verify_wycheproof() {
    let v = load("mldsa_65_verify_test.json");
    let mut c = Count::new("ml-dsa-65 verify");
    for g in groups(&v) {
        let pk = hex(g["publicKey"].as_str().unwrap());
        for t in tests(g) {
            let Some(valid) = expect(t) else {
                c.skipped += 1;
                continue;
            };
            if has_ctx(t) {
                // We always sign with the empty context (labels are framed in
                // the message instead), so non-empty-context vectors do not
                // apply. A valid one must therefore fail under empty context.
                let ok = crypto::sign::raw_mldsa65_verify(
                    &pk,
                    &hex(field(t, "msg")),
                    &hex(field(t, "sig")),
                );
                if valid {
                    assert!(!ok, "tc {}: ctx signature verified without ctx", t["tcId"]);
                }
                c.skipped += 1;
                continue;
            }
            let ok =
                crypto::sign::raw_mldsa65_verify(&pk, &hex(field(t, "msg")), &hex(field(t, "sig")));
            assert_eq!(ok, valid, "tc {}", t["tcId"]);
            c.checked += 1;
        }
    }
    c.done(100);
}

#[cfg(feature = "provider-aws-lc")]
#[test]
fn mldsa65_keygen_from_seed_wycheproof() {
    let v = load("mldsa_65_sign_seed_test.json");
    let mut c = Count::new("ml-dsa-65 keygen+verify");
    for g in groups(&v) {
        let seed = hex(g["privateSeed"].as_str().unwrap());
        let Some(pk) = g["publicKey"].as_str().map(hex) else {
            // Groups without a public key carry a malformed seed, which key
            // generation must refuse.
            assert!(
                crypto::sign::mldsa65_public_from_seed(&seed).is_err(),
                "malformed seed of length {} accepted",
                seed.len()
            );
            c.checked += 1;
            continue;
        };
        assert_eq!(
            crypto::sign::mldsa65_public_from_seed(&seed).unwrap(),
            pk,
            "public key from seed"
        );
        c.checked += 1;
        for t in tests(g) {
            if expect(t) != Some(true)
                || has_ctx(t)
                || t.get("mu")
                    .is_some_and(|m| !m.is_null() && t.get("msg").is_none())
            {
                c.skipped += 1;
                continue;
            }
            let Some(msg) = t.get("msg").and_then(Value::as_str) else {
                c.skipped += 1;
                continue;
            };
            // Signing is hedged (randomised) in aws-lc, so we check that the
            // published signature verifies, not that we reproduce it.
            assert!(
                crypto::sign::raw_mldsa65_verify(&pk, &hex(msg), &hex(field(t, "sig"))),
                "tc {}",
                t["tcId"]
            );
            c.checked += 1;
        }
    }
    c.done(20);
}

#[test]
fn sha512_256_fips180_4() {
    assert_eq!(
        crypto::hash::sha512_256(&[b"abc"]).to_vec(),
        hex("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
    );
    assert_eq!(
        crypto::hash::sha512_256(&[]).to_vec(),
        hex("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")
    );
    // Multi-part input is the concatenation.
    assert_eq!(
        crypto::hash::sha512_256(&[b"a", b"", b"bc"]),
        crypto::hash::sha512_256(&[b"abc"])
    );
}

#[cfg(feature = "provider-aws-lc")]
#[test]
fn ecdsa_p256_sha256_wycheproof() {
    let v = load("ecdsa_secp256r1_sha256_test.json");
    let mut c = Count::new("ecdsa-p256-sha256");
    for g in groups(&v) {
        let pk = hex(field(&g["publicKey"], "uncompressed"));
        for t in tests(g) {
            let Some(valid) = expect(t) else {
                c.skipped += 1;
                continue;
            };
            let ok =
                crypto::ident::verify_der_raw(&pk, &hex(field(t, "msg")), &hex(field(t, "sig")))
                    .is_ok();
            assert_eq!(ok, valid, "tc {} ({})", t["tcId"], field(t, "comment"));
            c.checked += 1;
        }
    }
    c.done(400);
}

#[test]
fn aes_256_ccm_hsm_wrap_wycheproof() {
    use crypto::hsmwrap::{NONCE_LEN, unwrap, wrap_with};
    let v = load("aes_256_ccm_n13_t16_test.json");
    let mut c = Count::new("aes-256-ccm (wrap)");
    for g in groups(&v) {
        for t in tests(g) {
            // The wrap format has no associated data and never wraps
            // nothing; vectors outside that are skipped.
            let (aad, msg) = (hex(field(t, "aad")), hex(field(t, "msg")));
            let Some(valid) = expect(t).filter(|_| aad.is_empty() && !msg.is_empty()) else {
                c.skipped += 1;
                continue;
            };
            let key = hex(field(t, "key"));
            let nonce: [u8; NONCE_LEN] = hex(field(t, "iv")).try_into().unwrap();
            let mut wrapped = nonce.to_vec();
            wrapped.extend(hex(field(t, "ct")));
            wrapped.extend(hex(field(t, "tag")));
            let opened = unwrap(&key, &wrapped);
            assert_eq!(opened.is_ok(), valid, "tc {}", t["tcId"]);
            if valid {
                assert_eq!(
                    opened.unwrap().as_slice(),
                    msg.as_slice(),
                    "tc {}",
                    t["tcId"]
                );
                assert_eq!(
                    wrap_with(&key, &nonce, &msg).unwrap(),
                    wrapped,
                    "tc {}",
                    t["tcId"]
                );
            }
            c.checked += 1;
        }
    }
    // Only two Wycheproof vectors have these parameters, no associated
    // data and a non-empty message; `hsmwrap`'s own tests add OpenSSL's.
    c.done(2);
}
