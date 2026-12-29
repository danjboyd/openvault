//! vaultd: the OpenVault server (spec § vaultd server).
//!
//! M1 build order and design: `docs/m1-plan.md`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod admin;
pub mod admins;
pub mod adminseal;
pub mod adminsig;
pub mod agents;
pub mod audit;
pub mod authz;
pub mod backup;
pub mod clock;
#[cfg(test)]
mod crashtest;
pub mod disk;
pub mod guard;
pub mod hsm;
#[cfg(feature = "hybrid-admin")]
pub mod hybrid_admin;
pub mod ipc;
pub mod keeper;
pub mod ledger;
pub mod ops;
pub mod pki;
pub mod policy;
#[cfg(unix)]
pub mod privsep;
pub mod recover;
pub mod replica;
pub mod root;
pub mod rotate;
pub mod service;
pub mod session;
pub mod storage;
pub mod store;
pub mod tls;
pub mod tpm_attest;
pub mod without;
pub mod witness;

/// Entry points for the fuzz targets (`fuzz/`): decoders and IPC handlers
/// that are otherwise private. Not an API.
#[doc(hidden)]
pub mod fuzzing {
    /// Decode a pending-operation record; if accepted, it must re-encode to
    /// the same bytes.
    #[must_use]
    pub fn pending_record(data: &[u8]) -> bool {
        crate::ops::fuzz_round_trip(data)
    }

    /// Decode an admin allowlist record; if accepted, it must re-encode to
    /// the same bytes.
    #[must_use]
    pub fn admins_record(data: &[u8]) -> bool {
        crate::admins::fuzz_round_trip(data)
    }

    /// One request to a policy process holding `policy`.
    pub fn policy_request(policy: &[u8], op: u8, body: &[u8]) {
        crate::authz::fuzz_handle(policy, op, body);
    }

    /// One request to the attest process.
    pub fn attest_request(op: u8, body: &[u8]) {
        crate::tpm_attest::fuzz_handle(op, body);
    }

    /// An admin signature check with attacker-chosen bytes against a real
    /// CA (made once per process), with one genuine admin `alice` whose
    /// certificate and signature over a fixed message are known. The first
    /// byte, mod 4, picks what the rest of `data` does: 0 replaces the
    /// signature, 1 the certificate, 2 edits the genuine signature and 3
    /// the genuine certificate. Returns `false` if a check accepted what it must not:
    /// a certificate other than alice's, or a name other than "alice".
    #[must_use]
    // Fuzzing only: a setup failure must stop the run, not pass silently.
    #[allow(clippy::expect_used)]
    pub fn admin_signature(data: &[u8]) -> bool {
        use std::sync::OnceLock;
        struct Fixed {
            ca: Vec<u8>,
            cert: Vec<u8>,
            sig: Vec<u8>,
        }
        const NOW: u64 = 1_800_000_000;
        const MSG: &[u8] = b"fuzz: a fixed admin message";
        static FIXED: OnceLock<Fixed> = OnceLock::new();
        let f = FIXED.get_or_init(|| {
            let ca = crate::pki::Ca::generate(NOW).expect("CA");
            let (key, spki) = crate::pki::generate_admin_key().expect("key");
            let cert = ca.issue_admin("alice", &spki, NOW).expect("cert");
            let auth = crate::adminsig::sign(&key, &cert, crate::adminsig::POLICY_LABEL, MSG)
                .expect("sign");
            Fixed {
                ca: ca.cert_der().to_vec(),
                cert,
                sig: auth.signature,
            }
        });
        let Some((&mode, rest)) = data.split_first() else {
            return true;
        };
        // Modes 2 and 3 edit the genuine bytes (each 3 input bytes: a
        // position and a value to xor there), so the fuzzer starts from a
        // certificate and signature that pass every other check.
        let patch = |genuine: &[u8]| {
            let mut b = genuine.to_vec();
            for &[hi, lo, v] in rest.as_chunks::<3>().0 {
                let at = usize::from(u16::from_be_bytes([hi, lo]))
                    .checked_rem(b.len())
                    .unwrap_or(0);
                if let Some(x) = b.get_mut(at) {
                    *x ^= v;
                }
            }
            b
        };
        let (cert_der, signature) = match mode % 4 {
            0 => (f.cert.clone(), rest.to_vec()),
            1 => (rest.to_vec(), f.sig.clone()),
            2 => (f.cert.clone(), patch(&f.sig)),
            _ => (patch(&f.cert), f.sig.clone()),
        };
        // Parsers that see the certificate before any check.
        let _ = crate::adminsig::cert_key(&cert_der);
        let auth = proto::vault::AdminAuth {
            cert_der,
            signature,
        };
        match crate::adminsig::verify(&f.ca, &auth, crate::adminsig::POLICY_LABEL, MSG, NOW) {
            None => true,
            // ECDSA signatures have two valid forms, so only the
            // certificate is held to exact bytes.
            Some(name) => name == "alice" && auth.cert_der == f.cert,
        }
    }
}

/// Crash-test hook: in test builds, `abort()` when `OPENVAULT_FAILPOINT`
/// names this point. Compiled out of every other build.
#[cfg(test)]
pub(crate) fn failpoint(name: &str) {
    if std::env::var("OPENVAULT_FAILPOINT").is_ok_and(|v| v == name) {
        std::process::abort();
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn failpoint(_name: &str) {}
