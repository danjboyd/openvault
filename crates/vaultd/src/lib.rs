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
#[cfg(test)]
mod crashtest;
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
