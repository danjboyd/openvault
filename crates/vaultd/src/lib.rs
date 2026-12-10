//! vaultd: the OpenVault server (spec § vaultd server).
//!
//! M1 build order and design: `docs/m1-plan.md`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod admin;
pub mod admins;
pub mod adminsig;
pub mod agents;
pub mod authz;
#[cfg(test)]
mod crashtest;
pub mod ipc;
pub mod keeper;
pub mod ledger;
pub mod ops;
pub mod pki;
pub mod policy;
#[cfg(unix)]
pub mod privsep;
pub mod root;
pub mod service;
pub mod session;
pub mod storage;
pub mod store;
pub mod tls;
pub mod tpm_attest;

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
