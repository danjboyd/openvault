//! vaultd: the OpenVault server (spec § vaultd server).
//!
//! M1 build order and design: `docs/m1-plan.md`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod admin;
pub mod keeper;
pub mod pki;
pub mod root;
pub mod service;
pub mod store;
pub mod tls;
