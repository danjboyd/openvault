//! vaultd: the OpenVault server (spec § vaultd server).
//!
//! M1 build order and design: `docs/m1-plan.md`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod root;
