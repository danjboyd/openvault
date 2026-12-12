//! vault-agent's key back end for Windows (spec § Platform key back ends:
//! "Windows: identity key in the Platform Crypto Provider; KEM private key
//! encrypted under a TPM-backed key"). Design: docs/m5-service.md.
//!
//! [`Pcp`] has the same methods as `platform_tpm::Tpm`, so the agent swaps
//! one for the other by target. What the agent stores ([`platform_tpm::Blobs`])
//! means something different here, because the PCP keeps its keys in its
//! own machine store:
//!
//! | Field | On Windows |
//! | --- | --- |
//! | `ident.public`, `ak.public` | `TPMT_PUBLIC`, checked at every load |
//! | `ident.private`, `ak.private` | the key's PCP name (`OpenVault-<tag>-…`) |
//! | `seed.public` | the seed key's PCP name |
//! | `seed.private` | the X-Wing seed, RSA-OAEP-SHA256 encrypted to the seed key |
//!
//! [`service`], [`mitigate`] and [`fs`] are the service wrapper, its
//! process mitigations and its private state files (docs/m5-service.md).
//!
//! [`restricted`] starts the agent proper under a write-restricted
//! token, as the TPM broker's child (DECISIONS N66).
//!
//! [`pipe`] is the local protocol's transport (`\\.\pipe\vault-agent`),
//! used by the agent and by the client library.
//!
//! [`blob`] parses the byte layouts the PCP returns and builds without
//! Windows, so its tests run everywhere.

pub mod blob;

#[cfg(windows)]
pub mod fs;
#[cfg(windows)]
pub mod mitigate;
#[cfg(windows)]
mod pcp;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod restricted;
#[cfg(windows)]
mod sec;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub use pcp::Pcp;
