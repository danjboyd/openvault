# Decisions

Source of truth: `spec/vaultd-build-spec.md`. Per the spec, open decisions are
never resolved by the building agent: the spec's recommended option is
implemented behind a seam, and the decision is recorded here until the owner
decides.

Status values: **pending** (recommendation in force behind a seam, owner has not
decided), **decided** (owner answered; date and source given).

## Open decisions (spec § Open decisions)

| # | Decision | Status | In force now | Seam |
| --- | --- | --- | --- | --- |
| 1 | Project name | pending | Working name `openvault` (vaultd collides with HashiCorp Vault / OpenBao) | Crate and binary names only; rename before M1 is mechanical |
| 2 | Crypto provider | pending | aws-lc-rs if it builds and passes on OpenBSD amd64, else stop and report (see F3) | `crypto` crate is the only caller of any primitive |
| 3 | Daily unseal mode | pending | Quorum only until M8 | `keeper::Backend` trait (software / HSM) |
| 4 | Shamir parameters | pending | 3-of-5 default, configurable at ceremony | `crypto::shamir` params struct |
| 5 | Server OS targets | pending | OpenBSD primary, Linux secondary, no macOS server | `sandbox` crate per-OS modules |
| 6 | Client core | pending | One Rust core + C ABI | `client` / `client-ffi` crates |
| 7 | Python/Perl packaging | pending | Native only | — (M4) |
| 8 | String escape hatch | pending | Offer `expose_as_str_unsafe` | — (M4) |
| 9 | ObjC on macOS | pending | Support both if unsure | — (M4/M7) |
| 10 | macOS tier in v1 | pending | T3 | — (M7) |
| 11 | OCI VM tier | pending | T3 + `location oci/any` required | — (M3) |
| 12 | Admin reads | pending | Disabled; two-person break-glass when enabled | — (M1/M3) |
| 13 | Failover | pending | Manual | — (M6) |
| 14 | E2E KEM params | pending | Hybrid X25519 + ML-KEM-768 (as X-Wing, see F1) | `crypto::e2e` |
| 15 | Off-box audit/backup target | pending | OCI Object Storage w/ retention + local log host | — (M6) |
| 16 | Dynamic secrets | pending | Later | — |
| 17 | Per-app OS accounts | pending | Required above T3 | — (M3) |

## Findings reported to the owner (spec rule: "stop and report")

Raised in the OpenVault chat and in AIManager ask #11434 on 2026-12-09.

- **F1. E2E combiner.** The spec says "X-Wing-style combiner → HKDF-SHA-512".
  A bespoke "X-Wing-style" combiner would be invented cryptography. Proposed:
  use X-Wing exactly as specified in draft-connolly-cfrg-xwing-kem (X25519 +
  ML-KEM-768, SHA3-256 combiner); HKDF-SHA-512 only derives the
  XChaCha20-Poly1305 key from X-Wing's 32-byte shared secret, with the AAD
  binding from the spec. Status: awaiting owner.
- **F2. Shamir library.** The spec names no library for GF(256) Shamir
  sharing. Proposed: `vsss-rs` (maintained, no unsafe), wrapped in
  `crypto::shamir` with KATs and the per-share checksum the spec requires.
  Status: awaiting owner.
- **F3. Provider ↔ TLS coupling.** Only aws-lc-rs gives rustls a mature
  X25519MLKEM768 provider; the RustCrypto rustls provider is immature. So the
  "RustCrypto everywhere" fallback in decision #2 would also lose the
  mandatory hybrid TLS group. Proposed: the first M0 task is to build and test
  aws-lc-rs + rustls on OpenBSD amd64; if it fails, stop and report rather
  than change the transport. Status: awaiting owner.
