# OpenVault (working name)

An on-premises secrets vault: a privilege-separated server (`vaultd`), a
hardware-bound client agent, an admin CLI, and client libraries for Rust,
Objective-C (GNUstep), Python and Perl. Hybrid post-quantum (X25519 +
ML-KEM-768) on every hop.

The full specification is in [`spec/vaultd-build-spec.md`](spec/vaultd-build-spec.md);
it wins over this README and over the code. Open decisions and their current
seams are tracked in [`DECISIONS.md`](DECISIONS.md).

## Status

| Milestone | State |
| --- | --- |
| M0 workspace, proto, crypto | crates, KATs and fuzz targets done; builds and passes on OpenBSD 8.0 (aws-lc-rs, hybrid TLS); fuzzed with no findings: frame, vault_msg, local_msg, secret_name 1 hour each; policy, store_record, enrollment, keeper_msg 30 minutes each (2026-12-09; corpus in `fuzz/corpus`) |
| M1 single-node vault | works on Linux: privilege-separated `vaultd`, quorum unseal, `vaultctl`, hybrid-PQ-only TLS, crash tests; runs on OpenBSD 8.0 under pledge/unveil as root (verified end to end). See [`docs/m1-quickstart.md`](docs/m1-quickstart.md) |
| M2 agent, local protocol, Rust client, C ABI | acceptance met on OpenBSD 8.0: cache hit p50 81 µs (target < 1 ms), caller identity enforced, purge on INVALIDATE; signed approval and policy; independent security review fixed (DECISIONS N13–N16). On Linux: workspace tests and the end-to-end smoke pass (2026-12-09), but vaultd and the agent have no Linux sandbox yet (seccomp and Landlock, DECISIONS N18). See [`docs/m2-quickstart.md`](docs/m2-quickstart.md) |
| M3 TPM attestation, tiers, approvals | **done 2026-12-10** ([`docs/m3-plan.md`](docs/m3-plan.md), "M3 result"): on swtpm a host enrolls at T1, an altered PCR suspends it until re-approval, and a copied state can't start on another TPM (`tools/m3-tpm/run.sh`); TPM evidence and policy are parsed only in pledged processes (N17–N22); delete, policy push and break-glass reads need a second, different admin (N23); admins are a two-person allowlist (N24); seccomp and Landlock on Linux (N25); admin values, shares and break-glass replies are sealed end to end to the keeper, one-admin requests are signed, and the keeper signs a receipt on every success (N26, beyond the spec); the admin key sits behind a seam for YubiKey PIV (N27) |
| M4 Objective-C, Python, Perl libraries | done on Linux ([`docs/m4-plan.md`](docs/m4-plan.md), "M4 result"; quickstart [`docs/m4-quickstart.md`](docs/m4-quickstart.md)): Objective-C ([`docs/client-objc.md`](docs/client-objc.md), N33), Python ([`docs/client-python.md`](docs/client-python.md), N30) and Perl ([`docs/client-perl.md`](docs/client-perl.md), N31) over one audited core (N28); shared cases, fake agent, memory scan and fork tests in `tools/m4-suite/run.sh` (N29); reviews N32, N34. OpenBSD: Rust and Perl pass; Python and Objective-C await toolchains on the build VM |
| M5–M9 | not started |

## Layout

See spec § Repository, standards and milestones.

License: ISC (see LICENSE), the license OpenBSD uses.
