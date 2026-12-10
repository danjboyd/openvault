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
| M3 TPM attestation, tiers, approvals | plan in [`docs/m3-plan.md`](docs/m3-plan.md); steps 0–6, 8 and 9 done: TPM structure parsers and MakeCredential (N17), the agent's keys in the TPM (N19), TPM evidence with credential activation, and tiers T1/T3/none with golden PCRs: on swtpm a host enrolls at T1, and an altered PCR suspends it until re-approval (N20, `tools/m3-tpm/run.sh`); TPM evidence is parsed only in a pledged attest process (N21), and policy only in a pledged policy process (N22); delete, policy push and break-glass reads need a second, different admin, and the keeper verifies both signatures (N23); admins are an allowlist changed two-person, and removal takes effect at once (N24); on Linux every vaultd process runs under seccomp and Landlock built from its pledge promises, and vault-agent under seccomp (N25) |
| M4–M9 | not started |

## Layout

See spec § Repository, standards and milestones.

License: ISC (see LICENSE), the license OpenBSD uses.
