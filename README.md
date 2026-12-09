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
| M0 workspace, proto, crypto | not started (awaiting owner go) |
| M1–M9 | not started |

## Layout

See spec § Repository, standards and milestones.

License: ISC (assumed by the spec; owner to confirm).
