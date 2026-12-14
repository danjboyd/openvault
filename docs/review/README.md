# For the external security review

Status: deferred by Dan until real secrets are planned (DECISIONS.md
N70). Until then the vault holds test secrets only.

This is the reviewer's starting point. `tools/review-bundle.sh` packs the
source at one commit with this guide and the reports listed below.

## What OpenVault is

An on-premises secrets vault: `vaultd` (server), `vault-agent` (one per
client host), `vaultctl` (admins), `vault-collect` (audit collector and
rollback witness), and client libraries for C, Rust, Python, Perl and
Objective-C over one Rust core. OpenBSD is the primary server target,
Linux secondary.

## Where to look first

1. `docs/threat-model.md`: adversaries, the defense for each, and the
   code that implements it.
2. `DECISIONS.md`: every design choice the spec left open (N1–N60), with
   reasons. Many "why is it like this" questions are answered there.
3. `crates/vaultd/src/privsep.rs` (header comment): the process table.
   The keeper holds the keys under `pledge("stdio")`; the frontend
   (network) and the store (disk) are treated as compromisable, and the
   keeper must stay correct if they lie.
4. `crates/crypto`: no new cryptography. Primitives come from aws-lc
   (TLS, AEAD, ML-KEM, ML-DSA, Ed25519, X25519) and RustCrypto (AES-CCM
   for the YubiHSM wrap layout). Known-answer tests use Wycheproof and
   OpenSSL vectors (`crates/crypto/tests/vectors`).
5. `unsafe` code (inventory in the bundle): `crates/sandbox` (pledge,
   unveil, seccomp, Landlock, descriptor passing), `crates/memlock`
   (locked, wipe-on-fork memory), `crates/client-ffi` (the C ABI), and
   `crates/platform-win` (Windows TPM, named pipes, service).

## How to check it yourself

```sh
cargo test --workspace --exclude openvault-client-py
cargo build --release --workspace
sh tools/m2-smoke/run.sh target/release      # each drill needs root (memory locking)
sh tools/m6-rollback/run.sh target/release
sh tools/m6-replicate/run.sh target/release
sh tools/m8-hsm/run.sh target/release
sh tools/m4-suite/run.sh                     # the client libraries, every language
cargo deny check && cargo vet
```

Fuzz targets are in `fuzz/fuzz_targets` (cargo-fuzz; corpora in
`fuzz/corpus`): every wire format, the store's records, the policy
language, the backup bundle, replication, and the Windows boot log.

## Known gaps (not findings: we know)

- The master key is in host memory in quorum mode, and in hsm-pin mode
  only with a real YubiHSM 2, which hasn't been tested (simulated device
  only).
- vaultd's processes run as root (for `mlockall`); per-process users are
  not done. On Linux the children's seccomp and Landlock confine them.
- The Windows agent runs with an unrestricted service SID; the
  restricted-token split (N48) is not done.
- Master key rotation is not built.
- A compromised frontend can claim a clone of any enrolled host, which
  suspends it until an admin re-approves it (N61); a denial of service,
  not a secret leak, and recoverable.
- macOS (M7) is not built.

## Out of scope

The deployment (hosts, network, key holders) is the owner's and is not
in this repository.
