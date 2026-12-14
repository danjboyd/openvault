# M7 plan: the macOS agent (Secure Enclave, T3)

Spec: vault-agent on macOS 14+ as a launchd daemon. The identity key
lives in the Secure Enclave, through a small Swift helper using CryptoKit
(`vault-se-helper`). Without MDM attestation (T1) the Mac is tier T3.
M7 is done when a Mac enrolls and its key is shown to be non-exportable.

## What the probe showed (2026-12-14, macOS 26.4, Apple M4)

- A **root** launchd daemon (system domain) can create a Secure Enclave
  P-256 key, store its `dataRepresentation` blob in a file, load it again
  in a new process, sign with it, and do ECDH with an SE key-agreement
  key. This held under all three access policies (CryptoKit's default,
  `AfterFirstUnlockThisDeviceOnly`, `WhenUnlockedThisDeviceOnly`), each
  with `.privateKeyUsage`.
- A **standard user with no console session** can't: every policy fails
  with `errSecInteractionNotAllowed` (-25308), because that user's keybag
  has never been unlocked. So a dedicated unprivileged daemon user can't
  hold the key.
- **Untested:** after a reboot, before anyone logs in. Console sessions
  were present during the probe.

## Design

Same shape as the Windows split (N66): a small privileged part holds the
hardware key, and the agent proper runs unprivileged.

- **`vault-agent` (launchd daemon, root):** it starts, spawns
  `vault-se-helper` as root over a pipe pair, then runs the agent proper
  as a child that drops to `_vaultagent`. The child talks to the helper
  through the broker protocol (`broker.rs`); the root parent keeps only
  the pipes and supervises.
- **`vault-se-helper` (Swift, CryptoKit, root):** answers `POINT`, `SEED`
  and `SIGN` for the keys whose blobs are in `/var/db/openvault-agent`.
  It refuses anything else. `QUOTE` and the `ACTIVATE` ops are TPM-only;
  T3 has no attestation.
  - `SIGN` on macOS carries the **message** (the signing input), not a
    digest. CryptoKit signs `SHA-256(message)`, which is the same
    ECDSA-P256-SHA256 the TPM path produces from `signing_digest`
    (`crypto::ident`) and from rustls' `sign(message)`. That's a new op,
    `SIGN_MSG`, so the TPM broker's digest op stays as it is.
  - `SEED`: the KEM seed is sealed with **HPKE (RFC 9180)** to the SE
    key-agreement key (P-256, HKDF-SHA256, AES-256-GCM, base mode: CryptoKit's `P256_SHA256_AES_GCM_256`), using
    CryptoKit's `HPKE`, available from macOS 14. That's a standard
    construction, not a new one. Checked on the test Mac: CryptoKit
    accepts an SE key as an HPKE recipient.
- **Enrollment (as root, once):** `vault-agent enroll` asks the helper to
  create both SE keys, seals the seed, and sends the identity point and
  the KEM public key to the vault. An admin approves the host at T3.
- **Caller identity:** `getpeereid` plus `LOCAL_PEERPID` on the
  `/var/run/vault-agent/agent.sock` socket (group `vault-clients`, mode
  0660), in place of Linux `SO_PEERCRED` (`caller.rs`).
- **Packaging:** binaries signed ad hoc with the hardened runtime for
  testing. The spec's notarized, signed `.pkg` needs a Developer ID,
  Dan's decision later.

## "Key proven non-exportable" at T3

Without MDM attestation the vault can't verify where the key is; T3
trusts the admin who approves the host. On the Mac itself the tests show:
- the blob isn't a P-256 private key (it doesn't import as one);
- the key is unusable once the blob is deleted;
- the helper has no op that returns private key material.

Showing the blob fails on another Mac's Secure Enclave would take a
second Mac. That's noted as untested.

## Status

- Step 1, the helper (`helpers/macos-se/main.swift`): built and tested
  as root on the test Mac. Create, a second create refused (files
  0600), POINT, SEED through HPKE (it matches the seed given at create,
  also after a reload), SIGN_MSG (the DER signature verifies with
  openssl against the point), a second SEED, an unknown op, an
  oversize frame and an empty SIGN_MSG all refused (exit 3).

- Step 2, the agent side (`crates/agent/src/se.rs`): `vault-agent -e
  HELPER enroll` makes the keys through the helper; the state directory
  then names the helper (`se-helper`), and `Identity::load` starts a
  helper session, checks the point and opens the seed. Identity and TLS
  signatures go through `SIGN_MSG` (op 7) and are verified against the
  point before use. `vault-fake-se-helper` (a test binary, no package
  installs it) speaks the same protocol over a software key, so the
  acceptance test runs the whole flow on Linux: enroll, approve, reload
  as a restart would, fetch, rotate, revoke.

- Caller identity on macOS: `LOCAL_PEERCRED` and `LOCAL_PEERPID`, the
  executable from `proc_pidpath`, and the `vault-clients` check from the
  peer's own kernel groups (`caller::admit`, on top of the socket's
  mode). macOS gaps fixed on the way (DECISIONS N72): no wipe-on-fork
  (`VM_INHERIT_NONE` instead), no per-range dump exclusion, no
  `setres*id`, no `mlockall`.
- On the test Mac (2026-12-14, `tools/m7-mac`): the agent, crypto,
  memlock and sandbox tests pass, including both acceptance scenarios.
  Then the real thing under launchd, with made-up secrets: the agent
  (root) enrolled through the Secure Enclave helper; approved; started
  as `org.openvault.vault-agent` with the helper as its child. A user
  outside `vault-clients` was refused at the socket (permission
  denied); once added to the group, it fetched the secret, also from
  the cache; a copy of the client under another path was refused by the
  policy's app rule; after `launchctl kickstart -k` the agent reopened
  its keys through a new helper and served again; after `vaultctl
  revoke` the fetch was refused ("host revoked"). Then every job, file,
  directory and the group were removed.

Still open:

- **After a reboot with nobody logged in:** untested (no restart on the
  shared Mac). The keys use `AfterFirstUnlockThisDeviceOnly`; if macOS
  wants a first unlock after boot, the agent can't serve until someone
  logs in once. To check on a Mac that may be restarted.
- **Privilege split (step 3):** the agent runs as root here, with the
  helper as its child. The plan's root parent with an unprivileged
  `_vaultagent` child is not built yet; the in-process group check
  can't be reached while the socket's mode already refuses outsiders.
- **Packaging:** a launchd plist and install script, signing and
  notarization (stretch plan).
- The vault labels any possession-only key "software key, T3" in
  `vaultctl pending`: right for the tier, misleading for a Secure
  Enclave key.

## Steps

1. Swift helper and the `SIGN_MSG`/`SEED` ops; Rust `SeOps` beside
   `TpmOps`; unit tests with a fake helper (spec: "a fake Secure Enclave
   helper"), so the logic is tested on Linux CI.
2. Caller identity on macOS (`getpeereid`, `LOCAL_PEERPID`); socket
   path and group.
3. A launchd plist and install script; root parent, helper, and the
   unprivileged child (`_vaultagent`).
4. On the test Mac: enroll against a throwaway dev vault over an ssh
   tunnel; fetch; restart the daemon (the key reloads); the
   non-exportable checks above; then clean up fully.

Builds on the shared Mac are announced to the other team that uses it
first. Nothing restarts the Mac or touches its console sessions.
