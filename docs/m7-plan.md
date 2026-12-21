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

- **`vault-agent` (launchd daemon, started as root):** it starts
  `vault-se-helper` as a root child over a pipe pair, binds the socket,
  then drops to `_vaultagent` for good (`-u`). It talks to the helper
  through the broker protocol (`broker.rs`). Built as an in-process
  drop rather than the root parent first planned (DECISIONS N74): after
  setup the agent reads and writes no file, so a root parent would have
  nothing to do but hold the pipes.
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

Helper boundary review (2026-12-14): what a compromised agent process
or a local user can get from the root helper.

- **Fixed: a general signing oracle.** `SIGN_MSG` signed any bytes, so
  whoever holds the helper's pipe could sign data for other protocols
  with the host's key. The helper now signs only the two things the
  agent signs: `openvault/ident/v1` framed messages, and the TLS 1.3
  client CertificateVerify content with a 32- or 48-byte transcript
  hash; anything else is refused and the session goes on. The stand-in
  enforces the same rule (`se::signable`), so the acceptance test shows
  the agent never needs more; checked on the test Mac with the real
  helper.
- **Fixed: a relative helper path** (`-e vault-se-helper`) would be
  looked up in `PATH` by a root agent; only absolute paths are taken.
- **Fixed: the point at reload was taken on trust.** It is saved at
  enrollment (`se-point`) and every later session must give the same
  one; the vault's TLS check would also have caught it, later.
- **Inherent, not fixable at T3:** any root process on the Mac can load
  the key blobs and use the keys through the Secure Enclave (the keys
  never leave it, but use isn't limited to our helper; no user presence
  is possible headless). The seed goes to whoever runs `serve` as root,
  once per session. A compromised agent can sign handshakes and
  attestations as the host while it is compromised, and no longer once
  the host is revoked; it can't take the key away. This is the same
  boundary as the TPM broker on Windows and Linux.
- Checked and fine: frames are bounded (64 KiB), the length is read as
  four bytes, unknown ops end the session, key files are created
  `O_EXCL` 0600 in a root-only directory, and no error message carries
  key material.

Still open:

- **After a reboot with nobody logged in:** untested (no restart on the
  shared Mac). The keys use `AfterFirstUnlockThisDeviceOnly`; if macOS
  wants a first unlock after boot, the agent can't serve until someone
  logs in once. To check on a Mac that may be restarted.
- **Privilege split (step 3), built 2026-12-15 (N74):** `run` opens the
  helper session and binds the socket as root, then drops to
  `_vaultagent` (`-u`); the helper stays a root child. If the helper
  exits, the agent stops (it can't start another without root) and
  launchd's `KeepAlive` restarts the job. Unit tests on Linux. On the
  test Mac (2026-12-15, built at b4eedb7, headless, `-u nobody` since no
  user can be created there): under launchd the agent ran as `nobody`
  with `vault-se-helper` as its root child; a member of
  `vault-clients` fetched the secret (so the caller's executable path
  is still read once unprivileged: the app rule matched); a copy of the
  client elsewhere was refused; after `kickstart -k`, and after
  `launchctl kill SIGKILL` on the agent, launchd started it again, it
  opened a new helper (the old one ended with its pipe) and served.
  Then everything was removed from the Mac, build tree included. The in-process group check still
  can't be reached while the socket's mode already refuses outsiders.
- **Packaging:** the launchd job, install and uninstall scripts are in
  `packaging/macos` (2026-12-21), installed, updated and removed for real on a
  macOS 15 CI runner; still to be run on a Mac that enrolls. Developer ID
  signing and notarization wait (docs/macos-packaging-plan.md). The agent
  now recreates `/var/run/vault-agent` itself at startup (macOS empties
  `/var/run` at boot). Run on the test Mac 2026-12-15 under launchd:
  started with the directory absent, and again after `bootout`, removing
  it and `bootstrap` (a boot without the reboot): made root:vault-clients
  0750 both times. The same run found the client library looking in
  `/run` on macOS; the default is now `/var/run/vault-agent/agent.sock`
  for the agent and clients there (f1b6b87), and a fetch with no
  `-s` and no `OPENVAULT_AGENT_SOCKET` worked; another executable was
  refused by the app rule.
- ~~The vault labels any possession-only key "software key, T3" in
  `vaultctl pending`~~: done. It now says "no hardware attestation
  (software or Secure Enclave key; the vault can't tell), T3". Naming
  the Secure Enclave would take the host's own word for it.

## Steps

1. Swift helper and the `SIGN_MSG`/`SEED` ops; Rust `SeOps` beside
   `TpmOps`; unit tests with a fake helper (spec: "a fake Secure Enclave
   helper"), so the logic is tested on Linux CI.
2. Caller identity on macOS (`getpeereid`, `LOCAL_PEERPID`); socket
   path and group.
3. A launchd plist and install script; the agent drops to
   `_vaultagent` once the helper and socket are open (N74).
4. On the test Mac: enroll against a throwaway dev vault over an ssh
   tunnel; fetch; restart the daemon (the key reloads); the
   non-exportable checks above; then clean up fully.

Builds on the shared Mac are announced to the other team that uses it
first. Nothing restarts the Mac or touches its console sessions.
