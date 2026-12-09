# vaultd Build Spec

Dec 9, 2026 · @Daniel

## How to use this spec

> Public copy: the site-specific "Deployment and operations" and "Loose ends" sections are redacted; the owner keeps the full text privately.

This spec defines vaultd, an on-premises secrets vault, plus its agent, admin tool and client libraries, for a Claude Code agent to build in milestones (see Repository, standards and milestones). Treat every "MUST" as a hard requirement and every "SHOULD" as the default unless a documented reason says otherwise.

Rules for the building agent:

- Build one milestone at a time. Do not start the next until the current milestone's acceptance criteria pass.
- Do not resolve anything listed under Open decisions on your own. Implement the recommended option behind a clear seam (a trait, config flag or module boundary) and note it in `DECISIONS.md`.
- Never invent cryptography. Use only the constructions named in Cryptography, from the libraries named there. If a named library cannot do the job, stop and report.
- Keep the dependency count minimal. Every new crate MUST be justified in `DEPENDENCIES.md` and pass `cargo deny` and `cargo vet`.
- When this spec and the code disagree, the spec wins. If the spec looks wrong, stop and report rather than diverge.
- The OpenBSD philosophy governs: small, readable code; sane defaults; few knobs; privilege separation; fail closed.

## Overview

vaultd stores secrets on a dedicated server and hands them only to enrolled, hardware-bound, attested machines and approved applications. It protects secrets in transit with hybrid post-quantum key exchange and in storage with per-secret keys under a master key.

### Goals

- One vault for on-premises machines and OCI VMs, which move between the two.
- Secrets released only to machines holding a non-exportable key in a TPM or Secure Enclave, at a trust tier the secret's policy allows.
- Hybrid post-quantum protection: X25519 + ML-KEM-768 on every network hop, plus end-to-end encryption of each secret to the requesting agent.
- Fast local retrieval: apps talk to a local agent over a local socket, and the agent caches under leases.
- Client libraries for Objective-C (GNUstep), Rust, Python and Perl that keep the secret's plaintext copies under control.
- Detect corruption, rollback and bit flips; never silently serve or store bad data.

### Non-goals for v1

- Dynamic secrets (generated database users, SSH certificates).
- A web UI or HTTP/JSON API.
- Multi-tenant namespaces.
- Automatic failover between vault nodes.
- Storing large blobs: secrets are capped at 64 KiB.

### Platforms

| Component | Platforms | Notes |
| --- | --- | --- |
| vaultd (server) | OpenBSD amd64 (primary), Linux x86\_64 (secondary) | Bare metal only. macOS is not a server target. |
| vault-agent | Linux x86\_64, Windows 10/11 and Server 2019+, macOS 14+ | Runs as a system service. |
| vaultctl (admin CLI) | OpenBSD, Linux, macOS | Runs on admin workstations with a YubiKey. |
| Client libraries | Wherever vault-agent runs | Objective-C (GNUstep), Rust, Python 3.10+, Perl 5.30+ |

## Threat model

The design assumes the network is hostile, a client host may be compromised, and recorded traffic may be decrypted later by a quantum computer. It does not defend against an attacker who already has root on the vault server while it is unsealed.

### Assets

- Secret plaintext.
- The master key, and the Shamir shares or HSM credential that unlock it.
- Signing keys: database root, audit log and the internal client CA.
- Policy and enrollment records, since altering them grants access.
- The audit log's integrity.

### Adversaries and required defenses

| Adversary | Capability | Required defense |
| --- | --- | --- |
| Network attacker | Reads, records, alters traffic, including the OCI VPN | Hybrid PQ TLS 1.3, mutual authentication, E2E secret encryption |
| Future quantum attacker | Decrypts recorded classical key exchanges | ML-KEM in every key exchange and in E2E wrapping |
| Stolen client credential | Copies a key file from a client | Client keys are non-exportable (TPM or Secure Enclave); certs live 1 hour |
| Compromised client host (root) | Asks the agent for any secret that host may have | Limit by policy and tier; per-app accounts; full audit; fast revocation |
| Other user on a client host | Asks the agent for secrets | Agent checks the caller's OS identity; policy is per app account |
| Cloned or rolled-back VM | Replays a vTPM state or snapshot | Re-enrollment on move; detect concurrent use of one identity |
| Thief of a vault disk or backup | Holds ciphertext | Master key never on disk in clear; disk encryption |
| Thief of the whole vault box | Holds the box, maybe the HSM | Unseal needs a PIN or quorum; HSM credential not stored on disk |
| Malicious or careless admin | Has admin credentials | Two-person approval for sensitive operations; admin reads off by default |
| Rollback attacker | Restores an old database to revive revoked access | Signed monotonic root witnessed by standby and off-box log |
| Memory bit flips (non-ECC) | Corrupts keys or records in RAM | Read-back verification, key check values, double wrapping |

### Out of scope

- Root on the vault host while unsealed (mitigated, not prevented, by the HSM and process separation).
- Physical attacks on a TPM or Secure Enclave chip.
- A malicious hypervisor host for non-confidential VMs (handled by trust tiers instead).
- Side channels from other tenants on OCI hardware.
- Applications that misuse a secret after receiving it.

## Architecture

Apps fetch secrets from vault-agent on their own host; the agent holds the hardware-bound identity and talks to vaultd over hybrid post-quantum TLS. Inside vaultd, only the keeper process (or the HSM) ever handles the master key or a secret's plaintext.

&#91;embedded content: vaultd architecture · client host, vault server, admin and off-box copies\]

The keeper re-encrypts each secret to the requesting agent's KEM key before it leaves, so the frontend and the network see only ciphertext. Writes go to the standby and off-box copies only after the read-back check.

## Cryptography

Every key exchange is hybrid (X25519 + ML-KEM-768), every stored secret has its own 256-bit key, and every long-lived record is signed with both Ed25519 and ML-DSA-65. Hardware-bound client keys are ECDSA P-256, because that is what both TPMs and the Secure Enclave support.

### Algorithms

| Purpose | Construction | Notes |
| --- | --- | --- |
| Transport | TLS 1.3, X25519MLKEM768 only | MUST refuse handshakes without the hybrid group. No TLS 1.2. |
| Cipher suites | TLS\_AES\_256\_GCM\_SHA384, TLS\_CHACHA20\_POLY1305\_SHA256 |  |
| Secret at rest | XChaCha20-Poly1305, random 256-bit key per secret version (DEK) | AAD binds name, version, policy hash, format version |
| DEK wrapping | XChaCha20-Poly1305 under the master key (MK); or the HSM's wrap-data operation | Wrap is done twice and compared (see Integrity) |
| End-to-end to agent | Hybrid KEM (X25519 + ML-KEM-768, X-Wing-style combiner) → HKDF-SHA-512 → XChaCha20-Poly1305 | Agent's KEM key is protected locally by its hardware key |
| Client identity | ECDSA P-256 in TPM or Secure Enclave, in a 1-hour X.509 cert from the vault's internal CA |  |
| Admin identity | ECDSA P-256 on a YubiKey (PIV) |  |
| Database root, audit log | Ed25519 and ML-DSA-65; both MUST verify |  |
| Shamir split | GF(256) secret sharing of the 256-bit root key, 3-of-5 by default | Each share carries a checksum |
| Hashing | SHA-512/256 for the Merkle tree; BLAKE3 allowed for non-security checksums only |  |
| Randomness | OS CSPRNG only: `getrandom(2)`, `arc4random(3)`, `BCryptGenRandom` |  |

### Key hierarchy

1. **Shamir shares** (offline, held by people) reconstruct the **root key (RK)** at unseal. RK is wiped immediately after step 2.
2. RK decrypts the **master key (MK)** blob stored on disk. With an HSM, the MK lives in the HSM instead and RK is not used day to day.
3. MK wraps each secret's **DEK**.
4. Separate keys, never derived from MK: the **root signing key** (Merkle root), the **audit signing key**, the **internal CA key** (client certs), the **TLS server key**. Each is stored encrypted under RK or held in the HSM.

### Libraries

- TLS: `rustls` with a provider that supports X25519MLKEM768.
- Primitives: `aws-lc-rs` where it builds; RustCrypto crates (`ml-kem`, `ml-dsa`, `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `p256`) otherwise. See Open decisions.
- Constant-time comparisons for every MAC, tag and key check value (`subtle`).
- All key material in `zeroize`-on-drop, memory-locked buffers.

## vaultd server

vaultd is a privilege-separated daemon in the style of OpenBSD's smtpd and relayd: a parent process starts six unprivileged children, each sandboxed to the minimum it needs, and they talk only over imsg-style framed socketpairs. No child that faces the network ever holds the master key or a secret's plaintext.

### Processes

| Process | Holds | May do | OpenBSD sandbox | Linux sandbox |
| --- | --- | --- | --- | --- |
| parent | Config | Start, restart, pass file descriptors; no network I/O | `pledge("stdio rpath sendfd proc exec")` | seccomp + Landlock |
| frontend | TLS sessions | Terminate TLS, parse frames, forward requests | `pledge("stdio inet recvfd")`, no filesystem | seccomp, empty Landlock, own netns optional |
| attest | Nothing secret | Parse and verify TPM quotes, EK chains, Apple attestation certs | `pledge("stdio")` | seccomp strict |
| policy | Policy, enrollments | Authorize requests, issue CA requests to keeper | `pledge("stdio")` | seccomp strict |
| keeper | MK (or HSM handle), signing keys | Wrap/unwrap DEKs, decrypt, re-encrypt E2E to agent, sign | `pledge("stdio")`; HSM via passed fd | seccomp strict, `PR_SET_DUMPABLE=0` |
| store | Ciphertext only | Read/write the database files, Merkle tree | `unveil` data dir only, `pledge("stdio rpath wpath cpath flock")` | Landlock to data dir |
| logger | Audit signing handle via keeper | Append audit log, ship off-box | `unveil` log dir, `pledge("stdio wpath inet")` | Landlock + seccomp |

MUST: keeper never touches the filesystem or network after unseal. MUST: every process locks its memory where the OS allows and disables core dumps. MUST: any internal invariant failure calls `abort()`; the parent restarts that child and logs it.

### Storage format

- One append-only log file of records, plus a periodically compacted snapshot. No database engine in v1.
- Record: `format_version, name, version, policy_hash, created_at, wrapped_dek, nonce, ciphertext, record_mac`.
- Each append: write, `fsync`, then update the Merkle tree; snapshots are written to a temp file, `fsync`ed, renamed, and the directory `fsync`ed.
- Deletion writes a tombstone record; old versions are kept for rollback by two-person override (see Integrity).
- The signed database root holds: Merkle root, monotonic counter, timestamp, signatures (Ed25519 + ML-DSA-65).

### Unseal

- Modes: `quorum` (k of n Shamir shares entered via vaultctl from separate admins), `hsm-pin` (one operator PIN unlocks the HSM session), `hsm-auto` (not recommended; see Open decisions).
- Until unsealed, vaultd answers only status and unseal requests.
- After unseal, keeper verifies the MK's key check value, the signed database root and the rollback witnesses before serving.

## Identity, enrollment and trust tiers

Every client machine gets a non-exportable P-256 identity key at enrollment, an admin approves it, and each hourly certificate renewal re-proves the machine's state. Each secret's policy names the lowest trust tier allowed to read it.

### Trust tiers

| Tier | Meaning | Examples | Renewal check |
| --- | --- | --- | --- |
| T1 | Hardware root of trust, boot state verified | Bare-metal Linux or Windows with TPM 2.0 quote matching golden PCRs; Apple silicon Mac with MDM attestation (SIP on, full secure boot) | Fresh TPM quote, or MDM attestation under 24 h old |
| T2 | Virtual root of trust on a host we attest, or a confidential VM | On-prem KVM guest with swtpm vTPM on a T1 host; SEV-SNP or TDX guest | vTPM quote plus the host's current T1 status |
| T3 | Hardware-bound key, posture not verifiable | OCI standard VMs, Intel Macs, Macs without MDM, unattested VMs | Proof of key possession only |

A host's tier is the lowest that its latest check supports. A failed check drops the host to "none" until an admin re-approves it.

### Enrollment flow

1. Admin runs `vaultctl enroll begin <hostname> --max-tier T1` and gets a one-time enrollment code valid for 15 minutes.
2. On the host, the agent creates its keys: a P-256 identity key in the TPM or Secure Enclave, and a hybrid KEM key pair whose private half is sealed under the hardware key.
3. The agent sends the enrollment code, the identity public key, the KEM public key, and its evidence. On TPM hosts: EK certificate (or EK public key), AK public key, and a quote.
4. On TPM hosts, the vault runs credential activation (MakeCredential/ActivateCredential) to prove the AK and identity key live in the TPM holding that EK.
5. The admin reviews the evidence in `vaultctl enroll pending` and approves. The vault records EK, AK, identity key, KEM key, OS, tier ceiling and the golden PCR values seen.
6. The vault issues the first 1-hour client certificate.

### Per-platform evidence

- **Linux:** TPM 2.0 via `tpm2-tss`. Quote over a configurable PCR set (default 0, 2, 4, 7, plus 8 and 9 for the bootloader and kernel). IMA is optional, off in v1.
- **Windows:** TPM via TBS. Identity key in the Microsoft Platform Crypto Provider (NCrypt). Quote plus the TCG measured boot log.
- **macOS:** identity key in the Secure Enclave via a small Swift helper using CryptoKit. T1 requires Apple Managed Device Attestation through an MDM and an ACME `device-attest-01` flow; without that, the Mac is T3.
- **KVM guests:** vTPM from swtpm with an EK certificate from our own swtpm CA. The vault checks that the guest's host is currently T1.
- **OCI VMs:** T3 unless they are confidential VMs with verifiable attestation.

### Moves, clones and revocation

- A VM that moves between OCI and on-prem MUST re-enroll; its old identity is revoked when the new one is approved. `vaultctl enroll migrate <old-host>` pre-authorizes the re-enrollment and carries over the host's policy bindings.
- If one identity holds two concurrent sessions from different addresses, the vault revokes that identity, alerts, and logs both sessions.
- Revocation takes effect at once: the vault refuses new requests and pushes a cache purge to that agent if it is connected. Certificates already issued expire within the hour.

## Wire protocols

Both protocols are small, fixed-layout binary formats with explicit lengths and a version byte. No JSON, no HTTP, no protobuf in v1. Each parser MUST have a fuzz target and MUST reject trailing bytes, oversize fields and unknown versions.

### Common rules

- Frame: `u8 version | u8 type | u16 flags | u32 length | payload`, big-endian. Maximum payload 128 KiB.
- Strings are length-prefixed UTF-8; secret names match `^[a-z0-9][a-z0-9._/-]{0,254}$`.
- Every request carries a 128-bit request ID that the audit log records.
- Errors return a numeric code and no detail. Details go only to the vault's log.

### Vault protocol (agent or vaultctl ↔ vaultd)

TLS 1.3 over TCP port 7443 (configurable), mutual authentication, hybrid group only. One long-lived connection per agent, multiplexed by request ID.

| Message | Direction | Purpose |
| --- | --- | --- |
| `HELLO` | agent → vault | Protocol versions, agent version, enrollment ID |
| `ATTEST_CHALLENGE` / `ATTEST_RESPONSE` | both | Nonce, then quote and event log (or MDM reference) |
| `CERT_ISSUE` | vault → agent | New 1-hour client certificate |
| `FETCH` | agent → vault | Name, optional version, caller claims (account, app name, exe path, exe hash) |
| `SECRET` | vault → agent | E2E-wrapped secret, version, lease (soft and hard expiry) |
| `INVALIDATE` | vault → agent | Names or versions to purge from the cache |
| `REVOKED` | vault → agent | This identity is revoked: purge everything and stop |
| `ADMIN_*` | vaultctl → vault | Put, rotate, delete, policy push, enroll, approve, audit, backup, unseal |

The vault MUST bind each `SECRET` to the request ID, enrollment ID and name inside the E2E AAD, so a response cannot be replayed to another request or agent.

### Local protocol (client library ↔ vault-agent)

- Transport: Unix domain socket `/run/vault-agent/agent.sock` (Linux, mode 0660, group `vault-clients`); `/var/run/vault-agent/agent.sock` (macOS); named pipe `\\.\pipe\vault-agent` with a DACL granting the `vault-clients` group (Windows).
- Caller identity: `SO_PEERCRED` (Linux), `getpeereid` + `LOCAL_PEERPID` (macOS), `GetNamedPipeClientProcessId` + token SID (Windows).
- Requests: `FETCH(name)`, `PING`. Responses: `OK(version, len, bytes)` or `ERR(code)`.
- The agent writes the secret bytes once into the socket; the library reads them directly into its locked buffer.

## vault-agent

vault-agent is a Rust system service on each client host. It holds the host's hardware-bound identity, keeps one connection to the vault, caches secrets under leases, and answers local apps. Apps never talk to the network or touch the hardware key.

### Responsibilities

- Enroll the host, renew its 1-hour certificate, answer attestation challenges.
- Identify each local caller from the OS and forward those claims with each `FETCH`. The vault, not the agent, decides access.
- Cache each secret until its lease's hard expiry; refresh in the background after soft expiry.
- Apply `INVALIDATE` and `REVOKED` at once.
- While the vault is unreachable, keep serving cached secrets until hard expiry, then fail closed.

### Cache rules

- Default lease: soft 1 hour, hard 24 hours; each secret's policy may shorten both.
- Cache entries stay encrypted under a per-process random key and are decrypted per request, so a bit flip becomes a decryption failure rather than a wrong secret.
- Cache memory is locked, excluded from core dumps (`MADV_DONTDUMP`), and excluded from children (`MADV_WIPEONFORK` on Linux).
- Nothing is ever written to disk. A restart empties the cache.

### Platform key back ends

| Platform | Identity key | KEM private key protection | Service manager |
| --- | --- | --- | --- |
| Linux | TPM 2.0 via `tss-esapi` | Sealed to the TPM | systemd unit with sandboxing options |
| Windows | Platform Crypto Provider (NCrypt) | Encrypted under a TPM-backed key | Windows service, virtual service account |
| macOS | Secure Enclave via Swift helper (`vault-se-helper`) | Encrypted under the Secure Enclave key | launchd daemon |

The Swift helper is a separate signed binary with a tiny XPC or stdin/stdout interface: create key, sign, ECDH. It never sees secrets.

### Hardening

- Linux: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute`, seccomp allowlist, Landlock, `PR_SET_DUMPABLE=0`.
- Windows: restricted service token, DEP and CFG, no interactive desktop.
- macOS: hardened runtime, notarized, no `get-task-allow`.
- Local config is limited to the vault address, pinned vault CA public key, socket path and log level.

## Client libraries

All four libraries wrap one Rust core, `vault-client`, which talks to the local agent and owns the secret's memory. Objective-C and Perl call it through a C ABI (`libvaultclient`, header generated by cbindgen). Python binds it with PyO3. Rust uses the crate directly. Each wrapper's job is to stop its language from making uncontrolled copies of the plaintext.

### Rules every library MUST follow

1. **One owned buffer.** The plaintext lives only in a buffer allocated by the core: page-aligned, memory-locked (`mlock` / `VirtualLock`), excluded from core dumps, wiped with a non-elidable zeroize on release, and marked `MADV_WIPEONFORK` on Linux.
2. **Scoped access.** The language-level API exposes the bytes only inside a callback, block or context manager. The view is invalid after it returns.
3. **No accidental leaks.** String conversion, debug printing, logging, serialization, pickling and copying of the secret object are disabled or redacted.
4. **Explicit escape hatch.** Where a caller must hand a native string to another library (a database driver that takes `str`), the library offers one clearly named function, such as `expose_as_str_unsafe`, documented as leaving an unwipeable copy.
5. **Short lifetime.** Release frees and wipes at once; there is also an explicit `close`/`wipe`. Relying on garbage collection alone is a documented anti-pattern.
6. **Fail closed.** Every error raises or returns an error. A library never returns an empty or default secret.
7. **Synchronous core.** `fetch` blocks (a local socket call, plus a network round trip on cache miss). Async variants wrap it; byte access is always synchronous.

### C ABI core (`libvaultclient`)

```c
typedef struct vault_secret vault_secret;   /* opaque */
int  vault_fetch(const char *name, vault_secret **out, char *err, size_t errlen);
int  vault_with_bytes(vault_secret *s,
                      void (*fn)(const uint8_t *p, size_t len, void *ctx), void *ctx);
void vault_secret_free(vault_secret *s);    /* wipes, unlocks, frees */
```

No function returns a raw pointer to the bytes. The core MUST NOT panic across the FFI boundary (`catch_unwind` at every entry point). The secret object holds an internal lock and reference count, so a `free` from another thread waits until `with_bytes` returns.

### Objective-C (GNUstep)

- `VClient` with `+fetch:error:` and `+fetch:completion:` (background queue via libdispatch).
- `VSecret` with `-withBytes:(void (NS_NOESCAPE ^)(const uint8_t *, size_t))block`, retaining `self` during the call.
- `-description` and `-debugDescription` return `<VSecret: redacted>`. No `NSCopying`, `NSCoding` or `NSSecureCoding`. `-dealloc` calls `vault_secret_free`.
- Never convert to `NSString` or `NSData`. An `-exposeAsStringUnsafe` method exists, with documentation explaining the risk.
- Builds with clang and libobjc2 under ARC on Linux and Windows. On macOS, decide between GNUstep and Apple's Foundation (see Open decisions).

### Rust (`vault-client` crate)

- `Client::fetch(&self, name) -> Result<Secret, Error>`; with the `tokio` feature, `fetch_async`.
- `Secret` implements neither `Clone`, `Copy`, `Display` nor `serde::Serialize`; `Debug` prints `Secret(<redacted>)`.
- `secret.expose(|bytes: &[u8]| ...)` is the only access. `Drop` zeroizes.
- `#![forbid(unsafe_code)]` except in one audited module for memory locking.

### Python (`vaultclient`, PyO3 extension, Python 3.10+)

```python
with vaultclient.fetch("db/prod/password") as s:
    s.use(lambda mv: connect(password_bytes=mv))   # mv: read-only memoryview
```

- `Secret` is a context manager; `__exit__` and `close()` wipe. The memoryview points at the core's locked buffer and is released (made unusable) when `use` returns.
- `__repr__`/`__str__` redact. `__reduce__`, `__copy__` and `__deepcopy__` raise, so pickling, `multiprocessing` transfer and copying fail.
- Never returns `bytes` or `str`. `expose_as_str_unsafe()` is the escape hatch: Python strings are immutable and may be interned, so that copy can never be wiped. Its docs say so.
- Optional `vaultclient.harden_process()`: sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`.
- `fetch_async` for asyncio runs `fetch` in an executor.
- Ship prebuilt wheels (manylinux, Windows); no pure-Python fallback.

### Perl (`Vault::Client`, XS over the C ABI, Perl 5.30+)

```perl
my $s = Vault::Client->fetch('db/prod/password');
$s->with_bytes(sub { my ($ref) = @_; connect_db($$ref) });
$s->wipe;
```

- `with_bytes` passes a reference to a read-only scalar whose buffer aliases the core's locked memory (`SvLEN = 0`, `SvREADONLY`). After the callback, the XS code detaches it (points it at an empty string), so anything that kept the reference sees nothing.
- Note for callers: `$$ref` copied into another variable creates an ordinary Perl string that cannot be wiped. Document this prominently.
- Overload `""` and `bool` to return `[REDACTED]`/true; `Data::Dumper`, `Storable` (`STORABLE_freeze` dies), `JSON` (`TO_JSON` dies) and `Clone` must not reveal or copy the bytes.
- The aliased scalar is **tainted**, so under `perl -T` it cannot reach `system`, `exec` or file paths by accident.
- `DESTROY` wipes. `expose_as_str_unsafe` returns an ordinary string, documented as uncontrolled.
- Builds with the system Perl on Linux and Strawberry Perl on Windows.

### Cross-language tests

- One shared test suite (fake agent, fixed secrets) runs against all four libraries.
- A memory test fetches a marker secret, releases it, then scans the process's memory (`/proc/self/mem` on Linux) and fails if the marker remains in any buffer the library controls.
- A fork test checks that a child process cannot read a parent's secret buffer on Linux.

## vaultctl and policy

Admins manage the vault only through vaultctl, authenticated by a YubiKey. Operations that could widen access or destroy data need a second admin's approval. Policy is a short OpenBSD-style text file, signed and pushed through vaultctl.

### Commands

| Command | Purpose | Second approval |
| --- | --- | --- |
| `status` | Sealed state, node role, counter, last scrub | No |
| `unseal` | Submit a share or the HSM PIN | Quorum mode: k admins |
| `put <name>` | Store a new version; reads stdin or the tty without echo | No |
| `rotate <name>` | Same as put, and invalidates cached copies everywhere | No |
| `delete <name>` | Tombstone the secret | Yes |
| `list [prefix]` | Names and versions only | No |
| `get <name>` | Admin read (break-glass) | Yes; off by default |
| `policy push <file>` | Replace policy after validation and diff display | Yes |
| `enroll begin / pending / approve / revoke / migrate` | Host lifecycle | Approve: per config |
| `audit tail / verify` | Read the log and verify its chain | No |
| `backup now / verify` | Trigger and check backups | No |
| `restore --allow-rollback` | Restore an older database | Yes |
| `rekey-shares`, `rotate-master` | Change Shamir shareholders, rotate MK | Yes (quorum) |

Approvals: the first admin creates a pending operation with an ID; a second, different admin runs `vaultctl approve <id>` within 24 hours.

### Policy file (`/etc/vaultd/policy.conf`)

```
# hosts and groups
group web { web01 web02 oci-web03 }

secret "db/prod/password" {
    allow group web account "billing" app "billing-api" tier T2
    allow host batch01 account "reports" tier T1
    lease soft 30m hard 4h
    location onprem         # onprem | oci | any
}

secret "api/stripe/key" {
    allow host pay01 account "payments" tier T1
}
```

- Hand-written parser in the `parse.y` spirit (written in Rust, no parser generator), with line-numbered errors.
- Default deny. A secret with no `allow` line is unreadable by clients.
- `account` is the OS account (Unix user name, or Windows account or SID). `app` matches an executable path the agent reports; it is advisory, since a same-account attacker can spoof it.
- `location` uses the host's enrollment location, which changes only through `enroll migrate`.
- `vaultctl policy push` validates, shows a diff, signs with the admin's YubiKey, and waits for approval. vaultd keeps the last 50 policy versions.

## Integrity, replication and backup

A write counts as committed only after it has been read back from disk and verified, the standby has verified it independently, and the signed root has advanced. Every check failure stops and restarts the process; nothing is repaired in memory.

### Write path (MUST, in order)

1. keeper verifies the MK's key check value.
2. keeper generates the DEK, encrypts the secret, and wraps the DEK twice; the two wrapped results MUST match.
3. store appends the record and `fsync`s.
4. store reads the record back; keeper unwraps and decrypts it and compares with the original plaintext in constant time.
5. The record goes to the standby, which recomputes the Merkle root and confirms it matches.
6. keeper signs the new root with an incremented counter; the root goes to the standby and the off-box audit log.
7. Only now does vaultctl get success, and the plaintext is wiped.

### Detection

- Every in-memory structure that lives longer than a request (policy, enrollments, Merkle root) carries a MAC checked on use.
- Scrub job every 24 hours: verify every record MAC, the Merkle root, and (when the keeper is unsealed) every inner AEAD tag.
- Children restart every 24 hours to re-read state from disk.

### Rollback protection

- The signed root carries a monotonic counter. At startup, vaultd refuses to serve if its root is older than what the standby or the off-box log has seen.
- On Linux servers, the counter is also kept in a TPM NV counter.
- Restoring an older database needs `restore --allow-rollback` with two-person approval, and is logged.

### Replication

- One primary, one standby, synchronous: no write is confirmed until the standby verifies it.
- Only ciphertext, signed roots and audit entries are replicated.
- Failover is manual in v1: `vaultctl promote` on the standby, after confirming the primary is down.
- If the standby has no HSM, it needs a quorum unseal to serve; it still accepts replication while sealed.

### Backups

- Nightly: snapshot plus signed root, already encrypted, sent to an immutable, versioned target (write-once retention). Retention: 90 days by default.
- `backup verify` restores into a scratch directory and checks every MAC and the root; it runs weekly.
- The quarterly drill restores onto spare hardware and unseals with real shares.

### Audit log

- Append-only, hash-chained, every entry signed by the audit key; it records who, what name, which version, the decision, request ID and time, never values.
- Shipped as it is written to an off-box collector; `audit verify` checks the chain end to end.

## Deployment and operations

_Redacted from the public copy._ The owner's site, hardware and network plan are kept in a private copy of this spec. What the code and install scripts need from that section is generic: vaultd runs on a dedicated OpenBSD host with full-disk encryption, on its own network segment, reachable only on TCP 7443 (configurable) by clients, with admin SSH from named hosts; outbound traffic only to package updates and the audit and backup targets; clocks synchronised, and agents refuse to renew when skew exceeds 60 seconds.

### Install artifacts the agent MUST produce

- `install-vaultd.sh` for OpenBSD (and a Linux variant): creates users, directories, `rc.d` script or systemd unit, pf snippet.
- Agent packages: `.deb` and `.rpm`, an MSI for Windows, a signed `.pkg` for macOS.
- Man pages in mdoc: `vaultd(8)`, `vaultd.conf(5)`, `policy.conf(5)`, `vaultctl(8)`, `vault-agent(8)`, plus `vaultclient(3)` for the C ABI.
- Runbooks in `docs/runbooks/`: first-time key ceremony, daily unseal, adding a host, VM migration OCI↔on-prem, primary disk failure, loss of both nodes, suspected MK compromise (rotate MK and every secret), revoking a stolen host.

### Key ceremony (first install)

1. Five shareholders present; air-gapped laptop not required, since vaultd generates RK on the vault box itself.
2. vaultd generates RK, MK and the signing keys, splits RK 3-of-5, and prints each share once to its holder's terminal session or a YubiKey-protected file.
3. Each holder verifies their share's checksum; a test unseal with three shares runs before the ceremony ends.
4. Shares are stored in separate locations. The ceremony is logged in the audit log.

## Repository, standards and milestones

One Cargo workspace, ISC-licensed, with nine milestones. Each milestone ends with its acceptance criteria passing in CI on every target platform it touches.

### Layout

```
vaultd/
  crates/
    proto/          wire formats, parsers, fuzz targets
    crypto/         every crypto call goes through here
    sandbox/        pledge/unveil, seccomp, Landlock wrappers
    vaultd/         server and its child processes
    agent/          vault-agent
    vaultctl/       admin CLI
    client/         Rust client core and public crate
    client-ffi/     C ABI + cbindgen header
    platform-tpm/   tpm2-tss bindings (Linux, Windows TBS)
    platform-win/   NCrypt Platform Crypto Provider
  helpers/macos-se/ Swift Secure Enclave helper
  bindings/objc/    VClient, VSecret, GNUstep makefiles
  bindings/python/  PyO3 extension, wheels
  bindings/perl/    Vault::Client XS module
  fuzz/  tests/  docs/man/  docs/runbooks/  packaging/
```

### Coding standards

- `#![forbid(unsafe_code)]` in every crate except `sandbox`, `client-ffi`, `platform-*` and the memory-locking module; each `unsafe` block carries a `// SAFETY:` comment.
- No `unwrap`/`expect`/`panic!` outside tests (clippy `unwrap_used`, `expect_used`, `panic` denied).
- clippy pedantic clean; rustfmt; pinned toolchain in `rust-toolchain.toml`.
- Dependencies vendored; `cargo deny` (licenses, advisories, duplicates) and `cargo vet` in CI.
- Reproducible release builds; release artifacts signed with signify.
- Short functions, no macros that hide control flow, comments that say why.

### Testing

- Unit and property tests (`proptest`) for every parser, the storage format and policy evaluation.
- A `cargo fuzz` target per parser; each runs 30 minutes nightly, and the corpus is committed.
- Known-answer tests for every crypto construction, including the hybrid KEM combiner.
- Integration tests with `swtpm` for TPM flows, and a fake Secure Enclave helper.
- Crash tests: kill -9 at every step of the write path, then restart and verify no committed data is lost or corrupted.
- Bit-flip tests: inject flips into key, record and cache buffers and assert detection.
- Miri on the FFI and memory-locking code; the cross-language memory and fork tests from Client libraries.
- CI matrix: Linux x86\_64, OpenBSD amd64 VM, Windows Server 2022, macOS 14 on Apple silicon.

### Milestones

| # | Deliverable | Acceptance criteria |
| --- | --- | --- |
| M0 | Workspace, `proto`, `crypto`, threat model notes | Wire formats fuzzed 1 hour with no crash; crypto KATs pass |
| M1 | vaultd single node, software keeper, quorum unseal, vaultctl put/get/list | Store and fetch over hybrid PQ TLS; non-hybrid handshake refused; crash tests pass; OpenBSD pledge/unveil in place |
| M2 | vault-agent (Linux), local protocol, Rust client, C ABI | Fetch from a Rust app in under 1 ms on cache hit; caller identity enforced; cache purge on INVALIDATE |
| M3 | Enrollment, TPM attestation (Linux), tiers, policy file, two-person approvals | swtpm host enrolls at T1; altered PCR drops it to none; clone detection fires |
| M4 | Objective-C, Python, Perl libraries | Shared test suite passes in all four; memory scan and fork tests pass |
| M5 | Windows agent | Enrolls with TPM via TBS; Python and Perl tests pass on Windows |
| M6 | Replication, rollback protection, backups, scrub, audit shipping | Standby takeover drill; rollback refused; backup restore verifies |
| M7 | macOS agent with Secure Enclave helper (T3), MDM attestation (T1) if available | Mac enrolls; key proven non-exportable |
| M8 | YubiHSM 2 keeper back end, `hsm-pin` unseal | MK never present in host memory; throughput meets 50 unwraps/s |
| M9 | Hardening pass, docs, runbooks, packaging, external review prep | All man pages; all runbooks drilled once; review package assembled |

## Open decisions

These need the owner's answer. The building agent implements each recommendation behind a seam until the owner decides; the first six block M1 or M2.

| # | Decision | Options | Recommendation |
| --- | --- | --- | --- |
| 1 | Project name | Keep "vaultd"; choose a distinct name | Choose a distinct name before M0. "vault" collides with HashiCorp Vault and OpenBao in packages, docs and searches. |
| 2 | Crypto provider | aws-lc-rs (C, FIPS-track, fast); RustCrypto (pure Rust) | aws-lc-rs if it builds and passes tests on OpenBSD amd64; otherwise RustCrypto everywhere, so one provider covers all platforms. |
| 3 | Unseal mode for daily restarts | Quorum every time; HSM + one operator PIN; HSM auto-unseal | HSM + one operator PIN for restarts; quorum for recovery, MK rotation and standby. Until M8, quorum only. |
| 4 | Shamir parameters and holders | 2-of-3, 3-of-5, other | 3-of-5, holders in at least three separate locations. Owner names the five people. |
| 5 | Server OS targets | OpenBSD only; OpenBSD + Linux; also macOS | OpenBSD primary, Linux secondary, no macOS server. |
| 6 | Client core | One Rust core with a C ABI; separate native code per language | One Rust core. Every language inherits the same memory handling, and bugs are fixed once. |
| 7 | Python and Perl packaging | Native extension only; pure-language fallback | Native only. A pure-Python or pure-Perl client cannot lock or wipe memory. Prebuilt wheels and PAR/PPM-style packages remove the need for compilers on production hosts. |
| 8 | String escape hatch | Offer `expose_as_str_unsafe`; forbid it | Offer it, clearly named and documented. Your existing Python and Perl code likely passes passwords to drivers that need strings; forbidding it would just push people to worse workarounds. |
| 9 | Objective-C on macOS clients | GNUstep on macOS too; Apple Foundation on macOS | Owner to confirm whether your Mac builds use GNUstep. The wrapper is small either way; support both if unsure. |
| 10 | macOS trust tier in v1 | T3 now; T1 via MDM attestation | T3 now. T1 needs an MDM with ACME device attestation; add it in M7 if you have or adopt one. |
| 11 | OCI VM tier | T3; T2 if confidential VMs | T3, with `location oci` or `any` required in a secret's policy. Move sensitive workloads to confidential shapes if available. |
| 12 | Admin reads (`vaultctl get`) | Enabled; disabled; two-person break-glass | Disabled by default, two-person break-glass when enabled. |
| 13 | Failover | Manual; automatic (CARP or keepalived) | Manual in v1. Automatic failover between two nodes risks split brain and is rarely worth it at this size. |
| 14 | E2E KEM parameters | Hybrid X25519 + ML-KEM-768; ML-KEM-1024 alone | Hybrid with ML-KEM-768, matching TLS. Revisit when NIST or the IETF settle a standard hybrid KEM for this use. |
| 15 | Off-box audit and backup target | A local log host; OCI Object Storage with retention lock; both | OCI Object Storage with a retention rule for backups (ciphertext only), plus a local log host for the live audit stream. |
| 16 | Dynamic secrets | v1; later | Later. Get static secrets right first. |
| 17 | Per-app OS accounts on clients | Required; recommended | Required for any secret above T3. The account is the real boundary on a client host. |

## Loose ends

_Redacted from the public copy._ Owner tasks and site-specific verification items are tracked privately. Platform questions that affect the code (aws-lc-rs on OpenBSD, YubiHSM 2 throughput under pledge, tpm2-tss on Windows TBS, Apple ACME device attestation) are tracked in `DECISIONS.md` and in the milestone issues.
