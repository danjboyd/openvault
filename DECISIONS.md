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

Raised in the OpenVault chat and in AIManager ask #11434 on 2026-12-09. The
owner replied "install the buildchain as you need and get moving" (chat
#9114) without objecting, so the proposals below are in force; each stays
behind its seam until the owner decides otherwise.

- **F1. E2E combiner.** The spec says "X-Wing-style combiner → HKDF-SHA-512".
  A bespoke "X-Wing-style" combiner would be invented cryptography. In force:
  X-Wing exactly as specified in draft-connolly-cfrg-xwing-kem (X25519 +
  ML-KEM-768, SHA3-256 combiner), via the RustCrypto `x-wing` crate, using the
  variant that rejects non-contributory X25519 shares. HKDF-SHA-512 only
  derives the XChaCha20-Poly1305 key from X-Wing's 32-byte shared secret.
  Seam: `crypto::e2e`.
- **F2. Shamir library.** The spec names no library for GF(256) Shamir.
  In force: `vsss-rs`, wrapped in `crypto::shamir` with a per-share checksum
  and a set ID. **Known limitation:** vsss-rs multiplies in GF(256) with
  log/exp lookup tables and an early return on zero, so split and combine
  are not constant time. They run only at the key ceremony and at unseal on
  the dedicated vault host, where co-resident attacker code is already out of
  scope (root while unsealed). The constant-time alternative,
  `shamirsecretsharing`, draws coefficients from `rand::random` instead of
  the OS CSPRNG and does not zeroize, so it fails two other spec rules.
  Swapping is one module if the owner prefers a vendored constant-time
  bitsliced implementation. Reported to the owner 2026-12-09.
- **F3. Provider and TLS are coupled.** Only aws-lc-rs gives rustls a mature
  X25519MLKEM768 provider; the RustCrypto rustls provider is immature. So the
  "RustCrypto everywhere" fallback in decision #2 would also lose the
  mandatory hybrid TLS group. In force: build and test aws-lc-rs + rustls on
  OpenBSD amd64 first (M0 item); if it fails, stop and report rather than
  change the transport. **Status: passed on OpenBSD 8.0 amd64 (2026-12-09)**
  with the packaged Rust 1.98.1: the workspace builds, every test and KAT
  passes, and `tools/pq-tls-probe` negotiates X25519MLKEM768 over TLS 1.3 and
  refuses classical-only and TLS 1.2 peers. Decision #2 stays aws-lc-rs.
- **F4. The TLS server key cannot be sealed under RK.** Spec § Key hierarchy
  item 4 stores the TLS server key "encrypted under RK or held in the HSM".
  But § Unseal says a sealed vaultd answers unseal requests, and § Protocol
  sends `ADMIN_UNSEAL` from vaultctl over TLS. A sealed vault cannot open RK,
  so it cannot complete a TLS handshake and could never be unsealed.
  **Decided by the owner (ask #11551, option A):** the TLS server key lives on disk
  unencrypted, mode 0600, readable only by the network process, and admins
  pin the internal CA. The internal CA key, root and audit signing keys stay
  under RK as specified. Rationale: someone holding the disk can already
  impersonate the server's network identity, but the protocol gives them
  nothing: shares are useless without the sealed blobs plus k of them, and
  admins authenticate with their own certificates. Alternatives: a separate
  "sealed-mode" TLS key used only for status and unseal (more moving
  parts, same exposure), or unseal over a local console or Unix socket only
  (no remote unseal). Seam: `vaultd::service` key files. Reported 2026-12-09
  in AIManager ask #11551; the owner chose option A the same day.

## Implementation notes (not owner decisions; recorded for review)

- **N1. Mixed providers.** aws-lc-rs has no XChaCha20-Poly1305 and no
  X-Wing, so those two always come from RustCrypto (`chacha20poly1305`,
  `x-wing`). Everything else in `crypto` uses aws-lc-rs.
- **N2. Randomness inside aws-lc.** All keys are generated from seeds read
  with `getrandom` (Ed25519 and ML-DSA-65 seeds, X-Wing seed, DEKs, nonces,
  Shamir coefficients). ML-DSA-65 *signing* is hedged inside aws-lc, which
  mixes in randomness from aws-lc's own DRBG (itself seeded from the OS).
  Signatures stay valid if that randomness is weak; this is the only place a
  non-`getrandom` source is used.
- **N3. Memory aws-lc owns.** Expanded Ed25519/ML-DSA key objects live in
  aws-lc's heap, which `memlock` cannot lock. Their 64 seed bytes are kept in
  locked memory. M1 adds process-wide `mlockall` and core-dump disabling in
  the keeper, which covers aws-lc's allocations too.
- **N4. `memlock` crate.** The spec's layout has no crate for the
  memory-locking module, so `crates/memlock` holds it: the only `unsafe` in
  M0, each block with a `// SAFETY:` comment. Linux and OpenBSD are
  implemented; macOS and Windows fail closed until M7 and M5.
- **N5. Signature framing.** Both signatures cover
  `"openvault/sig/v1" || u16be(len(label)) || label || message`, so a
  signature made for one purpose (database root, audit entry, policy) cannot
  be accepted for another. ML-DSA-65 uses the empty context string.
- **N6. Shamir share format.** 46 bytes:
  `version || threshold || set_id(8) || x || y(32) || checksum(4)`. The set ID
  (from a KCV of RK) lets `combine` refuse mixed sets and confirm the
  reconstructed key; the checksum catches typing errors.
- **N7. Wire-format gaps the spec leaves open** (`crates/proto`):
  1. Local requests carry a 16-byte request ID too (common rule), and
     responses echo it.
  2. The agent answers `PING` with `PING`, so `OK` always carries a secret.
  3. `ADMIN_*` fields and the admin response set (Ok, PendingOp, StatusInfo,
     ListResult, SecretValue, EnrollCode, EnrollList, AuditEntries) are our
     design; Restore, RekeyShares, RotateMaster and Promote are included
     from the command table.
  4. `ATTEST_RESPONSE` carries enrollment evidence as one opaque blob until
     M3 defines it.
  5. The name grammar allows `..` and `//`; names must never be used as
     filesystem paths (the store keys by name, not path).
  6. `SECRET` repeats the name because the E2E AAD binds it.
  7. Error codes: 1 bad request, 2 denied, 3 not found, 4 sealed,
     5 revoked, 6 unavailable, 7 internal, 8 needs approval,
     9 attestation failed.
  8. Strings use a u16 length (65535-byte cap, including Windows exe paths).
  9. No frame flag bits are defined yet; non-zero flags are rejected.
- **N8. Store integrity and write rules** (`crates/vaultd/src/store`, M1):
  1. `record_mac` is an unkeyed SHA-512/256 over a domain label and the
     record's bytes. It catches corruption, not forgery. Forgery is caught by
     the signed root (Merkle root over every record) and by the AEAD on the
     DEK and the secret.
  2. A record's version must be the latest committed version + 1, and
     tombstones count, so a put after a delete continues the sequence.
  3. Only one write may be pending. Any failure after the append halts the
     vault, with no repair in memory. On restart, recovery drops records
     beyond the signed `tree_size`.
  4. Records with no root at all are `Corrupt`, not discarded, so deleting
     the root file cannot silently wipe the log. For that reason the key
     ceremony commits a genesis root (counter 1, empty tree) before any write.
  5. Key blobs `mk.blob` and `keys.blob` (`OVKB` v1): RK seals the MK and the
     signing seeds, and the header (kind, MK KCV) is bound as AAD. Unseal
     checks that the blob's root-signing key matches `root.pub`, which the
     store uses to verify itself before unseal.
- **N9. Policy file details the spec leaves open** (`vaultd::policy`, M2):
  1. An `allow` line without `tier` requires T1, the strictest.
  2. `lease` may only shorten the defaults (soft 1 h, hard 24 h), and soft
     may not exceed hard.
  3. `app` matches the reported executable path exactly; secret names match
     exactly (no wildcards).
  4. Groups may be defined after use but must be defined; duplicates of a
     group or secret are errors.
  5. Strings have no escapes; control characters in strings are rejected.
- **N10. M1 security review outcomes** (independent review, 2026-12-09):
  1. Any I/O failure on append halts the vault; the store truncates the
     partial entry and refuses further appends until restart.
  2. Recovery refuses (Corrupt) when two or more valid entries follow the
     signed root, since only one write is ever pending.
  3. Admin reads are off unless `serve -g` (spec: "off by default").
  4. Without pledge/unveil (non-OpenBSD), `serve` refuses to run unless
     `-D`. Linux seccomp/Landlock are not built: vaultd's production
     platform is OpenBSD.
  5. A share from a different split replaces the held shares instead of
     being refused, so a forged first share can't block unseal.
  6. TLS handshakes have a 10 s total deadline. A per-peer connection limit
     is not built yet.
  7. Children exit when the parent dies (parent PID poll).
  8. An oversize reply (a very long list) becomes an UNAVAILABLE error
     instead of killing the keeper.
  9. Done in M2 step 0: the keeper keeps its own ledger (`vaultd::ledger`):
     it rebuilds and verifies the history at unseal, computes each new tree
     and counter itself, checks every record the store returns against its
     leaf hash, and halts if the store disagrees. `ADMIN_LIST` is paged
     (400 names per page, `after` + `more`).
- **N11. M2 agent path: interim placements.**
  1. Enrollment, policy and FETCH decisions run in the keeper (`vaultd::agents`),
     not in separate attest/policy processes yet. They need the master key and
     CA key, which live there; splitting them out is planned with the TPM
     attestation work (M3).
  2. Names under `sys/` are the vault's own (enrollment records, the policy).
     Admins can't put, get, delete or list them, and policy can't grant them.
     They are sealed, signed and logged like any secret.
  3. Interim T3 enrollment: proof of possession of a software ECDSA P-256
     identity key plus a one-time 15-minute code (stored only as a hash),
     then admin approval. Hosts are T3 only until TPM evidence (M3).
  4. Hosts default to location OnPrem until the location rule has an input.
  5. Superseded by N13: the keeper now verifies the admin's signature on
     policy pushes and enrollment approvals.
  6. Client certificates are optional at the TLS layer; without one a
     connection can only enroll or renew. A certificate must carry exactly one
     URI SAN, so it can't be both an admin's and an agent's.
  7. Clone detection: one enrollment on live sessions from two different
     source addresses revokes it and pushes REVOKED to its sessions.
     Reconnects from the same address are not clones.
- **N12. vault-agent and vault-client (M2) interim choices.**
  1. Cache entries are keyed by the caller's full claims (account, app,
     executable) as well as the name, so a hit returns only what the vault
     released to that same caller: the vault still decides access.
  2. Caller identity: `SO_PEERCRED` at connect time; account from the uid;
     executable from `/proc/<pid>/exe` on Linux (empty elsewhere, so a rule
     naming an executable denies). The executable hash is sent empty for
     now: hashing per request breaks the 1 ms cache-hit budget, and a
     per-(pid, exe) hash cache comes with the app-hash policy rules. A PID
     can be reused between connect and the `/proc` read; the window is
     small and closes with pidfd-based lookup later.
  3. Background refresh starts on the first access after soft expiry (no
     timer); the stale copy is served meanwhile, until hard expiry.
  4. Revocation is sticky in the agent until it is re-enrolled.
  5. The agent sets the socket to 0660; its group (`vault-clients`) comes
     from the service manager's runtime directory, not from the agent.
  6. The agent and vaultctl use vaultd's TLS and PKI helpers through the
     vaultd crate until those move into a small shared crate.
- **N13. The keeper verifies admin signatures on approval and policy push.**
  Found by the M2 security review: the keeper trusted the principal the
  frontend reported, so a compromised frontend (the network-facing process)
  could begin an enrollment, attest with its own keys, approve it as "admin"
  and fetch every secret sealed to a key it held. That broke the spec's rule
  that no network-facing child ever holds a secret's plaintext.
  1. `ENROLL_APPROVE` carries the fingerprint of the host key being approved
     and the admin's ECDSA signature over `id | fingerprint`; `POLICY_PUSH`
     carries an issue time and a signature over `issued_at | H(policy)`.
     Each includes the admin's certificate. The keeper checks that the
     certificate chains to the CA whose private key it holds (it does not
     trust `ca.crt` from the store alone), is a valid admin certificate, and
     made the signature.
  2. A policy's issue time must exceed the stored policy's and be at most
     5 minutes ahead, so an older signed policy can't be replayed.
  3. `vault-agent enroll` prints the key fingerprint and reads the code from
     stdin (not argv). `vaultctl approve ID FINGERPRINT` refuses unless the
     vault's pending key matches what the host printed. A host racing the
     same code with another key gets nothing back.
  4. Interim key: the admin's software P-256 key (same key as the TLS client
     certificate, distinct signing label). YubiKey PIV changes only where
     the key lives.
  5. Still trusted from the frontend's principal: put, rotate, delete,
     list, status, enroll begin, revoke. Correction (re-review): the
     frontend terminates admin TLS, so it does see admin-written values,
     unseal shares and `-g` reads in the clear, and can drop a revoke while
     reporting success. See N16 and the open question to the owner.
- **N14. Other M2 review fixes.** Agents get only the latest live version
  of a secret (no rotated-out or deleted versions). Challenge nonces are
  stateless (`id | expiry | HMAC-SHA-256 tag`, per-process key), so
  anonymous HELLOs can't flush honest agents' challenges. A policy push
  sends `INVALIDATE` for every name whose grant changed (up to 4800 names;
  beyond that agents drop them when refresh is refused).
- **N15. M2 review fixes: availability and the agent.**
  1. Clone detection no longer revokes a host whose address changes (DHCP,
     NAT, a dead session): the newer session replaces older ones from other
     addresses. Only an enrollment that changes address 4 times within 10
     minutes, two machines fighting over one identity, is revoked.
  2. Connections without a client certificate get at most 32 slots (of
     256), 30 seconds and 4 requests, so they can't lock out admins and
     agents.
  3. The agent drops its cache when it reconnects after its link died
     (pushes may have been missed), identifies the caller on every request
     (an exec after connecting is seen; cost ≈ 24 µs per hit), expires
     unanswered requests, and caps its cache at 4096 entries.
  4. libvaultclient's handle is reference-counted: a `vault_with_bytes` in
     progress keeps the object alive while a concurrent free waits.
- **N16. Approval covers the hostname and tier; policies must be fresh.**
  From a re-review of N13: `ENROLL_BEGIN` is unsigned, so a frontend could
  relabel an enrollment ("web-dev" → "db-prod") and the admin's approval
  would make the host active under the granted name. The approval now signs
  `id | fingerprint | tier | hostname`, where vaultctl uses the hostname
  and tier the admin types (`approve ID FP HOST [TIER]`) and the keeper
  checks them against the record. A policy push must also be issued
  within 5 minutes of the keeper's clock, so a frontend can't hold one
  back and apply it later.
  Admin values, unseal shares and `-g` replies are still plaintext in the
  frontend, and the keeper doesn't confirm revoke and policy results to
  vaultctl. **Decided by the owner on 2026-12-09 (ask #11617): fix it in
  M3, beyond the spec.** vaultctl pins a keeper X-Wing key at init and
  seals values, shares and `-g` requests to it; `-g` replies are sealed
  to a per-request vaultctl key; the keeper signs receipts for revoke,
  policy push, approvals and admin-list changes, and vaultctl checks them.
  Plan: docs/m3-plan.md.
- **N17. M3 step 0: verifying TPM evidence without tpm2-tss.** The vault's
  attest process runs on OpenBSD under `pledge("stdio")`, so it can't use
  the TPM software stack. Outcome of the spike (2026-12-09):
  1. No new dependency. TPM structures are parsed by hand in `proto::tpm`
     (TPM 2.0 Part 2 marshalling, strict like the rest of `proto`). Only
     the shapes vault-agent creates are accepted: SHA-256 names,
     ECDSA-P256-SHA256 signing keys, SHA-256 PCR quotes, and EKs from the
     TCG low-range templates (RSA 2048, ECC P-256). High-range EKs (P-384
     with SHA-384, RSA 3072) are refused for now.
  2. `crypto::tpm::make_credential` is `TPM2_MakeCredential` as the TPM
     2.0 Library spec defines it, built from aws-lc-rs primitives only:
     RSA-OAEP-SHA256 with label `IDENTITY`, ECDH P-256 with `KDFe`, `KDFa`
     (SP 800-108 HMAC-SHA256), AES-128-CFB with a zero IV, HMAC-SHA256. It
     is a published construction, not a new one. `tools/tpm-check/run.sh`
     checks that its output activates on swtpm for the named AK, and is
     refused for another AK, with both EK templates.
  3. rustls-webpki (already a dependency) parses and chains swtpm's EK
     certificates, RSA and ECC, despite their critical directoryName SAN.
     Real vendor EK certificates (Infineon, Nuvoton, STMicro) may differ:
     to confirm on real hardware before T1 ships. If one is refused, the
     fallback is to pin the EK public key at approval.
  4. Fixtures in `crates/proto/tests/fixtures/tpm/` were recorded from
     swtpm 0.7.1 with tpm2-tools 5.7. They hold public material only; the
     test CA's private keys were not kept.
- **N18. M2 on Linux (2026-12-09).** `cargo test --release --workspace`
  and `tools/m2-smoke/run.sh` pass on Debian 13 (Linux 6.12). Two findings:
  1. Fixed: an unprivileged process under a finite `RLIMIT_MEMLOCK` could
     `mlockall(MCL_FUTURE)` while small, count itself hardened, and then
     fail with `EAGAIN` at its next large allocation (the agent died
     starting a thread). `sandbox::lock_all_memory` now refuses on Linux
     unless the process is root or the limit is unlimited. The systemd unit
     already runs the agent as root with `LimitMEMLOCK=infinity`.
  2. Closed by N25 (2026-12-10): vaultd and vault-agent have no Linux syscall or filesystem
     sandbox yet. The spec asks for seccomp and Landlock on both, and
     docs/m2-plan.md promised them for the agent. vaultd refuses to serve
     unsandboxed without `-D`, so the Linux smoke runs with `SMOKE_DEV=1`.
     This is due before Linux is called a supported server or agent
     platform; it is tracked as an M3 item.
- **N19. The agent's TPM back end (`crates/platform-tpm`, M3 step 1).**
  1. Dependency: `tss-esapi` 7.7.0 (the stable line; 8.0 is alpha), which
     the spec names for the Linux agent. Linux only: the vault and
     OpenBSD builds never link it. It adds 19 crates. cargo-deny: a
     scoped license exception for `target-lexicon` (build-time only,
     Apache-2.0 WITH LLVM-exception), and a skip for `syn` 3 (tss-esapi's
     proc-macros; compile time only). cargo-vet: trust entries for crates
     whose publishers the imported audit sets already trust (dtolnay,
     BurntSushi, fitzgen); exemptions for the rest, as for the M0–M2 tree.
  2. Objects: an ECC P-256 SRK and the TCG default EK (RSA 2048, else ECC
     P-256), both re-created from templates at each start; an
     unrestricted ECDSA P-256 identity key and the sealed X-Wing seed under
     the SRK; a restricted ECDSA P-256 AK under the EK. Only the encrypted
     blobs of the last three are stored.
  3. Each object is held as a saved context and loaded only for the
     command that needs it (at most two at once), so the agent works
     without a resource manager as well as with `/dev/tpmrm0`.
  4. Proven against swtpm in `tools/tpm-check/run.sh`: reload in a new
     context, unseal, identity signatures that `crypto::ident::verify`
     accepts, a nonce-bound quote verified with `crypto::tpm::verify_attest`,
     certification of the identity key by the AK, and activation of the
     vault's own MakeCredential (refused when made for another object).
  5. The agent (2026-12-10): `vault-agent -t TCTI enroll` creates the keys
     in the TPM; `statedir` then holds `tpm.blobs` and `tcti`, never a
     private key. The identity key signs attestation responses and TLS
     handshakes through the TPM (rustls gets a custom `SigningKey`); each
     signature is checked against the key's public point before use. The
     KEM seed is unsealed once at start into locked memory. Without `-t`
     the software keys remain, capped at T3. `tools/m2-smoke/run.sh` with
     `SMOKE_TCTI` runs the whole M2 flow with TPM keys. Tier evidence
     (quotes, credential activation) is step 2; until then a TPM host still
     enrolls with possession evidence at T3.

- **N20. TPM evidence, credential activation, tiers T1/T3/none (M3 steps
  2 and 4, 2026-12-10).** The wire design is in docs/m3-plan.md, "Step
  2–4 protocol details". What it settles:
  1. The checks run in the keeper for now, as M2's enrollment does
     (N11.1); `vaultd::tpm_attest` is pure functions over bytes, ready to
     move into the attest process (step 3) unchanged.
  2. Credential activation is stateless: the credential is an HMAC, under
     the per-process nonce key, of the nonce and the evidence. The vault
     stores nothing between the two rounds, and a credential is only good
     for the exact evidence it was made for, within the nonce's minute.
  3. T1 needs an EK certificate that chains to an admin-pushed EK CA bundle
     (`vaultctl ekca`, signed and kept fresh like a policy push) and a
     quote that matches the golden PCRs. A TPM host without a trusted EK
     certificate is T3, its keys still TPM-bound. T2 waits on the owner
     questions in the plan.
  4. A renewal whose quote fails, signed by the host's own identity key,
     suspends the host (tier none, no certificate, fetches refused) instead
     of only refusing it: only the host can produce that signature, so a
     failure means its boot state changed or its key is being used without
     its TPM. A possession-only renewal from a TPM host is refused and
     changes nothing (no downgrade).
  5. Approvals now sign a review hash: SHA-512/256 of the enrollment record
     as `pending` shows it, including a nonce that is refreshed each time
     the host enters Pending or Suspended. Without it, an approval saved by
     a hostile frontend could be replayed to lift a later suspension (an
     approval has no time limit, N13). Re-approval adopts the new PCR
     values.
  6. Enrollment records are version 2 (TPM part and review nonce); version
     1 records from M2 still load.
  7. Proven by `tools/m3-tpm/run.sh` on swtpm with a private EK CA: T1
     enrollment and a T1-only fetch, then PCR 7 extended, which suspends
     the host on its next renewal, then re-approval restores it.

- **N21. The attest process (M3 step 3, 2026-12-10).** A fourth privsep
  child, `vaultd role attest`, under `pledge("stdio")` (seccomp with step
  9). It holds nothing and answers three questions over a socketpair:
  check enrollment evidence, check a quote, and does an EK certificate
  chain to the bundle. The keeper reaches it through
  `tpm_attest::Checker`; its replies are plain values (an EK key, an AK
  name, a PCR mask and digest, a yes/no) whose shape the keeper checks.
  TPM structures and X.509 are no longer parsed in the keeper. Decisions:
  1. The channel is descriptor 3 in the keeper, set up with
     `sandbox::pass_as_fd3` (a `pre_exec` `dup2`, the crate's only new
     `unsafe`) and claimed once with `sandbox::take_fd3`.
  2. If the attest process can't answer, the result is `Unavailable`:
     the request is refused and the host's state doesn't change. A dead
     attest process never suspends a host.
  3. Like any child, if it dies the parent restarts the set, sealed. To
     keep that from being an anonymous denial of service, evidence reaches
     the attest process only after the keeper has checked the enrollment
     code (first enrollment) or the host's own identity signature
     (renewal). Restarting only the attest child is a possible refinement.

- **N22. The policy process (M3 step 5, 2026-12-10).** A fifth privsep
  child, `vaultd role policy`, under `pledge("stdio")` (seccomp with step
  9). It holds the parsed policy and answers `load` (parse, validate, make
  current, report the names whose grants changed) and `authorize` (lease
  or deny). The keeper reaches it through `authz::Authorizer`. Decisions:
  1. **The enrollment registry stays in the keeper.** This departs from
     the spec's process table, which puts enrollments in the policy
     process. The records are sealed under the master key, and every
     state change already needs a check the keeper must make itself (N13
     approval signatures, N20 evidence). Moving them would add a round
     trip per request and take nothing out of the keeper. The keeper sends
     the facts `authorize` needs (hostname, tier, location, account,
     executable) with each request.
  2. **The keeper verifies a policy's signature before the policy process
     sees it**, and checks its issue time against the stored one by
     reading only the record's 8-byte head. Policy text is never parsed in
     the keeper, and the policy process parses only admin-signed text.
  3. **The keeper keeps its own fetch checks**: host Active with a tier,
     name not reserved, latest version only. The policy process can only
     narrow them. A compromised policy process could widen reads among
     approved hosts. It could never enroll a host, issue a certificate or
     read a secret.
  4. **Staying in step.** The keeper records which policy record version
     the process holds, and reloads it from the store when the latest
     differs, or after any failed push or load leaves it unknown. Both
     start empty and restart together with the set.
  5. **Fail closed.** If the process can't answer, the fetch is denied and
     the push fails; no state changes.
  6. `sandbox::pass_as_fd3`/`take_fd3` became `pass_fds`/`take_fd`, which
     pass up to four extra descriptors (3, 4, …). The `pre_exec` hook first
     moves every source above the targets with `F_DUPFD_CLOEXEC`, so no
     `dup2` can overwrite a source not yet placed.
  7. The parent's restart log named the wrong children after step 3 (a
     fixed three-name list zipped with four processes); it now uses one
     `ROLES` list in start order.

- **N23. Two-person operations (M3 step 6, 2026-12-10).** Delete and
  policy push now need a second, different admin within 24 hours, as the
  spec asks. Decisions:
  1. **Both admins sign, and the keeper verifies both** (as in N13). The
     first signs the operation (label `admin-op`, over the issue time and
     the encoded operation; a policy push keeps its N13 signature). The
     second signs the operation ID and a review hash of the stored pending
     record (label `admin-approve-op`). A compromised frontend can neither
     start nor approve an operation. Delete was trusted from the
     frontend's principal until now (N13.5); it no longer is.
  2. **"Different" means a different admin name**, from the certificate's
     URI SAN. `vaultd init` refuses duplicate names and warns when only
     one admin is issued. Step 8's allowlist will make removing an admin
     immediate. There is no single-admin bypass: a vault with one admin
     can't delete or change policy, as the spec's checklist expects ("at
     least two, for approvals").
  3. **Checks happen when the operation starts**: signature, freshness
     (issue time within 5 minutes of the keeper's clock, so a frontend
     can't hold a request back), and that it could run (the secret
     exists; the policy parses and grants no `sys/` name, checked by the
     policy process with the new `check` question, which applies nothing).
     At approval a policy must still be newer than the stored one, so
     approving an older push after a newer one is refused (no rollback).
  4. **Pending records are ordinary sealed records**, `sys/pending/<op
     id>`, covered by the signed root. One is deleted *before* its
     operation runs, so one approval runs it at most once. If the
     operation then fails, the admins start again. Lapsed records are
     removed when listed.
  5. `vaultctl approve ID FP HOST [TIER]` became `enroll approve`. Bare
     `approve OPID` is the second admin's step, and `ops` lists what is
     pending. Enrollment approval stays one admin (the spec: "per
     config"), until a config file exists.
  6. Break-glass `get` (only with `-g`) is two-person too. Approval does
     not run it: it marks the record, and the admin who asked collects
     the value once with a signed `get --op OPID NAME` (label
     `admin-collect`, over the ID and a fresh issue time), which deletes
     the record before the value leaves. The approver never sees the
     value through this path. Until #11617's sealing exists, the frontend
     still sees it in transit (N16).
  7. **Fixes from an independent review of steps 5–8 (2026-12-10).**
     These amend items 1, 2 and 3:
     - **The approver reviews the record, not a summary.** Before, the
       approver signed a review hash that vaultctl took on trust from
       the list, alongside a server-written summary, and signed before
       showing anything. A malicious admin, with a compromised frontend
       rewriting summaries, could have had a "delete tmp/foo" approval
       apply a policy. Now `vaultctl approve` fetches the stored record
       (`ADMIN_OP_GET`), decodes it itself, shows the operation in full
       (a policy push's whole text), and recomputes the review hash. It
       signs only after the admin types `yes`, or with `-y` from a
       script. The vault's summary (for a policy push, the names whose
       grants change) is shown, marked as the vault's.
     - **"Different admin" means a different name, certificate and key.**
       A pending record holds the requester's certificate fingerprint and
       key ID. One key can't be listed under two names (init and `admin
       add` refuse), so one person can't approve their own request under
       a second name. A request from a removed admin stays dead even if
       the name is later given to someone else.
     - **No replays or floods.** An operation ID is derived from the
       requester's certificate, the issue time and the operation. A
       replayed request finds its record (pending, approved or done) and
       is refused. Each admin may have at most 8 pending operations.
       Listings are capped (256 entries, 300-byte summaries), and
       approval no longer depends on the listing. So one admin can no
       longer fill the list until nothing can be approved, including
       their own removal.
     - **A break-glass read of "latest" is fixed to a version** when it
       is requested, so the approver sees the version that will be
       released.
     - Open, for the owner: replacing a secret's value (`put`, `rotate`)
       is still one admin, while deleting it needs two.

- **N24. The admin allowlist (M3 step 8, 2026-12-10).** Admin
  certificates were valid for 365 days and couldn't be revoked. Now
  `sys/admins` lists each admin's name and certificate. Decisions:
  1. **Written at `vaultd init`** with the certificates it issues
     (`init` refuses duplicate names and duplicate keys, N23.7). A vault initialised before this
     step has no list. It accepts any admin certificate from its CA, as
     before, and can't add or remove admins. No vault is deployed, so this
     only affects test vaults.
  2. **The keeper checks it on every admin request and every admin
     signature.** The frontend now passes the client certificate's
     SHA-256 fingerprint with the admin's name, and the keeper refuses one
     that isn't listed. `Vault::verify_admin` also refuses a signature
     whose certificate isn't listed. So removal takes effect at once, for
     unsigned operations too. The plan first said the frontend would also
     check at TLS. A single check in the keeper is enough, and a
     compromised frontend could lie about the fingerprint for unsigned
     operations anyway (that is #11617's job).
  3. **Changed only two-person** (N23): `vaultctl admin add NAME SPKI`
     (once approved, the keeper issues the certificate with its CA key,
     and the new admin fetches it with `admin cert`) and `admin remove
     NAME` (every certificate under that name). A pending request from an
     admin who has since been removed can't be approved.
  4. **No lockout.** A removal that would leave fewer than two admins is
     refused: with one admin, no two-person operation, including adding an
     admin, could ever run again. A vault should therefore have at least
     three admins, so that a compromised one can be removed. Recovering
     from lost admins (for example through the unseal quorum) is an open
     question for the owner.

- **N25. vaultd's Linux sandbox (M3 step 9, 2026-12-10).** Closes N18.2
  for vaultd; vault-agent follows. Design in docs/m3-plan.md step 9.
  1. **Same calls as OpenBSD.** `sandbox::pledge`, `unveil` and
     `unveil_lock` now work on Linux: the promise names become a seccomp
     filter, and the unveiled paths a Landlock ruleset. Each vaultd
     process's restriction is written once, in `privsep::confine`. It is
     an approximation of pledge, not a port.
  2. **No new dependency.** The classic-BPF filter is built in
     `crates/sandbox/src/linux.rs`, and Landlock is three syscalls
     through `libc`.
  3. **Kill by default**, as pledge does. Two exceptions: `clone3`
     returns `ENOSYS`, so glibc falls back to `clone`, whose flags can be
     checked (threads only, unless `proc`); and path calls no promise
     covers return `EACCES`, so library probes (aws-lc's `/dev/sysgenid`)
     fail quietly. Argument checks: no `PROT_EXEC` mappings (and
     `PR_SET_MDWE` where available), `prctl` only `PR_SET_NAME`, `socket`
     by family, `openat` by access mode, `tgkill` only to our own
     process, `prlimit64` only to read.
  4. **The parent's filter outlives exec**, so `pledge_parent` also
     allows the children's promises and what a starting process needs
     (the loader, hardening, installing its own filter). Each child
     narrows it with its own filter, and the kernel enforces both. Landlock
     stacks the same way: the parent unveils `/` read/execute and the data
     directory read/write/create (now on OpenBSD too), so no vaultd
     process writes outside it.
  5. **Threads.** The filter is synchronised to every thread (TSYNC), but
     Landlock binds only the calling thread, so each child confines itself
     before starting any (the parent-watch thread now starts after).
  6. **Fail closed.** With no seccomp, or no Landlock (before Linux
     5.13), `confine` reports `Unsupported` and vaultd refuses to serve
     without `-D`, as before. The Linux smoke and the TPM test now run
     vaultd sandboxed, without `-D`; each process shows `Seccomp: 2` and
     `NoNewPrivs: 1`, and the kernel logged no kills.
  7. **Tests.** The sandbox crate re-executes its test binary per case.
     A forbidden socket, fork or executable mapping is killed with
     `SIGSYS`. A path call with no promise gets `EACCES`. `rpath` reads
     but doesn't write, and `inet` isn't `unix`. Landlock keeps a process
     in its directory. A parent starts children but can't `ptrace`. vaultd
     confines a copy of itself as each role and checks that one call the
     role never needs kills it.
  8. **vault-agent** (traced separately) pledges `stdio inet dns unix
     getpw` on Linux too. `dns` and `getpw` allow read-only path calls,
     and `dns` allows netlink sockets for `getaddrinfo`. Its TPM context
     is opened when the identity loads, before the filter, so no TCTI
     library is loaded later. It gets **seccomp only, no Landlock**. A
     Landlock domain also limits ptrace access, so the agent could no
     longer read a caller's `/proc/PID/exe`, which `app` rules need (the
     smoke caught this: the fetch was denied). The filter still allows no
     writes, no exec, no executable memory and no ptrace. A compromised
     agent could read files, as root. A small caller-identity helper
     outside the agent's Landlock domain would close that; it is left for
     later. The m2 smoke and the TPM test (`AGENT_ROOT=1`) run the agent
     as root under its filter, with no kills logged.
  9. aarch64 builds the same lists but is untested.
- **N26. Admin traffic sealed to the keeper (ask #11617, 2026-12-10).**
  Design in docs/m3-plan.md ("Admin traffic sealed to the keeper"). Done
  so far:
  1. `crypto::e2e::seal_to` and `open_with`: the agent construction
     (X-Wing, HKDF-SHA-512, XChaCha20-Poly1305) with a caller-built
     context, starting with its own domain label. No new primitive and no
     new dependency.
  2. `vaultd init` makes two X-Wing keys. The *admin seal key* is in the
     keys blob under RK and opens `put`/`rotate` values. The *unseal key*
     is `unseal.key` (0600): shares arrive while the keeper is sealed, so
     it can't be under RK. **Trade-off:** someone who reads the vault's
     disk *and* controls the frontend can read shares as they arrive. Before
     this change, the frontend alone could.
  3. `keeper.pub` (both public keys plus the root signing key) goes to
     `init -o` with `ca.crt`. vaultctl pins it (`-P`, `OPENVAULT_KEEPER`, or
     next to the CA). `ADMIN_PUT`/`ADMIN_ROTATE` values and `ADMIN_UNSEAL`
     material are now sealed blobs. That is a wire change, made in place:
     nothing is deployed.
  4. Contexts bind the purpose, the request ID, and the name (put) or the
     keeper's unseal nonce (shares). The nonce is 16 random bytes per
     keeper start, given in `ADMIN_STATUS_INFO`, so shares a frontend kept
     from one start don't open at the next. A value the frontend moves to
     another name doesn't open, and is refused as `DENIED`.
  5. Break-glass replies: for each collect, vaultctl makes a one-time
     X-Wing key pair and sends the public key in `ADMIN_GET`. The collect
     signature (`openvault/collect/v2`) covers its SHA-512/256, so the
     frontend can't swap in its own key. The keeper checks the key before
     consuming the read, then seals the value to it (purpose `get`:
     op ID, name, version). The m2 smoke now runs with `-g` and
     collects one, checking that another admin can't and that it can't be
     collected twice.
  6. Receipts (revised after review, below): `ADMIN_OK`,
     `ADMIN_PENDING_OP`, `ADMIN_STATUS_INFO` and `ADMIN_SECRET_VALUE` from an
     unsealed vault carry the keeper's dual signature (root signing key,
     label `admin-receipt`) over `"openvault/receipt/v2" |
     SHA-512/256(request frame) | SHA-512/256(reply frame, receipt empty)`.
     Encodings are canonical. vaultctl checks the receipt on every such
     reply and otherwise reports the operation as not done. The one
     exception is a status from a sealed vault, which has no signing key
     yet and is shown as unconfirmed. Lists and `ERROR` replies are
     unsigned: a compromised frontend can still make a success look like a
     failure, or hide list entries, but it can't fake a success.
  7. Not covered: names and versions stay visible to the frontend, which
     routes by them.
  8. **Independent review (2026-12-10) and fixes.** The review found:
     - (a) A forged break-glass value: the reply key is public, so the
       frontend could seal its own value to it. Fixed by the receipt on
       `ADMIN_SECRET_VALUE`, which covers the sealed reply.
     - (b) `put`, `rotate`, `revoke` and `enroll` had no admin signature,
       only the frontend's word about the TLS identity, and `keeper.pub` is
       public. Fixed: they now carry the admin's signature (label
       `admin-request`) over `"openvault/admin-request/v1" |
       SHA-512/256(request frame, signature empty)`. The keeper checks it
       (listed admin, issued within 5 minutes) and refuses a request ID it
       has seen within the window.
     - (c) A rotate could be relabelled as a put, losing the `INVALIDATE`.
       The seal context now names `put` or `rotate`.
     - (d) `PENDING_OP` and unseal `STATUS_INFO` were unsigned: covered by
       item 6.
     - (e) Shares could be replayed within one keeper start. Each sealed
       share is now accepted once (by request ID, at most 1024 per start),
       and a bad share or a failed unseal renews the nonce.
     - (f) Forged shares can still disrupt an unseal: the unseal key is
       public, so sealing gives confidentiality, not authenticity. Accepted:
       a denial of service only, fixed by restarting the keeper.
     - (g) A break-glass read is now read before it is consumed, and an
       empty value is refused without consuming it.
     - (h) A receipt signing failure no longer turns a committed write into
       an error. The receipt is left empty, and vaultctl says "not
       confirmed".
     - (i) The unseal seed is wiped after use in the keeper.
     - (j) vaultctl refuses to guess `keeper.pub` when no CA path is given.
- **N27. Admin key seam (M3 step 7, 2026-12-10).** vaultctl reaches the
  admin key only through `AdminSigner` (`crates/vaultctl/src/signer.rs`).
  It has two methods: sign an operation, and open the TLS connection as
  the admin. The software PKCS#8 key from M1 is the only back end. A
  `-K piv:...` path is reserved and refused with "not built yet". The
  YubiKey PIV back end (PC/SC: slot 9a for TLS, 9c for signatures; the
  `pcsc` crate justified when added) is written when a YubiKey is
  available to test it. That will be a hands-on ask to the owner at that
  point, not before. vaultd needs no change: it verifies the same P-256
  certificates and signatures.
- **N28. M4 step 0: client core audited against the seven rules
  (2026-12-10).** Each rule now has a test, not just a reading:
  - Rule 1: on Linux a test reads `/proc/self/smaps` and checks that the
    kernel reports the buffer as locked (`lo`), dump-excluded (`dd`) and
    wipe-on-fork (`wf`). A fork test checks that the child sees zeros.
    **Gap fixed:** OpenBSD had no wipe-on-fork; memlock now calls
    `minherit(MAP_INHERIT_ZERO)` after `MAP_CONCEAL`, and the same fork
    test runs there.
  - Rules 2 and 3: compile-fail doctests prove `Secret` has no `Clone`,
    `Copy` or `Display`, and that the slice can't leave the closure. It has
    no `serde` impl because the crate doesn't depend on serde.
  - Rules 3 and 6: a test sends a malformed reply that carries a secret,
    and checks that neither the error's text nor its `Debug` contains it.
  - **Spec names adopted:** `Secret::with_bytes` is renamed `expose`, and
    `Client::fetch` takes `&self` (the connection is behind a mutex, so
    threads take turns), as the spec's Rust section says.
  - **Header stays hand-written, not cbindgen** (the spec says cbindgen).
    It's three functions and seven constants, and cbindgen would add a
    build-time dependency tree for that. Drift is caught instead: a test
    compiles the spec's three declarations against the header with
    `cc -Werror` (C99 and C11), and another pins the Rust exports to the
    same signatures through the type checker. Set
    `OPENVAULT_REQUIRE_CC=1` to make a missing compiler a failure.
  - **Still open in M4:** the spec's `fetch_async` (behind a `tokio`
    feature) isn't written yet. Python's runs in an executor and needs
    nothing from the core. A Rust one is added only if a runner needs it,
    and then without a tokio dependency if possible.
- **N29. M4 step 2: memory scan and fork tests (2026-12-10).**
  - The marker (`scan/marker` in `tests/shared/cases.txt`) is stored
    inverted. Runners hold only the inverted bytes and compare by inverting
    on the fly, so a runner's own copy can never match. Only the fake agent
    (another process) builds the plain bytes.
  - The Rust runner (`crates/fake-agent/tests/memory.rs`) checks four
    things: 0 matches before the fetch, at least 1 during `expose` (so the
    scanner sees locked pages), 0 after release, and at least 1 after
    `expose_as_str_unsafe` (control). `tests/shared/scan.c` is the same
    scanner for the C-based runners, with a self-test in m4-suite.
  - **Fork guard in the C ABI:** a `vault_secret` remembers the fetching
    process. `vault_with_bytes` in a forked child returns -1 and never
    calls the callback; the child's copy of the buffer reads as zeros
    anyway (wipe-on-fork). The Rust `expose` in a child sees zeros (it
    can't return an error without changing the spec's signature); the
    Python binding will raise, using the same check.
  - The scan is Linux-only (no `/proc` on OpenBSD). The fork tests run on
    both.
- **N30. M4 step 4: the Python binding (2026-12-10).**
  - `crates/client-py` builds the `vaultclient` module with PyO3. The
    default build is **abi3 for CPython 3.11+**, one module for every later
    version. The spec says Python 3.10+. The limited API gained the buffer
    protocol only in 3.11, and the buffer protocol is what makes "invalid
    after `use` returns" enforceable: every view, slices included, is
    counted. 3.10 also reached end of life in October 2026. A 3.10 host
    still works: build with `--no-default-features` for a module tied to
    that interpreter version (same code, not abi3). Not tested here: this
    host has only 3.13.
  - `use(fn)` lends a read-only `memoryview`. Views are granted only
    inside `use`. If one outlives it (a kept slice), the secret is zeroed
    at once (new core method `Secret::clear`), `use` raises, and the
    buffer is unmapped when the last view goes. A kept view reads zeros,
    never the secret, and never dangles.
  - Errors are `VaultError` and its subclasses `Refused` (with `.code`),
    `BadName`, `AgentError` and `ProtocolError`. Pickling (every
    protocol), `copy` and `deepcopy` raise `TypeError`. `bytes(s)` and
    `memoryview(s)` outside `use` raise. `fetch_async` runs `fetch` in the
    loop's default executor. `harden_process()` sets `RLIMIT_CORE` to 0
    and, on Linux, `PR_SET_DUMPABLE` to 0.
  - Packaging (open decision 7, native only): the module is the cdylib
    renamed `vaultclient.abi3.so`. Building wheels with maturin comes with
    packaging, and is a build tool rather than a crate dependency.
  - The Python runner (13 tests) passes: every shared case, the leak rules,
    the memory scan (through `scan.c` via ctypes), fork, and
    `multiprocessing` (spawn) refusing to send a secret.
- **N31. M4 step 5: the Perl binding (2026-12-10).**
  - `crates/client-perl` is a hand-written XS module, `Vault::Client`,
    over `libvaultclient`, built with ExtUtils::MakeMaker (core Perl). No
    CPAN dependencies.
  - `with_bytes` passes a reference to a read-only, tainted scalar whose
    buffer is the locked memory (`SvLEN 0`: Perl never frees it,
    reallocates it or shares it copy-on-write). After the callback the
    scalar is pointed at a static empty string. A `die` in the callback is
    caught with `G_EVAL` and rethrown after `vault_with_bytes` returns, so
    a Perl longjmp never crosses Rust frames.
  - Each library handle has one owning object (by `refaddr`). A copy made
    by `Clone` or a hand-made `bless` can't read or free it, so there is no
    double free. A `wipe` from inside the callback is deferred until it
    returns: freeing then would deadlock on the secret's lock.
    Overloading, Storable, JSON, CBOR/Sereal and ithreads are covered as
    the plan says.
  - The Perl runner (51 tests) passes: every shared case (refused codes as
    the code, other errors as -1), the leak rules, fork, and a pure-Perl
    memory scan. The scan reads each chunk into one buffer and inverts it
    in place, so it leaves no copies of its own.
  - Known, documented limits: copying `$$ref`, or matching a regex with
    captures against it, makes unwipeable copies.
- **N32. Independent review of M4 steps 0–4 (2026-12-10).** It found no
  memory-safety bug in the buffer protocol. Fixes:
  - (1) `expose_as_str_unsafe` could return zeros after a close or an
    escaped view. It now refuses then, and the core marks a cleared
    secret (`Error::Cleared`; `Secret::clear` is hidden from the docs).
  - (2) Any code could get a view during another thread's `use()`
    window. A view is now granted once per `use()`, to `use()` itself.
    The callback's slices still work; `memoryview(s)` or `bytes(s)` from
    elsewhere raises.
  - (3) The export count is incremented only for a view that is filled.
  - (4) `close()` during `use()`, from the callback or another thread, now
    waits for `use()` to return instead of zeroing mid-callback.
  - (5) After an I/O or protocol error, a `Client` is marked broken and
    later calls fail at once (threads share it now). `ping` reads into
    zeroizing memory.
  - (6) Documented in vaultclient.h: a callback must not free its own
    secret; the fork guard compares PIDs, so don't rely on it across PID
    namespaces or fork mid-`with_bytes`. Perl defers a wipe from inside
    the callback (N31).
  - (7) and (8): the smaps test now fails if it checked nothing, and the
    Rust scanner's wipe can't be optimised away. The Python scan also
    covers the escaped-view path.
- **N33. Objective-C binding, VClient (M4 step 3, 2026-12-10).**
  `crates/client-objc/` (VClient.h, VClient.m) wraps libvaultclient for
  clang, libobjc2 and ARC.
  - `-withBytes:` lends the bytes to a `NS_NOESCAPE` block. Nothing turns
    them into an NSString or NSData except `-exposeAsStringUnsafe`.
  - An Objective-C exception from the block is caught in the C callback
    and rethrown after `vault_with_bytes` returns, so it never unwinds
    through Rust frames.
  - `-wipe` from inside the block (or another thread) waits until the
    block returns, as in Python and Perl. `-dealloc` frees.
  - Redacted `-description` and `-debugDescription`. No NSCopying or
    NSCoding: `-copy` raises, and keyed and plain archivers get nil in
    place of the secret (`replacementObjectFor...`). A refusing
    `-encodeWithCoder:` would throw through Foundation's archivers, which
    crashed GNUstep. `-init`/`+new` raise: GNUstep's `NS_UNAVAILABLE` may
    expand to nothing.
  - Built with a plain shell script (`build.sh`, using `gnustep-config`)
    rather than gnustep-make: a single .m file needs no GNUmakefile. The
    runner is a plain TAP executable, not XCTest, so it builds the same
    way against Apple's Foundation later (open decision 9, M7).
  - Nothing GNUstep-only is used.
- **N34. Independent review of the Perl and Objective-C bindings
  (2026-12-10).** The C ABI was found sound. Fixes:
  - **Perl (important).** `G_EVAL` catches only `die`. An `exit` in the
    callback (or a die from an exception's overloaded bool) longjmp'd
    through the Rust frames. Worse, Perl's unwinder dropped the last
    reference to the secret, and its DESTROY called
    `vault_secret_free` on the lock this thread held: a hang, reproduced.
    Now a JMPENV frame in the C callback catches every non-local exit,
    detaches the alias, and lets the library call return; then the jump
    resumes. The XS call holds its own reference to the secret object
    and leaves it for global destruction on that path. The error check
    no longer calls overloads.
  - **Perl (minor).** If the callback forced a private buffer onto the
    alias, that copy is wiped and freed at detach. A name with a NUL is
    refused instead of being truncated (Objective-C goes through
    `UTF8String`, which stops at the NUL, and is left as is).
  - **Objective-C (important).** `self` is held with
    `objc_precise_lifetime` during `-withBytes:`, so a block that drops
    the last reference can't run `-dealloc` (and a deadlocking free)
    inside the call. A nested `-withBytes:` on the same secret on the
    same thread raises `NSInternalInconsistencyException` instead of
    deadlocking on the library's non-recursive lock.
  - **Objective-C (nits).** `+accessInstanceVariablesDirectly` returns
    NO, so KVC can't reach the handle. The header says a C++ exception
    from an Objective-C++ block aborts the process (fail closed).
  - New tests: Perl `exit` in the callback (exit code kept, alias
    detached before END), the NUL name, a nested `withBytes:`, and the
    last reference dropped inside the block.

- **N35. Windows key back end, `crates/platform-win` (M5 step 1,
  2026-12-10).** Design: docs/m5-service.md.
  - `platform_win::Pcp` has `platform_tpm::Tpm`'s methods; the agent picks
    one by target (`type Tpm` in identity.rs), so nothing else in the
    agent changes. `Pcp::event_log` and `Pcp::platform_claim` are extra,
    for the evidence wiring still to come.
  - The PCP keeps keys in its machine store, so the stored `Blobs` hold
    names, not TPM-wrapped keys: `ident`/`ak` = (`TPMT_PUBLIC`, PCP name),
    `seed` = (PCP name, RSA-OAEP-SHA256 ciphertext of the X-Wing seed).
    `load` re-reads both public areas and refuses a key swapped in under
    the same name.
  - The EK comes from the PCP as a `BCRYPT_RSAPUBLIC_BLOB`; its
    `TPMT_PUBLIC` is rebuilt from the TCG default template L-1, which the
    vault needs for the EK's name. A TPM whose EK isn't from that
    template fails activation (closed).
  - Layouts from the Windows SDK (RSA and ECC public blobs, P1363
    signatures) are certain. The opaque key blob, the platform and key
    attestation claims and the activation blob are documented only in
    Microsoft's PCP toolkit; their parsers follow it, check every length
    and magic, and are unverified until the Windows host (W2). A wrong
    layout refuses enrollment; it can't weaken a check, because the vault
    verifies every structure and signature itself.
  - **Open point for the host:** the AK is created as a P-256 PCP
    identity key, because the vault verifies ECDSA AK signatures only. If
    the PCP makes only RSA identity keys, the vault needs RSA AK
    verification (RSASSA with SHA-256, through aws-lc-rs: no new crypto),
    a change I'd make then rather than now.
  - Not yet: the keys' security descriptors (service SID, with the
    service work), and wiring the event log into the evidence message.
  - `windows-sys` 0.61.2 becomes a direct, Windows-only dependency
    (DEPENDENCIES.md); no new crate.

- **N36. Named-pipe transport (M5 step 3, 2026-12-10).**
  docs/m5-service.md, "The pipe".
  - The client verifies the server by the pipe object's owner, not by
    opening the server's process: an ordinary account can't open a
    service's process, and only the agent's own account can make itself
    the owner. Clients open at identification level only.
  - Clients get no `FILE_APPEND_DATA` (create instance), the first
    instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, and the server always
    holds one unconnected instance, so the name can't be taken while the
    agent runs.
  - The caller's account comes from its token (impersonation, then
    `RevertToSelf`, with an abort if that fails); exe and app from its
    PID, advisory as on Linux.
  - Known gap: no I/O timeouts on synchronous pipe I/O; overlapped I/O
    once the Windows host can test it.
  - The client library and `vault-fake-agent` depend on `platform-win` on
    Windows only; no new crate (`windows-sys` features only).

- **N37. Windows service wrapper (M5 step 5, 2026-12-10).**
  docs/m5-service.md, "Service" and "Files".
  - `vault-agent install` bakes the connection options into the
    service's command line (a service has no environment) and refuses
    without `-H`, `-N` and `-c`. Quotes in values are refused.
  - On a stop request the agent stops, reports STOPPED and exits; the
    cache is in memory the OS reclaims with the process, as with SIGTERM
    on Unix.
  - All six process mitigations from the design are on, and the agent
    won't run if one is refused (`run -D` only warns). Whether the
    signature policy lets the PCP load is an open point for the host.
  - The state directory and files get a protected DACL from SDDL, built
    from the process's own account, so the same code serves the service
    account and a console test run.

- **N38. Locked memory on Windows (M5 step 4, 2026-12-10).**
  - `memlock` on Windows: `VirtualAlloc`, `VirtualLock` (growing the
    working set on `ERROR_WORKING_SET_QUOTA`, up to 16 times, by more each
    time, as threads compete for the room: PR #8, 2026-12-28; the service holds
    `SeIncreaseWorkingSetPrivilege` for that), then
    `WerRegisterExcludedMemoryBlock`. Any failure refuses the buffer
    (fail closed), as on Unix.
  - Honest limits: only Windows Error Reporting respects the exclusion;
    an administrator's debugger or `MiniDumpWriteDump` still reads the
    pages (on Unix, root can read process memory too). There's no fork,
    so wipe-on-fork doesn't apply; the C library's pid guard is inert.
  - WER caps exclusions (512 by the SDK constant), below the agent
    cache's 4096 entries. Kept fail-closed rather than skipping the
    exclusion; the real limit gets measured on the Windows host (W4), and
    the fix if it bites is one excluded arena for the cache, not weaker
    buffers.
  - **The ceiling, as merged (2026-12-29):** every live `LockedBuf` takes
    one exclusion, so a Windows process holds about 500 at once, with a
    few taken by its own keys. The agent's cache takes one per cached
    secret, so a Windows host that needs more than about 500 secrets at
    once gets refused fetches (failing closed, logged), not weaker
    buffers. No Windows host is planned near that; if one is, the arena
    above is the fix. Not yet measured on Windows itself.

- **N39. Independent review of the Windows code (2026-12-10).** Not yet
  run on Windows; the review read the code against the Win32 contracts.
  - **Fixed (high):** the client asked for `GENERIC_READ|GENERIC_WRITE`,
    more than the pipe grants, so no client could connect; it now asks
    for exactly `0x120083`. State files and PCP keys were permissioned
    for whoever ran the command (an administrator during `enroll`), which
    for software keys would have let every process of that admin read
    them, and left the service unable to open anything: they now name
    `SYSTEM`, Administrators and `NT SERVICE\vault-agent` explicitly
    (install before enroll), and Windows refuses software keys.
  - **Fixed (medium):** the caller's token is read through the
    effective-token pseudo-handle (no access check against the client's
    token DACL); the state directory and its parent refuse reparse points
    and untrusted owners; a failed install deletes the half-configured
    service; recovery restarts after reported failures too; start errors
    go to the event log with a service-specific exit code; the clients
    group must be a local group, looked up qualified.
  - **Fixed (low):** `accept` reports the right error; the client and
    server refuse non-local pipe names; service arguments refuse a
    trailing backslash; the working-set privilege is enabled at start.
  - **Recorded, not changed:** `exe` often empty (write Windows policy
    by account), PID captured at connect, pipe-name hold during restarts,
    `exit` in the control handler, and the PCR bank (docs/m5-service.md).
    The seed decrypts into a zeroizing buffer, as on Linux; the doc that
    said "locked buffer" was corrected.

- **N40. Rollback witnesses all unreachable at unseal (Dan, ask 11735,
  2026-12-10).** The vault refuses to serve: it stays sealed and
  `status` says why. Two admins can approve a one-time
  `unseal --without-witnesses` (the two-person flow, N23). It is logged,
  and the first witness to come back is checked against the counter; a
  witness ahead of the local root then halts the vault. Built in M6
  piece 2 (docs/m6-plan.md).

- **N41. The agent's pipe no longer denies the NETWORK group
  (2026-12-10).** The first Windows test run, over ssh, was refused: a
  token from an ssh or WinRM logon carries `NT AUTHORITY\NETWORK` even
  for local processes, and the pipe's DACL denied that group. The deny
  protected nothing that `PIPE_REJECT_REMOTE_CLIENTS` doesn't already
  (remote clients never reach the DACL), and it would have refused
  deployment scripts and remote-admin sessions that can use the agent on
  Linux. Access is now: the clients group, by local membership; remote
  clients refused by the pipe mode. The server itself (vaultd) runs only
  on OpenBSD and Linux, so its tests are not run on Windows (W1).

- **N42. Windows attestation keys are RSA 2048 with RSASSA-PKCS1-v1.5
  and SHA-256 (2026-12-10, found on the Windows host).** The Platform
  Crypto Provider creates P-256 identity (attestation) keys with a fixed
  ECDSA-**SHA-1** scheme, and has scheme properties only for RSA keys
  (`NCRYPT_PCP_RSA_SCHEME_PROPERTY`, `…_HASH_ALG_PROPERTY`). Checked on
  the host: an RSA identity key with RSASSA and SHA-256 requested comes
  out as a restricted signing key with scheme `RSASSA/SHA256`, 2048 bits.
  So on Windows the AK is RSA, and the vault verifies RSASSA-PKCS1-v1.5
  SHA-256 signatures over `TPMS_ATTEST` as well as ECDSA P-256 (Linux
  keeps P-256). This is standard verification through aws-lc, not new
  cryptography. Accepting SHA-1 attestation was rejected. The identity
  key stays P-256; the PCP gives it a NULL scheme (chosen per signature,
  allowed for unrestricted keys), so the decoder accepts NULL there but
  still requires a fixed scheme on restricted keys. Also found: the PCP
  key-blob magic is `0x4D504350` ('MPCP'), and `NCryptDeleteKey` refuses
  `NCRYPT_SILENT_FLAG`.

- **N43. The identity key is bound to the TPM by credential activation,
  not by an AK certification (2026-12-10, found on the Windows host).**
  The spec's wording (step 4 of TPM enrollment): the vault runs credential
  activation "to prove the AK and identity key live in the TPM holding
  that EK". The first implementation activated the AK only and had the AK
  certify the identity key (`TPM2_Certify`). The Windows PCP can't do the
  latter: its key claim ignores the authority key it is given and signs
  with a key of its own, over SHA-1 (Windows' key attestation statement).
  It does activate through any of its keys. So the vault now makes two
  credentials under the EK, one for the AK's name and one for the
  identity key's, each an HMAC under its own label
  (`openvault/activate/ak/v1`, `…/ident/v1`); the host recovers both
  (`TPM2_ActivateCredential` with each key) and returns them
  concatenated. A key's name covers its public area with `fixedTPM`,
  `fixedParent` and `sensitiveDataOrigin`, so recovering its credential
  shows a TPM-made key in the TPM holding the EK, which is what the
  certification showed. The certification fields are gone from
  `TpmEvidence`; Linux does the same (checked on swtpm). Also: `MAX_SIG`
  is 262 (an RSA 2048 `TPMT_SIGNATURE`) and `MAX_ACTIVATION` is 64.

- **N44. Failover is manual, and `vaultctl promote` is two-person (M6,
  2026-12-10; open decision 13).** The spec's recommendation: manual in
  v1, `vaultctl promote` on the standby "after confirming the primary is
  down". Stricter than the spec's two-person table, which doesn't list
  `promote`: a wrong promotion is a split brain, and "the primary is
  down" is the judgment a second admin should share. Seam: promotion is
  one keeper operation, so automatic failover later only adds a caller.

- **N45. Off-box targets (M6, 2026-12-10; open decision 15).** The
  spec's recommendation: a local log host for the live audit stream, and
  object storage with a retention rule for backups (ciphertext only).
  The logger ships the stream itself, as the spec's process table has it
  (`pledge("stdio wpath inet")`), to `vault-collect` on the log host over
  the vault's TLS configuration (hybrid PQ, mutual auth with certificates
  from the internal CA). The log file is the buffer: on connect the
  collector reports its head and the logger sends from there, so an
  outage loses nothing and needs no spool. Backups are written as bundles
  for a separate uploader (piece 5): no vault process holds an object
  storage client or credentials.

- **N46. The collector is a rollback witness (M6, 2026-12-10).** The
  audit stream carries every signed root, so `vault-collect` (ours)
  stores entries append-only, refuses one that doesn't chain, and answers
  "latest root" with the newest root entry it holds. It holds no keys:
  the keeper verifies the root's signature itself (spec: "vaultd refuses
  to serve if its root is older than what the standby or the off-box log
  has seen").

- **N47. TPM NV counter on Linux servers (M6, 2026-12-10).** As the spec
  says: an NV counter index through `platform-tpm`, incremented with every
  root and read as a witness at unseal. OpenBSD has no TPM stack; there
  the witnesses are the standby and the collector.

- **N48. Windows agent: unrestricted service SID now, TPM broker in M9
  (M5, 2026-12-10; Dan, ask #11759).** The spec asks for a "restricted
  service token". With `SERVICE_SID_TYPE_RESTRICTED` the token is
  write-restricted and the Platform Crypto Provider can't open the TPM
  (tested on the vTPM VM). The agent installs with the unrestricted type;
  everything else stays (virtual account, two privileges, process
  mitigations, no desktop). M9 hardening splits a small unrestricted TPM
  broker (sign, quote, activate, unseal) from a write-restricted network-
  and pipe-facing process.

- **N49. A vault with no rollback witness configured needs `-N` (M6
  piece 2, 2026-12-10).** The spec has the vault refuse to serve when its
  root is older than what the standby or the off-box log has seen, and
  N40 refuses when every witness is unreachable. Neither says what to do
  when none is configured. I made it an explicit choice: `vaultd serve`
  without `-L` (or, later, a standby or TPM counter) refuses to unseal
  unless `-N` is given, so a production vault can't lose its rollback
  protection by a forgotten flag. Tests and single-node development pass
  `-N`. Witnesses are checked before any key blob is opened: a
  rolled-back database never unseals. A witness's root must verify under
  the root key, or it isn't counted. The two-admin one-time unseal
  without witnesses (N40) is next: while sealed the keeper can't yet
  check admin signatures (the CA key is sealed), so it needs its own
  design.

- **N50. Independent review of M6 pieces 0-2 (2026-12-10).** Six
  findings. Fixed:
  1. (High) The witness check read the store's root on its own, unverified,
     and the ledger rebuild read it again: a compromised store could show
     the witnesses the newest root and the ledger an old one. Unseal now
     rebuilds and verifies the ledger first (it needs only the public root
     key) and checks the witnesses against that same root, still before
     any key blob opens. A store answering two different roots is tested
     and fails against the old order.
  2. Dead connections could fill the collector's slots and block every
     unseal: handshakes and authenticated loggers now have separate
     limits, an authenticated connection idle for five minutes is
     dropped, and the shipper sends a heartbeat (a head check) every
     minute.
  4. The shipper's backoff now resets after a good connection.
  6. A panic in the shipping thread ends the logger, so the set restarts,
     rather than stopping shipping silently.
  Accepted, with reasons:
  3. An empty collector takes whatever log the vault holds first, so a
     vault rolled back at the same time as its collector is replaced
     would seed it with the old history. The collector's integrity is
     what a witness assumes; replacing a collector is an operator act,
     and the runbook (piece 6) will have it seeded from a verified copy
     (`vaultctl audit check`) rather than empty.
  5. `inet` lets the logger connect anywhere and listen. Narrowing it
     (Landlock network rules for one port, or connecting before
     confinement) is listed for M9 hardening.
  Also added: a round-trip test of every witness answer through the
  logger channel.

- **N51. Promote: quorum unseal, then two admins' signed votes (M6,
  2026-12-10).** N44 makes `vaultctl promote` two-person. The keeper
  checks an admin's signature only when unsealed (the CA and allowlist
  are verified with keys it holds), so a standby is unsealed first, by
  the share quorum, as the spec's promote step has it. Then two
  different admins (by key) each send a signed `ADMIN_PROMOTE` within 15
  minutes; the first vote is held in memory (a restart forgets it, which
  fails safe). The standby can't use the stored two-person operations:
  they write records, and a standby writes nothing of its own. Promotion
  writes a `promoted` marker before the vault acts as a primary; with it,
  `--standby` is ignored, so a restart can't turn it back into a
  standby that would take its old primary's replication (split brain).
  Fencing the old primary stays the operator's (runbook); it can no
  longer write, because the promoted vault refuses its replication.

- **N52. A write is confirmed once the standby holds its root (M6,
  2026-12-10).** The review of piece 3 found that a standby drops an
  unrooted record when its store reopens, so a write confirmed after
  only the record reached the standby could be lost on failover. Now,
  if the root doesn't reach the standby, the primary catches it up at
  once and confirms the write only if that works; otherwise the client
  gets UNAVAILABLE although the write is committed on the primary (a
  read shows it). A client that retries blindly may write a version
  twice; `vaultctl` says to read back first. At promotion, a pending
  record left by the old primary is kept if it checks out (version
  rules, tree, and a decrypt under the vault's key) and signed into a
  root; otherwise discarded. Either way the new primary starts with
  nothing pending. Also from the review: a cut-short catch-up no longer
  wedges the standby; a standby whose store fails restarts; catch-up
  records must arrive at the right index; and the replica process
  bounds its connect (5 s) and each read and write (15 s), and fails
  fast for 2 s after a failure, so an unreachable standby can't hold
  the keeper for minutes per write.

- **N53. The scrub runs at requests, not on a timer (M6, 2026-12-11).**
  The spec's 24-hour scrub runs in the keeper at the first request after
  start and then at the first request after each 24 hours: the keeper
  wakes only for requests, and a timer thread there would be new
  machinery for the same effect, since monitoring polls `status` (which
  is a request). The store's part re-reads the snapshot, log and root
  from disk and checks them byte for byte against memory and the root
  key; the keeper's checks each record against its ledger and decrypts
  every value. A failure halts (sealed or not); the restart then fails
  at open on the same damage, so the vault stays down until an operator
  restores. The scrub of a large vault blocks the request that triggers
  it. Not done yet: the spec's 24-hour child restarts. Any child's exit
  restarts the whole set sealed (M1), so under quorum-only unseal a
  daily restart means a daily two-person unseal. Dan (ask 11876, C):
  no daily restarts until M8; with `hsm-pin` unseal in place, restart
  the whole set daily.

- **N54. Backup bundles: one file, ciphertext and public data only (M6,
  2026-12-11).** A bundle (`backup/<counter>.ovb` in the data
  directory, the newest 7 kept) holds the signed root, every committed
  record (values sealed under the master key), the sealed master-key and
  signing-key blobs, the public root key and the CA certificate, with a
  trailing SHA-256 that catches damage early; trust comes from the root
  signature over the records' Merkle tree. The store process writes it
  (it holds the data; the keeper has no filesystem). Left out, because
  they are stored in clear and a bundle goes off-box (spec: ciphertext
  only): `unseal.key` and the TLS, node and logger keys. So a restore
  must bring or make the unseal key; that is for the restore command
  (with `restore --allow-rollback`), still to come. `backup verify`
  restores the newest bundle into a scratch directory, opens it as a
  store would and scrubs it. An unsealed primary writes one daily and
  checks the newest weekly, at requests like the scrub (N53); failures
  are logged and retried hourly, and don't stop the vault. Shipping
  bundles off-box (object storage with a retention lock) needs a bucket:
  Dan's spend, when we get there.

- **N55. `restore --allow-rollback`: same vault, newer root (M6,
  2026-12-11).** A restore is a two-person operation (`Op::Restore`,
  signed like a delete, approved with `approve`) naming a bundle in the
  vault's own `backup/` by its root counter. Checks: the bundle's root
  verifies under the vault's root key (store and keeper), its records are
  that root's Merkle tree, and its key files are this vault's (the same
  master key, or its records wouldn't open). The keeper signs a new root
  over the bundle's tree with the next counter, so the rollback is a
  newer root and no witness (standby, collector) refuses it; the old and
  new counters go to the log. The store writes a `restore` marker (the
  bundle's counter and the new root), rewrites the log, drops the
  snapshot, writes the root, then removes the marker; a crash in between
  is finished at the next open. After it: the keeper reloads its ledger
  and policy (a policy version number may now mean other text), and
  agents get an INVALIDATE for every name the vault held before, since
  version numbers may be issued again for other values (offline agents
  drop theirs at soft expiry). A linked standby holds a different history
  and refuses to be written over, so writes fail until it is seeded
  again from this vault (runbook). Restoring onto other hardware, where
  `unseal.key` and the TLS key must be brought or made (N54), is still
  open.

- **N56. Unseal without witnesses: gated sealed, confirmed unsealed
  (M6, 2026-12-11; builds N40).** Each admin sends
  `ADMIN_UNSEAL_WITHOUT` (`vaultctl unseal --without-witnesses`), signed
  like a one-admin request, naming the root counter the sealed vault
  reports; it must be within the clock-skew window. The sealed keeper can
  only gate it: the CA certificate comes from the store unchecked (the CA
  key is sealed) and the admin allowlist is a sealed record. So two
  different keys' approvals of the store's verified root let the next
  unseal skip the witnesses, and once the shares open the master key
  every approval is verified again in full (CA key, allowlist); fewer
  than two listed admins halts the vault before it serves anything. The
  witnesses then move to the unsealed vault and are asked at most once a
  minute, at requests (as the scrub, N53). The first answer decides: a
  root below the unseal counter, the unseal root itself, or one this
  vault signed since (it remembers each counter's Merkle root) agrees and
  ends the checks; any other root, or a bare counter above the newest,
  halts the vault. Both admins and the outcome are in the vault's log;
  the requests are audit entries (`unseal-without-witnesses`).

- **N57. In-memory MACs: what is guarded, and a mismatch stops the
  process (M6, 2026-12-11).** `guard::Guarded<T>` keeps HMAC-SHA-256
  over a value's canonical bytes, under a random key made once per
  process, and checks it on every read. Guarded: the keeper's ledger
  tree (frontier size, Merkle root, counter), each name's head (latest
  version, deleted) and each record's leaf hash, each with the name it
  is filed under, so one MAC per use whatever the history's length; and
  the policy process's policy text, parsed again for each decision, so
  the parsed rules never outlive a request. Enrollments aren't cached
  (read from the store per request). The store's memory is checked by
  the keeper on use (every record against its leaf hash; a root commits
  only if the trees match) and by the daily scrub. A mismatch aborts the
  process: memory can't be trusted, any child's exit restarts the set
  sealed, and the state is rebuilt and checked from disk. A wrong answer
  is never served; the cost is an unseal after a real bit flip.

- **N58. An HSM vault wraps DEKs in the YubiHSM's own format, in
  software too (M8, 2026-12-11; docs/m8-plan.md).** The YubiHSM 2 wraps
  data only as AES-CCM with its 13-byte nonce and 16-byte tag, no AAD; a
  standby has no HSM and opens the same replicated records (spec
  § Replication). So a vault with an HSM writes storage format 2: the DEK
  is wrapped as `nonce(13) || AES-256-CCM || tag(16)` under MK, by the
  HSM in `hsm-pin` mode and by `crypto::hsmwrap` (RustCrypto `ccm`,
  checked against OpenSSL's vectors) after a quorum unseal. MK is an
  AES-256 key held in the HSM as a non-exportable wrap key and, sealed
  under RK as today, for recovery and the standby: "MK never in host
  memory" is a property of `hsm-pin` mode, as the spec's "RK is not used
  day to day" implies. The record's ciphertext stays XChaCha20-Poly1305
  under the DEK with the full AAD, which keeps the binding the format 1
  wrap AAD gave; the double wrap becomes wrap, unwrap and compare. Format
  1 vaults are unchanged; moving one onto an HSM is an MK rotation.

- **N59. `hsm-pin` unseal: the PIN opens a device session; signing keys
  from `keys.hsm` (M8, 2026-12-11).** `vaultd init` with an HSM puts MK
  into the device behind the PIN (a YubiHSM authentication key's
  password) and writes `keys.hsm`: an MK probe and a fresh KEK, both
  wrapped under MK in the device's format, and the signing-key bundle
  sealed under the KEK. The ceremony opens `keys.hsm` once through the
  device, which proves the device holds this MK. At unseal, vaultctl
  seals the PIN to the keeper's unseal key under its own context
  (`unseal-hsm-pin`, so a share can't be sent as a PIN or the reverse);
  the keeper checks the history and witnesses as for shares, opens a
  session, unwraps the probe and the KEK, opens the bundle and wipes the
  KEK. MK stays in the device; the write path's MK check unwraps the
  probe. A wrong PIN is DENIED and the device counts it. The shares still
  unseal the same vault (MK sealed under RK; format 2 in software). Built
  against `hsm::Simulated`; the YubiHSM 2 back end waits for a device.

- **N60. The daily restart: an HSM vault's whole set, 24 hours after
  each unseal (M8, 2026-12-11; Dan's answer C to ask 11876, N53).** The
  keeper, 24 hours after an unseal, writes `daily-restart` to the audit
  log and exits; the parent restarts the whole set, sealed, and it
  re-reads everything from disk (spec § Detection). The vault then
  waits for the PIN (spec decision 3). Counted from the unseal, not the
  start, so the restart comes about when an operator was there the day
  before, not at the hour a crash last restarted the set. Only a vault
  with an HSM restarts daily: a quorum-only vault or a standby would
  need k admins every day, which decision 3 keeps for recovery, MK
  rotation and the standby. An idle keeper now wakes every minute
  (`poll` on its channel, allowed under `pledge("stdio")`) to run what
  is due, so the scrub, the witness recheck and the backups no longer
  wait for a request. `vaultd -D -T SECONDS` shortens the day for drills.

- **N61. A clone claim suspends the host; it doesn't revoke it (M9,
  2026-12-12; Dan's yes to ask 11901, item 3). A deviation from spec §
  Moves, clones and revocation.** The frontend sees an enrollment keep
  moving between addresses (`CLONE_MOVES` in `CLONE_WINDOW`) and tells the
  keeper (`K_CLONE`). The keeper can't check that claim, so under the
  spec's "revokes that identity" a compromised frontend could revoke
  every host for good. Now the claim moves an active host to `Suspended`,
  the state a failed TPM renewal already uses: no certificates and no
  secrets (fetches are DENIED even on a certificate still within its
  hour), listed in `vaultctl pending`, and back to active only by
  `vaultctl enroll approve` with a fresh review hash. Other states are
  left alone, so a revoked host stays revoked. Its sessions still get the
  `REVOKED` push, which purges the agent's cache and stops it serving
  until it is restarted. That keeps the spec's purge, with no new wire
  message. The audit event is `clone-suspend`, and the vault still
  closes every session of that host. An admin who decides the host
  really was copied revokes it with `vaultctl revoke` and rotates what
  it could read (runbooks/hosts.md).

- **N62. Recovery onto new hardware: `vaultd recover`, a console
  ceremony with k shares (M9, 2026-12-12; Dan's yes to ask 11901, item
  1).** A bundle holds the database, MK and the signing keys sealed
  under RK, and the public root key and CA certificate. It doesn't hold
  the machine's keys (TLS, unseal, logger, node; N54), and they stay out:
  a stolen backup must not let anyone impersonate the vault. `recover -d
  DIR -b BUNDLE -s NAMES [-A COLLECTOR_LOG] [-o OUTDIR]` reads k shares
  at the console. The shares must open the bundle's `mk.blob` and
  `keys.blob`, and those keys must be the root key the bundle's root is
  signed under, so only the shareholders' own vault comes back. It
  writes the records under a fresh root signed by the recovered root
  key. It issues a new TLS certificate from the vault's own CA, a new
  unseal key (so a new `keeper.pub`, with the same root and admin-seal
  keys) and new logger and node certificates, as `init` does. Admin and
  agent certificates keep working, because the CA doesn't change. No new
  network command.
  **The rollback witnesses.** The collector holds the whole audit chain
  in the vault's own file format. `-A` takes a copy of it. The copy is
  verified under the recovered audit and root keys, refused if its
  newest root is older than the bundle, and installed as the new log.
  The new root takes the counter after the newest root in it, and the
  ceremony appends that root and a `recover` event, both signed. The
  chain then verifies end to end, the collector sees a newer root and
  takes the new entries, and the counter is one past the last, as the
  verifier requires, with no arbitrary jump. Without `-A`, the root is
  the bundle's counter plus one in a fresh log. A collector that still
  holds the old chain then refuses it, and the vault won't unseal past
  it. That fails closed. The operator brings the copy, or starts the
  collector afresh too when it was lost as well.
  **An HSM vault** comes back without `keys.hsm`: format-2 records open
  in software (N58), and the shares unseal it. Moving it onto a new HSM
  is MK rotation (m9-plan.md). A standby is set up afresh with `-S`.
  Drill: `tools/m9-recover`.

- **N63. Off-host backups: a nightly upload by a root script, outside the
  vault's processes (M9, 2026-12-12; Dan's yes to ask 11901, item 2, and
  to ask 11922 for devops to build the bucket).** The target is an OCI
  Object Storage bucket (private; a 90-day retention rule
  locked once the first upload drill passes) that devops builds. The
  vault gets a write-only pre-authenticated request URL (object writes,
  no read, no list) in `/etc/openvault/backup-url`, mode 0600. A restore
  credential with read access stays off the vault hosts. The vault's
  processes keep no network beyond what they have: the store writes
  bundles to the spool as before, and `openvault-backup-upload`
  (packaging/backup-upload.sh) runs from cron or a systemd timer. It
  PUTs each bundle not yet sent under `HOST/TIMESTAMP-COUNTER.ovb`, so
  no name is reused, and lists what it sent in `backup/.uploaded`. A
  failure is retried on the next run. It passes the URL to curl on
  stdin, so `ps` doesn't show it, and refuses a URL file that others can
  read or that isn't https ending in `/o/`. A stolen URL can only add
  objects, and retention keeps each one for 90 days. Versioning is off:
  OCI refuses a retention rule on a versioned bucket, and with names never
  reused it would add nothing (devops, 2026-12-12).
  **What the bucket holds:** bundles, with values sealed under MK and MK
  and the signing keys sealed under RK, so they are useless without k
  shares. Secret names, versions and times are in clear, as in the
  vault's own log on disk; that is the spec's record format, and adding
  a layer of encryption here would be inventing crypto. Needs curl
  (`pkg_add curl` on OpenBSD). Drill: `tools/m9-upload` (a local
  write-only PUT server in place of the bucket), and one real upload to
  the bucket from the OpenBSD build VM on 2026-12-12 (seen by devops;
  the URL is AnyObjectWrite, so no reads or listing). The retention lock
  was set the same day and takes effect 2026-12-26 (OCI's 14-day delay);
  until then the rule is enforced but editable.

- **N64. vaultd's children run as an unprivileged user (M9, 2026-12-12;
  Dan: "do 1-3"; spec § vaultd server: "six unprivileged children").**
  One user for every child, `_vaultd` on OpenBSD and `vaultd` on Linux
  (`serve -u USER`), as smtpd and relayd do. Per-role users would add
  little: each child is already pledged or under seccomp with no
  ptrace, and non-dumpable. The parent stays root. It looks the user up
  before it confines itself, hands the data directory tree to it (lchown,
  no symlinks followed; `init` and `recover` make root's files), and
  passes `-U UID:GID` to each child. A child locks its memory as root
  (`mlockall(MCL_CURRENT | MCL_FUTURE)`), raises `RLIMIT_MEMLOCK` to
  unlimited so locked memory can still grow once unprivileged, then
  calls setgroups, setresgid and setresuid. It checks that the IDs took
  and that `setuid(0)` and `seteuid(0)` fail, and clears the dumpable
  flag again, since Linux resets it when the IDs change. Only then does
  it read input or confine itself. The Linux parent's filter, which
  children start under, allows those calls. The keeper reads a simulated
  HSM file (`-H`, dev only) before dropping. A missing user stops `serve`;
  `-u root` keeps the old behaviour, with a warning, and so does `-D` run
  without root. install-vaultd.sh creates the user, and the port's PLIST
  does too (uid 800, a placeholder). The drills run with `-u nobody`,
  and m2-smoke checks that every child runs as that user. vault-collect
  still runs as root: it is a separate host and a later step.

- **N65. Master key rotation: `vaultd rotate-master`, an offline console
  ceremony (M9, 2026-12-12; Dan: "do 1-3"). A deviation from spec §
  Commands, which lists `rotate-master` under vaultctl (quorum).** The
  quorum is the same: k shares rebuild RK, which the new MK must be
  sealed under. Taking them at the stopped vault's console, as `recover`
  does (N62), keeps RK out of a serving keeper and adds no network
  command. The reserved `ADMIN_ROTATE_MASTER` frame stays unused. The
  vault being stopped is checked, not assumed: `serve`'s parent holds
  `serve.lock` (flock) for its lifetime, and `recover` and
  `rotate-master` refuse without it. A second `serve` on the same
  directory now refuses too.
  **What changes:** a new MK, sealed under RK as `mk.blob` (software kind,
  format 1). The same key bundle is re-sealed as `keys.blob` with the new
  MK's check value. Every value record, every version, is opened under
  the old MK and sealed again by the keeper's own record path, with a new
  DEK and the read-back check; tombstones are kept as they are. The
  shares, signing keys, CA, admin-seal key, `keeper.pub` and every
  certificate stay the same. The new log is signed under the next root
  counter. The audit log must end at the current root (or be absent);
  the root and a `rotate-master` event are appended and signed, so the
  chain verifies and the collector takes it. A backup under the new MK is
  written at the end.
  **Crash safety:** every changed file is staged as `NAME.rotate`, the
  `rotate` marker commits, and `rotate::finish` (run by `Store::open`)
  renames forward after the marker or discards before it. Tested by
  aborting a child at both points.
  **Limits:** an HSM vault (`keys.hsm`) is refused until a device exists
  (Dan, 2026-12-12: no HSM for now). A recovered HSM vault comes out in
  software. A standby must be re-seeded. Older bundles still open with
  the old MK and the shares; after a compromise, old copies of the
  database stay readable by whoever holds the old MK, so the runbook
  still says to change every secret at its source. Drill:
  `tools/m9-rotate`.

- **N66. The Windows agent is a TPM broker and a write-restricted child
  (M9, 2026-12-12; Dan: "do 1-3"; completes N48).** The service process
  keeps the unrestricted service SID the Platform Crypto Provider needs,
  loads the TPM keys, and starts `vault-agent [conn] child` with
  `CreateProcessAsUserW` under a write-restricted copy of its own token
  (no extra privilege needed for a restricted copy of one's own token).
  The restricting SIDs are the account, Everyone, `WRITE RESTRICTED`
  (S-1-5-33) and the logon SID, as the SCM uses for
  `SERVICE_SID_TYPE_RESTRICTED`. The child serves the pipe and the vault
  connection; it refuses to serve unless `IsTokenRestricted` says so.
  **Protocol** (`agent::broker`): the child's stdin and stdout, frames
  `op ‖ u32 len ‖ body` up to 64 KiB, and only these ops: identity
  point, KEM seed (once per connection), sign a 32-byte digest, quote a
  nonce over the **broker's** PCR set (the child can't pick PCRs),
  activate a credential through the AK or the identity key. No key
  creation, export or deletion: enrollment runs as an administrator, in
  one process, as before. A TPM failure is an answer; a malformed frame
  ends the connection, and the broker kills the child.
  **Lifetimes:** only the three standard handles are inherited
  (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`); the child is in a
  kill-on-close job; the broker hardens itself (no child processes)
  right after the spawn; when the child exits, the broker exits and the
  SCM restarts the service.
  **What the child still can do:** sign with the identity key and get
  quotes, through the broker, for as long as it runs: the same as
  before, which is what the agent needs. What it loses is write access
  wherever a DACL doesn't also grant one of its restricting SIDs.
  **Tested on the Windows vTPM VM:** enrolled, fetched `app/key` through
  the pipe with both processes running as `NT SERVICE\vault-agent`; a
  child started directly (unrestricted) refused; killing the child
  stopped the broker and the SCM restarted both; killing the broker took
  the child with it; a fetch worked after the restart. The broker
  protocol has unit tests on Linux (round trips, the PCR set, one seed,
  malformed frames).
- **N67. Signed admin requests issued before the current unseal are
  refused; a catch-up's root is checked before anything is discarded
  (M9, 2026-12-14; the two M6 review leftovers).** The keeper remembers
  signed request IDs for the freshness window (±5 min) to refuse replays,
  but only in memory: a request captured just before a restart could be
  accepted once more after the next unseal. That covered every signed
  one-admin request (put, rotate, revoke, enroll), not only a promote
  vote. Now the vault notes when it was unsealed and refuses a request
  whose `issued_at` is earlier. An admin whose clock lags the vault's
  sees "stale" for at most the skew right after an unseal, and retries.
  Separately, a standby's `CatchupBegin` used to discard its pending
  record before the store checked the root's signature; the store now
  verifies first, then discards, so a forged root (only a node
  certificate can send one) changes nothing. Tests:
  `a_signed_request_from_before_a_restart_is_refused_after_it` and the
  forged begin in `a_standby_far_behind_catches_up_as_a_stream`; each
  fails without its fix.
- **N68. vault-collect runs as the unprivileged vaultd user (M9,
  2026-12-14; found when the packaged collector ran under rcctl).** It
  ran as root for its whole life, unlike vaultd's children (N64). Now,
  started as root, it locks its memory, reads `collect.key`, binds, gives
  its directory to `_vaultd` (OpenBSD) / `vaultd` (Linux), and drops to
  it before accepting any connection; then pledge/unveil or
  seccomp/Landlock as before. `-u USER` picks another user and `-u root`
  keeps root with a warning, through the same lookup vaultd uses
  (`privsep::resolve_user`). The drills pass `-u nobody`, and m2-smoke
  checks the collector's user. install-vaultd.sh now creates the user for
  `-c` too.
- **N69. A standby's ledger advances by the new records; each
  replication call has an overall deadline (M9, 2026-12-14; the last two
  M6 review leftovers).** An unsealed standby rebuilt its whole ledger
  from the store on every replicated root (O(n) reads and hashes per
  write). `Ledger::advance` now applies only the records past the ones it
  holds and checks the result against the signed root; if the store's
  tree doesn't extend the ledger's (a shorter tree, a version error, or a
  merkle mismatch) it falls back to the full rebuild, which checks
  everything (test: `an_unsealed_standbys_ledger_advances_by_the_new_records_only`,
  including the fallback). The primary's replica process bounded each
  socket read by 15 s, but not a whole call: a standby sending a byte at a
  time could hold the keeper, and every request behind it, indefinitely.
  Each call (send and reply) now must finish within 20 s; every socket
  operation gets what's left of that. Not tested with a slow-drip
  standby (it needs a TLS peer with a node certificate); m6-replicate
  passes.
- **N70. The external security review is deferred until real secrets
  are planned (Dan, ask #11957, option D, 2026-12-14).** The spec wants
  one external review before production. Dan chose to defer it: the
  vault holds test secrets only until a review is done, and no funding
  application or quote request goes out until then. The bundle in
  `docs/review/` stays ready; the options researched (Sovereign Tech
  Agency, OSTIF, Alpha-Omega, NLnet, a scoped boutique review, an
  independent cryptographer) are in the ask. Production with real
  secrets still waits on it.
- **N71. vaultd's parent stops its children on SIGTERM, SIGINT and
  SIGHUP; the children's parent watch can't die quietly (M9,
  2026-12-14; found in the first install on real hosts, test secrets
  only).** (1) The parent had no handler for SIGTERM, so `rcctl stop`
  killed it at once and returned; the children exited up to a second
  later (parent watch, or their channel closing), and an `rcctl
  restart` in that window failed with "Address already in use". The
  parent now notes the signal (an atomic flag set by a `sigaction`
  handler, installed before the pledge), stops and waits for every
  child, then exits 0. A drill step in m2-smoke checks that no child
  outlives the parent and that a restart binds at once; it fails
  without the fix. (2) The parent watch reported with `eprintln!`,
  which panics when stderr is gone (the children of a vaultd started
  from an ssh session that then closed); the panic ended the watch
  thread and the orphans ran on, holding the port, until killed by
  hand. It now writes with the error ignored, then aborts. Also
  corrected: standby.md said a promoted vault refuses writes until it
  has a standby; it takes them on its own, as the m6-replicate drill
  expects.
- **N72. Locked memory on macOS (M7).** macOS has neither wipe-on-fork
  nor a per-range core-dump exclusion, so `memlock` failed closed there.
  It now marks each locked range `minherit(VM_INHERIT_NONE)`: a forked
  child has no mapping at that address, so a read faults and kills it
  instead of returning zeros (a test checks the child dies by a
  signal). This meets spec rule 1, that a child never sees a secret, by
  a different route. Core-dump exclusion on macOS is process-wide only:
  `sandbox::harden` sets `RLIMIT_CORE` to 0, which the agent does before
  it loads any key. A process that uses the client library without
  hardening can be core-dumped with secrets in it if the user turns
  cores on (macOS writes none by default). Also for M7: macOS gets its
  own `drop_privileges` (`setgid`/`setuid` run as root set all three
  IDs; macOS has no `setres*id`) with the same checks afterwards, and
  the caller check reads `LOCAL_PEERCRED`/`LOCAL_PEERPID` and then
  admits only root, the agent's own user and members of `vault-clients`
  by the peer's own kernel credentials, on top of the socket's mode.
  macOS has no `mlockall` either, even for root (found on the test
  Mac). There the agent turns core dumps off and relies on `memlock`'s
  per-buffer `mlock` for every key and secret buffer, instead of
  refusing to run; other heap memory can reach swap, which macOS always
  encrypts.
- **N73. Normal secrets may go in before the external review, on two
  conditions (Dan, ask #12067, 2026-12-14).** This narrows N70. Only
  secrets that could be replaced within a day go into the vault, and
  another copy of each is kept elsewhere until the review is done.
  Top-tier secrets still wait for the review. Nothing is installed on
  the vault hosts and no real secret is loaded until Dan approves the
  reinstall of the N71 package as a separate ask.
- **N74. The macOS agent drops root in-process (M7 step 3).** The plan
  was a root parent holding the Secure Enclave helper's pipes, with the
  agent proper as an unprivileged `_vaultagent` child, as on Windows
  (N66). Built instead: `vault-agent run` starts the helper as a root
  child, loads its identity, binds the socket (root:vault-clients),
  then calls `drop_privileges` to `_vaultagent` for good. After setup
  the agent reads and writes no file, so a root parent would only hold
  the pipes. The helper is still the only root code that can use the
  keys, with the same boundary as before. The cost: the agent can't
  start a new helper, so if the helper exits the agent stops and launchd
  (`KeepAlive`) restarts the whole job. `-u` names the account (the
  test Mac, where no user can be created, uses `nobody`).
- **N75. A second, client-only crypto provider (`provider-client`).**
  The password-manager page runs in a browser (wasm32-unknown-unknown),
  where aws-lc-rs doesn't build. `openvault-crypto` gains an off-by-default
  feature that takes SHA-512/256, SHA-256, HMAC-SHA-256 and HKDF-SHA-512
  from RustCrypto's `sha2`, `hmac` and `hkdf`. If both providers are built,
  aws-lc-rs is used. Without aws-lc there are no `sign`, `tpm` or `ident`
  modules, so no vault host or agent can be built on it alone. A test
  compares every function with aws-lc-rs around the block sizes; the
  Wycheproof and FIPS vectors run under both. This isn't decision #2's
  fallback (F3): our own programs still build only aws-lc-rs.
  `openvault-memlock` gets `unlocked-browser`, off by default and only for
  wasm32 with `target_os = "unknown"`. There, buffers are ordinary memory,
  still wiped on drop, because a browser page can't lock memory. WASI
  and every other target still fail closed (`Unsupported`). A crate that
  gives locking up has to name the feature. Contributed by the
  password-manager agent, and reviewed here.
- **N76. Argon2id and HMAC-SHA-512 for another project, off by default.**
  danjboyd/PasswordManager uses this crate and needs both. They live here,
  behind the `passphrase` feature, so that it doesn't wrap primitives of its
  own. The vault doesn't use them. The caller gives every Argon2 parameter:
  there are no defaults. The crate refuses what is too weak or would use up
  the machine, because parameters read from a file are an attacker's to
  choose: 19 MiB to 4 GiB, 1 to 16 passes, 1 to 16 lanes, a salt of 16 to 64
  bytes and an output of 16 to 64 bytes. The working memory is too large to
  lock. It is wiped after use, but could reach swap in between.
- **N77. Locked memory on iPhone.** `memlock` failed closed on iOS, so an
  app built on `crypto` couldn't hold a key there. It now does what N72
  does on macOS: `mlock` and `minherit(VM_INHERIT_NONE)`. An iPhone app
  can't fork, and iOS writes no core dumps for apps, so there is nothing
  more to switch off. Nothing of the vault itself runs on iOS.
- **N79. A root committed but not logged is logged by the next keeper.**
  The keeper logs each request, with the root it committed, before it
  answers. A crash between the commit and that log entry (found by
  `tools/crash-drill`: SIGKILL at a random moment, about once in 150
  kills) left the store one root ahead of the log. Because root entries
  must count up by one, `audit verify` then failed for good. The same
  check would also make `rotate-master` and recovery from the
  collector's copy refuse. Now each keeper, at its first entry while
  unsealed, compares the store's root with the log's last root. If the
  store is exactly one ahead, it logs that root and then a
  `root-unlogged` entry (who `vaultd`, version = that counter), so the
  chain is whole again. The log records that root, and also that the
  request which made it was never logged. One request commits at most
  one root, so a crash can't leave more than one unlogged. Any other gap
  is left for `audit verify` to report, as before. The log format and
  the verifier are unchanged.
- **N80. A promoted standby notes the roots it never logged.** A standby
  writes none of the roots it receives into its own audit log (a
  catch-up skips the roots between anyway, so it couldn't). If its log
  already held roots, from the copy it was seeded with, then once it is
  promoted, its first new root jumps past the log's last one. Because
  root entries must count up by one, `audit verify` then failed for
  good, and rotation and recovery would refuse (found by
  `tools/repl-drill`, at the third takeover). Now the keeper, each time
  it starts acting as primary (its first entry while unsealed, or the
  request that promotes it), compares the store's root with the log's
  last root. If roots are missing and only the newest is still on this
  node, it logs a `roots-elsewhere` entry (who `vaultd`, version = the
  first missing counter, detail = the last, 8 bytes big-endian), then
  the store's root, or the request's own new roots. The verifier accepts
  a jump in root counters only straight after such an entry, which must
  start right after the last root, and `audit verify` reports how many
  roots it covers. The missing roots are in the old primary's log. The
  entry is signed with the audit key, like every entry; it can't stand in
  for a root signature, and roots still need the root key. N79 (exactly
  one root behind, root still here) is unchanged. A 0.0.1 verifier
  refuses a log holding a `roots-elsewhere` entry, so downgrading after
  a takeover leaves `audit verify` failing on the old binary.
- **N81. Deadlines survive the clock jumping back.** vaultd compared
  deadlines with the wall clock as `deadline > now` and schedules as
  `now - last >= every`. Set back (an operator, a restored VM snapshot,
  a bad NTP source), that kept a pending admin op alive past its 24
  hours, kept an attestation nonce and an enrollment code alive past
  their minutes, held a standby's promotion vote open, and held off the
  nightly backup, the weekly backup check, the scrub, the witness
  recheck and the HSM vault's daily restart for as long as the clock
  went back. Now (`src/clock.rs`) a deadline further ahead than it could
  ever have been set counts as passed, a last run in the future counts
  as due, and a vote from the future doesn't count. Backward steps of up
  to 5 minutes (ordinary NTP corrections) change nothing. A clock moved
  forward was already safe: deadlines pass early. 0.0.1 has the old
  behaviour; the damage is bounded by how far the clock goes back.
- **N82. The shipper's state is a file, for alerting.** After a standby
  takeover the new primary's audit log and the collector's part where
  the standby was seeded, and the only sign was a repeated log line
  (docs/collector-after-takeover.md). The logger now keeps one line,
  `audit/ship-state`: `current`, `unreachable`, `ahead` (the collector
  holds more entries: normal on a standby, a rollback on a primary) or
  `diverged` (a different chain), with the time it began, rewritten on
  each change. `openvault-root-metrics` exports it as
  `openvault_collector_state{state=...}`. A file, not a status field:
  0.0.2's vaultctl refuses a status reply with fields it doesn't know.
  `tools/takeover-collector` checks every state through a takeover. One
  chain per node at the collector, which would remove the operator step,
  is still to come.
- **N83. The collector keeps more than one chain.** After a standby
  takeover, 0.0.2's collector couldn't take the new primary's log: it
  parts from the primary's where the standby was seeded, and the
  collector holds one chain. Daniel chose branches over a logger
  certificate per node (12-29), since branches need no new
  certificates and no step on the live deployment. The collector now
  keeps up to 8 chains: `audit/log` and branches `audit/log.K`, each an
  ordinary log file holding the shared prefix and then its own entries.
  The shipper asks for every chain's head, appends to one whose head is
  on its own log, reports `ahead` if its log is a prefix of one, and
  otherwise bisects for the longest agreement and starts a branch there
  (`C_BRANCH`, a request of its own, so a stale append is refused rather
  than branched). The witness answers with the root with the highest
  counter across every chain, so a rolled-back node still finds the
  newer one. In practice the standby branches from its first shipment
  (its log holds its own replication entries, so N80's "writes no
  entries of its own" holds for vault entries, not replication ones),
  and after a takeover it goes on shipping there with no operator step.
  A 0.0.2 vault uses chain 0 as before; a 0.0.3 vault talking to a
  0.0.2 collector (which drops the connection on `C_VERSION`) falls back
  to the old requests. docs/collector-per-node-plan.md;
  `tools/takeover-collector` drills it. Two details settled while
  testing (12-29 night): a tie (the same root counter on two chains,
  which only a split brain makes) answers with the lower chain's root,
  so the witness says the same whichever arrived first and after a
  restart (earlier code kept the later arrival, which a restart could
  change); and a branch refused because 8 chains exist is answered
  `E_FULL`, which the shipper reports as "collector is full", not as a
  broken chain. Settled 12-30 after an independent review: the newest
  root is also written to `audit/witness` and read at open (a chain's
  copy wins a tie), so moving the chains aside to empty a full collector
  doesn't reset the witness to "seen nothing", which a vault takes as no
  objection; and a dropped connection on `C_VERSION` sends the shipper
  to the old requests for that connection only, since a network failure
  then looks the same as a 0.0.2 collector.
- **N84. The witness trusts only the signed counter.** The collector
  holds no key and checks no signatures, yet it chooses which root to
  name as the newest. It chose by arrival (0.0.1, 0.0.2) or by the
  entry's own version field, which nothing checks (0.0.3 before this).
  Anyone able to append to the collector (a node's logger certificate is
  on that node's disk) could put a copy of an old, genuine root on top,
  and a node rolled back to it would unseal. Now it ranks roots by the
  counter inside the signed root, the number the vault checks, and
  ignores a root entry whose version disagrees with it or whose root
  doesn't decode. A copied genuine root can only raise the answer; a
  forged one fails the vault's signature check, so the unseal is
  refused. Found by an independent review on 12-30; the owner chose to
  keep it private until the live collector ran the fix (ask 14723),
  which it did from 12-30 17:33Z. Fixed in 0.0.2's collector too.
