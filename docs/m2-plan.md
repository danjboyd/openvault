# M2 plan: vault-agent (Linux), local protocol, Rust client, C ABI

Spec milestone M2: *"vault-agent (Linux), local protocol, Rust client, C ABI.
Done when: fetch from a Rust app in under 1 ms on cache hit; caller identity
enforced; cache purge on INVALIDATE."*

This plan maps that to code. Where it pulls a piece of M3 forward, it says
so and why.

## Sequencing choices (not spec changes)

1. **Enrollment at tier T3 comes forward from M3.** An agent needs an
   identity before it can fetch, and the E2E wrap needs its KEM public key.
   The spec's T3 tier is "hardware-bound key, posture not verifiable: proof
   of key possession only", and proto already has `EvidenceKind::Possession`.
   M2 builds the real enrollment flow (`enroll begin` code, agent request,
   `enroll pending`, `enroll approve`, `revoke`) with possession evidence
   only. M3 adds TPM quotes, credential activation, T1/T2 and PCR checks on
   top of the same records.
2. **Interim key storage.** Until the TPM back end (M3), the agent's P-256
   identity key and X-Wing KEM seed live in a root-only 0600 file. This
   **violates** the spec's "non-exportable" rule on purpose, for M2 only. It
   sits behind a `KeyBackend` trait so M3 swaps in `tss-esapi` without
   touching the protocol, and an agent with the software back end is capped
   at T3, which is accurate.
3. **Policy comes forward from M3.** "Caller identity enforced" needs the
   policy file. M2 builds the parser (hand-written, line-numbered errors,
   default deny) and the policy process. `policy push` works without second
   approval in M2. Approvals arrive in M3 with the rest of the two-person
   flow, and until then `push` is limited to admins, as every admin
   operation is in M1.

## Pieces, in build order

0. **Done: keeper-side tree verification (from the M1 security review).** Today
   the keeper signs the tree size, Merkle root and counter that the store
   reports, so a compromised store process could get a reordered or
   truncated history signed. Before per-name policy exists, the keeper
   rebuilds the Merkle frontier from the records at unseal, checks it
   against the signed root with its own key, and from then on keeps its own
   frontier and counter. (`get` already checks that the store returned the
   record that was asked for.) The same step adds pagination to
   `ADMIN_LIST` (a proto change), since one reply is capped at 128 KiB.

1. **Policy (`vaultd::policy`).** Parser for the spec's grammar (`group`,
   `secret`, `allow host|group … account … app … tier …`, `lease`,
   `location`). Evaluation is `authorize(enrollment, claims, name) ->
   Decision { allow, lease }`. Fuzz target and property tests. The last 50
   versions are kept in the store as policy records.
2. **Enrollment registry (`vaultd::enroll`).** Records: enrollment ID,
   hostname, identity public key, KEM public key, tier ceiling, state
   (pending / active / revoked), location. One-time codes (15 min, single
   use, constant-time compared). Stored as store records, so the signed root
   covers them.
3. **Policy process.** The spec's `policy` child, `pledge("stdio")`. It
   holds the policy and the enrollment registry, answers `authorize`, and
   asks the keeper for agent certificates.
4. **Agent certificates.** The keeper issues 1-hour client certificates with
   the URI SAN `urn:openvault:agent:<enrollment-id>`. Renewal is
   `ATTEST_CHALLENGE` (nonce) → signature by the identity key →
   `CERT_ISSUE`.
5. **FETCH path.** frontend (agent TLS, identity from the URI SAN) → policy
   (`authorize`: enrollment active, tier, caller claims) → keeper (decrypt,
   `e2e::seal_to_agent` with `Context { request_id, enrollment_id, name,
   version }`) → frontend → agent. `SECRET` carries the lease. The frontend
   tracks connected agents so `rotate`, `delete` and `revoke` can push
   `INVALIDATE` and `REVOKED`.
6. **Clone detection.** One enrollment with two live sessions from different
   addresses revokes the identity and alerts (spec § Moves, clones and
   revocation). Cheap to do once the frontend tracks sessions.
7. **vault-agent (`crates/agent`).** One long-lived multiplexed TLS
   connection; enrollment command; certificate renewal; the local socket
   `/run/vault-agent/agent.sock` (0660, group `vault-clients`); caller
   identity via `SO_PEERCRED` (uid → account, pid → `/proc/<pid>/exe` path
   and SHA-256 for `app`). The cache follows the spec: entries encrypted
   under a per-process key in `LockedBuf`, soft and hard expiry, background
   refresh, `INVALIDATE` and `REVOKED` applied at once, nothing on disk. A
   systemd unit with the spec's hardening options, plus seccomp and Landlock
   (the Linux half of `crates/sandbox`).
8. **Rust client (`crates/client`, `vault-client`).** `fetch(name) ->
   Secret`. `Secret` owns a `LockedBuf` and exposes bytes only through
   `with_bytes(|b| …)`. Redacted Debug, no Clone, no Display;
   `expose_as_str_unsafe` is documented as leaving an unwipeable copy.
   Synchronous.
9. **C ABI (`crates/client-ffi`, `libvaultclient`).** Exactly the spec's
   three functions. `catch_unwind` at every entry point; an internal lock
   and reference count so `free` waits for `with_bytes`. The header is
   checked in, with a test that compares it with cbindgen output (cbindgen
   runs as a dev tool, not a dependency).

## Acceptance tests

- **< 1 ms cache hit:** a benchmark of `vault-client` fetch → agent (cached)
  → reply over the Unix socket, median and p99, run on Linux. The number is
  recorded in the M2 commit.
- **Caller identity enforced:** a policy allows `account "a" app
  "/usr/bin/x"`. Requests with other claims are denied by the vault, not the
  agent. A root-only integration test also runs real processes under two
  uids.
- **Cache purge on INVALIDATE:** `vaultctl rotate` while an agent holds a
  cached copy; the next fetch returns the new version and the old entry is
  gone from the cache.
- **Plus:** E2E AAD binding (a `SECRET` replayed to another request or agent
  fails to open), a revoked agent is refused at once, clone detection fires,
  and fuzz targets for the policy parser and the new messages.

## Dependencies expected

None new at runtime beyond what M1 has. Peer credentials use `libc` (in the
agent, which is allowed `unsafe` only through the sandbox and platform
crates; `SO_PEERCRED` goes in `crates/platform-*`, consistent with spec §
Coding standards). cbindgen is a developer tool, not a Cargo dependency.

## Protocol details (written before the code)

### Who is on a connection

The frontend's TLS verifier makes client certificates optional. The
certificate decides what a connection may do:

| Client certificate | Principal | Allowed |
| --- | --- | --- |
| URI SAN `urn:openvault:admin:<name>` | admin | `ADMIN_*` |
| URI SAN `urn:openvault:agent:<hex id>` | agent | `FETCH`, `HELLO` / `ATTEST_RESPONSE` (renewal) |
| none | anonymous | `HELLO` / `ATTEST_RESPONSE` only (enrollment, or renewal of an expired certificate) |

Anonymous connections get the same 10 s handshake deadline and connection
cap. They can only reach the enrollment code check and the signature
check, both against state the keeper holds.

### Enrollment and renewal (tier T3, possession only)

1. Admin: `ADMIN_ENROLL_BEGIN{hostname, max_tier}` → `ADMIN_ENROLL_CODE{id,
   code, expires_at}`. The code is 32 random bytes, valid 15 minutes and
   single use; the vault keeps only its hash.
2. Agent → `HELLO{enrollment_id}`; vault → `ATTEST_CHALLENGE{nonce}`.
3. Agent → `ATTEST_RESPONSE{nonce, kind: Possession, quote: sig,
   enrollment_evidence}`. On first enrollment, `enrollment_evidence` is
   `code(32) | identity public key (65, P-256 uncompressed) | KEM public
   key (1216, X-Wing)`; on renewal it is empty. `sig` is the identity key's
   ECDSA signature (label `attest`) over `enrollment_id | nonce |
   SHA-512/256(enrollment_evidence)`.
4. First enrollment: the vault checks the code (constant time, unexpired,
   unused), records the keys, and marks the host *pending*. It replies
   `ERROR(NEEDS_APPROVAL)`. The admin reviews `ADMIN_ENROLL_PENDING` and
   approves with `ADMIN_ENROLL_APPROVE{id}`.
5. Approved host: the signature must verify under the recorded identity key.
   The vault replies `CERT_ISSUE` with a 1-hour certificate for the identity
   key, URI SAN `urn:openvault:agent:<hex id>`, client-auth EKU.
6. Revoked: `ERROR(REVOKED)`, and `REVOKED` is pushed to any live session.

### Where state lives

Enrollments and the policy are store records under the reserved prefix
`sys/`: `sys/enroll/<hex id>` and `sys/policy`. They are sealed under MK
like any secret, covered by the signed root, crash-safe through the same
write path, and checked against the keeper's ledger. Admin `put`, `get`,
`delete` and `list` refuse `sys/` names. Policy history is the record's
version history (the spec keeps 50).

For M2, enrollment state and policy evaluation run in the keeper process,
which already holds MK. The separate `policy` process from the spec's
process table is split out later (DECISIONS N11), so the keeper stays the
only process that sees plaintext.

### Pushes

The keeper's reply to the frontend carries the response plus a list of
pushes: `INVALIDATE` to every agent session on `rotate` and `delete`, and
`REVOKED` to one enrollment's sessions on `revoke`. Agent connections are
long-lived; the frontend's connection thread interleaves pushes with
requests. When the same enrollment holds two live sessions from different
addresses, the frontend reports it and the keeper revokes that enrollment
(clone detection).
