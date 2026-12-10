# M3 plan: TPM attestation (Linux), tiers, two-person approvals

Spec milestone M3: *"Enrollment, TPM attestation (Linux), tiers, policy
file, two-person approvals. Done when: swtpm host enrolls at T1; altered PCR
drops it to none; clone detection fires."*

M2 already brought forward T3 enrollment, the policy file and clone
detection (docs/m2-plan.md, DECISIONS N11–N16). M3 adds the hardware root
of trust, the tiers above T3, and the second admin. This plan maps that to
code. Where it goes beyond the spec, it says so.

Written 2026-12-09, before any M3 code.

## What M3 adds

1. **TPM key back end in the agent.** The identity key and the X-Wing KEM
   seed move out of the 0600 files (N11.3) into the TPM.
2. **TPM evidence at enrollment and at each renewal.** EK, AK, a quote over
   the PCR set, credential activation, golden PCRs.
3. **Tiers T1 and T2, and "none".** A host's tier is the lowest that its
   latest check supports. A failed check drops it to none until an admin
   re-approves it.
4. **The attest and policy processes.** They split out of the keeper as the
   spec's process table describes (N11.1).
5. **Two-person approvals.** Pending operations, a second and different
   admin, a 24-hour window.
6. **Admin key on a YubiKey (PIV)**, behind a seam. It needs hardware, so
   it is tested last.
7. **Admin certificate revocation** (open from the M2 review).
8. **Decided by Dan (ask #11617, 2026-12-09), beyond the spec:** admin traffic sealed end to end to the
   keeper, plus keeper-signed receipts. See the last section.

## Pieces, in build order

### 0. Spike: what the server can verify without tpm2-tss (done 2026-12-09, DECISIONS N17)

The agent can use `tss-esapi` (tpm2-tss 4.1.3 is installed on the Linux
build host). The vault can't: its attest process runs on OpenBSD under
`pledge("stdio")`, with no TPM library and no device. So the vault parses
and checks TPM structures in Rust:

- `TPMS_ATTEST` and `TPMT_PUBLIC` decoding: plain TPM 2.0 Part 2 marshalling
  in `proto::tpm`, strict like the rest of `proto`, with fuzz targets.
- The quote signature is ECDSA P-256 over SHA-256 (the AK we create), which
  `crypto` already verifies.
- **MakeCredential** (TPM 2.0 Part 1 § 24): an RSA-OAEP or ECC KDFe seed to
  the EK, then KDFa, AES-128-CFB and an HMAC. This is a published
  construction, not new crypto, but it has to be written down carefully.
  Known-answer tests come from `tpm2_makecredential --tcti=none`, which does
  the same computation in software, and an end-to-end test activates the
  credential on swtpm.
- EK certificate chains: rustls-webpki may refuse TCG EK certificates (their
  SAN is a directoryName and they carry TCG-specific extensions). The spike
  finds out. If it does refuse them, the fallback is to pin EK public keys at
  approval for T3, and to trust a configured EK CA list for T1 and T2.

The spike ends with a short note in DECISIONS: which crates (each one
justified, and run through cargo-deny and cargo-vet) and which hand-written
parts. If a primitive is missing from aws-lc-rs or RustCrypto, I stop and
report instead of writing it myself.

### 1. Agent: `KeyBackend` and the TPM back end (`crates/platform-tpm`) (done 2026-12-10, DECISIONS N19)

- The agent's `Identity` (crates/agent/src/identity.rs) becomes a trait with
  three methods: sign, open the KEM seed, and evidence. The software back
  end stays, capped at T3, for hosts with no TPM and for tests.
- TPM back end: a P-256 identity key and an AK under the endorsement
  hierarchy's storage primary. The X-Wing seed is sealed to the TPM; it is
  unsealed into a `LockedBuf` at agent start, never written in the clear.
- The identity key is also the TLS client key, so rustls gets a custom
  `SigningKey` that calls the TPM. One TPM signature per handshake and per
  renewal; not per fetch, so the 1 ms cache-hit budget is unaffected.
- The TCTI comes from config: the device, or swtpm for tests.

### 2. Evidence on the wire (done 2026-12-10, in the keeper; DECISIONS N20)

- `EvidenceKind::TpmQuote` (already in proto): EK certificate or EK
  public key, AK public area, identity key public area plus its
  certification by the AK (`TPM2_Certify`), and a quote over the PCR set
  (default 0, 2, 4, 7, 8, 9) with the challenge nonce as qualifying data.
- Enrollment adds one round trip: the vault sends the MakeCredential blob,
  and the agent returns the activated secret. This proves that the AK, and
  through it the identity key, live in the TPM holding that EK.
- Renewal: a fresh quote over the same PCR set, nonce-bound.

### 3. The attest process (done 2026-12-10, DECISIONS N21; seccomp waits for step 9)

- A new privsep child, `pledge("stdio")` on OpenBSD and seccomp strict on
  Linux. It holds nothing secret. It takes evidence bytes and returns a
  verdict: tier supported, PCR digest, EK identity, or a reason for
  refusal.
- It is the only process that parses TPM structures, so a parser bug can't
  reach the master key.

### 4. Tiers and golden PCRs (T1, T3 and none done 2026-12-10, DECISIONS N20; T2 open)

On suspension the vault refuses fetches at once, and the agent, on the
ATTESTATION_FAILED renewal reply, drops its cache and its link and keeps
retrying (the vault can't push a purge for this: it doesn't know what the
agent cached, and only an honest agent would act on one). Boot
measurements change at reboot, which restarts the agent and renews at
once. T2 waits on the owner questions below.

- At approval, the vault records the EK, AK, identity key, KEM key, OS, tier
  ceiling and the PCR values seen (the golden values).
- **T1:** a quote matches the golden PCRs, and the EK chains to a
  manufacturer CA in the configured list.
- **T2:** a vTPM whose EK chains to our swtpm CA, and whose host
  enrollment, recorded at approval, is currently T1. The SEV-SNP and TDX
  paths are out of scope until the Before-M3 question on OCI confidential
  shapes is answered.
- **T3:** possession only, as in M2.
- **None:** a failed check. The host gets no certificate, REVOKED-style
  purges go to its sessions, and only an admin re-approval brings it back.
- An approved PCR change, after a kernel update, is a re-approval: `vaultctl
  enroll approve` shows the old and new PCR values side by side.

### 5. The policy process (done 2026-12-10, DECISIONS N22; design written before the code)

A fifth privsep child, `vaultd role policy`, under `pledge("stdio")`
(seccomp with step 9). It holds the parsed policy and answers two
questions over a socketpair, which is descriptor 4 in the keeper:

- `load(text)`: parse and validate a policy (no reserved `sys/` names),
  make it current, and return the names whose grants changed from the
  previous one. An empty text is the empty policy (deny everything).
- `authorize(name, requester)`: the lease, or deny. The requester is the
  enrolled hostname, its current tier and location, and the caller's
  account and executable as the agent reports them.

The keeper never parses policy text any more, and the policy process only
ever parses text whose admin signature the keeper has already verified.
The keeper keeps:

- **The admin signature and freshness checks on `policy push` (N13).** It
  reads only the 8-byte issue time at the head of the stored record to
  refuse rollback.
- **Its own checks on every fetch.** The host must be Active with a tier
  (N20), the name not reserved, and the version the latest. The policy
  process only narrows that further: a compromised policy process could
  widen reads among approved hosts, but never enroll a host, issue a
  certificate or read a secret itself.
- **The enrollment registry.** This differs from the spec's process table,
  which lists enrollments under the policy process. The records are sealed
  under the master key, and every state change already needs a keeper-side
  check (N13 approval signatures, N20 evidence). Moving them would add a
  round trip per request and remove nothing from the keeper. The keeper
  sends the facts that `authorize` needs with each request.

Keeping the two in step: the keeper remembers which policy record version
the policy process holds, and reloads it from the store when the latest
version differs (or after any failed push, when it no longer knows).
Policy and keeper start and restart together with the set, so both begin
empty.

If the policy process can't answer, the fetch is denied and the push
fails (fail closed); the host's state does not change. As with attest,
its death restarts the set sealed.

Tests: the IPC answers match the in-process evaluator; a dead channel
denies; a push whose store write fails leaves the keeper reloading; the
M2 smoke and m3-tpm runs pass with five children.

### 6. Two-person approvals (done 2026-12-10, DECISIONS N23; design written before the code)

Spec: "the first admin creates a pending operation with an ID; a second,
different admin runs `vaultctl approve <id>` within 24 hours." Both steps
are signed by the admins themselves and verified by the keeper (as in
N13), so a compromised frontend can neither start nor approve one.

**Starting an operation.** The request carries the first admin's
signature over the operation. Label `admin-op`, message SHA-512/256 of
`"openvault/op/v1" | issued_at | op`, where `op` is a kind byte and the
operation's fields. Policy push keeps its existing signature (N13). The
keeper verifies the signature and checks that `issued_at` is within 5
minutes of its clock, so a frontend can't hold a request back. It also
checks that the operation could run now (the secret exists, the policy
parses). Then it stores `sys/pending/<op id>`:

- the operation;
- the first admin's name (from the certificate's URI SAN);
- the issue time;
- the expiry, 24 hours later.

It answers `AdminPendingOp{op_id, expires_at}`.

**Listing.** `vaultctl ops` shows each pending operation: ID, kind, a
summary (the secret name; for a policy, its hash and the names whose
grants would change), who asked, the expiry, and a review hash
(SHA-512/256 of the stored record).

**Approving.** `vaultctl approve <op id>` fetches the list, shows the
operation, and signs `"openvault/approve-op/v1" | op_id | review` (label
`admin-approve`). The keeper refuses:

- a signature that doesn't verify;
- an approver with the same admin name as the requester;
- an expired operation;
- a review hash that doesn't match the stored record.

It deletes the pending record *before* running the operation, so an
approval can't run it twice. A failure after that is reported, and the
admin starts again. Expired records are removed when listed.

**Operations covered.**

- **`delete NAME`**: now two-person.
- **`policy push`**: now two-person. At approval the rollback check still
  applies (`issued_at` must exceed the stored policy's), but freshness was
  checked when the operation started.
- **`enroll approve`**: stays one admin, as today (the spec says "per
  config"). A `vaultd -2` style switch for it comes with the config file;
  not now.
- **`get` (break-glass, `-g`)**: once approved, only the requesting admin
  may read it, once, within the window, with a signed `get --op ID`. Built
  after delete and policy push, in this step.
- **`restore --allow-rollback`, `rekey-shares`, `rotate-master`**: use the
  same mechanism when their milestones build them.

**Admins.** A vault now needs at least two admin certificates to delete
or change policy, as the spec's checklist expects ("at least two, for
approvals"). There is no single-admin bypass. `vaultd init -a` already
issues several. Admin names must be unique: `init` refuses duplicates.
Step 8's allowlist makes removal immediate.

**vaultctl.** `approve ID FP HOST [TIER]` for enrollments becomes `enroll
approve ID FP HOST [TIER]`. Bare `approve ID` is the second admin's step.
The smoke and m3-tpm scripts get a second admin.

### 7. Admin keys: YubiKey PIV seam (seam done 2026-12-10, DECISIONS N27; PIV back end waits for hardware)

- vaultctl signs through a small `AdminSigner` trait. The software key from
  M2 stays as the default until hardware is in hand. The PIV back end goes
  through PC/SC (`pcsc` crate, justified at the time), slot 9a for TLS and
  9c for signatures.
- Testing needs a physical YubiKey on a test host. That will be a hands-on
  ask to Dan when the code is ready, not before.

### 8. Admin certificate revocation (done 2026-12-10, DECISIONS N24; design written before the code)

Admin certificates are valid for 365 days and today can't be revoked. M3
adds an allowlist, `sys/admins`: each admin's name, certificate and
certificate fingerprint (SHA-256 of the DER).

- **Written at `vaultd init`** with the certificates it issues. A vault
  initialised before this step has no list. It accepts any admin
  certificate from its CA until the first change creates the list (no
  vault is deployed, so this is only for test vaults).
- **Checked by the keeper on every admin request.** The frontend passes
  the client certificate's fingerprint with the admin's name, and the
  keeper refuses one not on the list. It also checks every admin
  signature's certificate against the list. Removing an admin takes effect
  at once, for unsigned operations (put, list, status) as well as signed
  ones. The plan first said the frontend would check at TLS too. One check
  in the keeper is enough, and a compromised frontend could skip its own
  check anyway (#11617 covers lying about the certificate).
- **Changed only by two-person operations (step 6):**
  - `vaultctl admin add NAME SPKI-FILE`: once approved, the keeper issues
    the certificate with its CA key and adds it. The new admin fetches it
    with `vaultctl admin cert NAME` (certificates are public).
  - `vaultctl admin remove NAME`: once approved, every certificate under
    that name is off the list.
  - `vaultctl admin list`: names and fingerprints.
- **No lockout.** A removal that would leave fewer than two admins is
  refused, because two-person operations, including adding an admin,
  would become impossible. So a vault should have at least three admins,
  so that a compromised one can be removed. Recovery when admins are
  lost, for example through the unseal quorum, is a later question for
  the owner.
- Pending operations from a removed admin can no longer be approved, and
  a removed admin can't approve anything.

### 9. Linux sandbox (carried over from M2, DECISIONS N18; done 2026-12-10, N25: vaultd seccomp + Landlock, vault-agent seccomp)

seccomp allowlists and Landlock rules for vaultd's children and for
vault-agent, the Linux half of `crates/sandbox`, as the spec's process
table lists them. Each process's allowlist is tested by a child that
attempts one forbidden call and must be killed.

Design (written 2026-12-10, before the code; syscall lists taken from
`strace -f` of the M2 smoke, every vaultd process):

* **Same call sites as OpenBSD.** On Linux `sandbox::pledge(promises)`
  installs a seccomp filter built from the same promise names, and
  `sandbox::unveil` + `unveil_lock` build a Landlock ruleset. privsep and
  the agent keep one restriction per process, written once. This is an
  approximation of pledge, not a port: argument checks only where they
  matter (below), and paths are Landlock's job.
* **No new dependency.** The filter is classic BPF built in
  `crates/sandbox/src/linux.rs` (about 30 instructions of codegen), and
  Landlock is three syscalls through `libc`. seccompiler and the landlock
  crate would add code to audit for little gain.
* **Filter shape:** check the architecture (x86_64 or aarch64; anything
  else, and x32 syscall numbers, kill); then per promise an allowlist of
  syscall numbers. Default action `SECCOMP_RET_KILL_PROCESS`, as pledge
  kills. Two exceptions: `clone3` returns `ENOSYS` (its flags are in
  memory BPF can't read; glibc then uses `clone`, whose flags are
  checked), and path calls a promise doesn't cover (`openat`,
  `newfstatat`, `statx`, ...) return `EACCES`, so library probes such as
  aws-lc's `/dev/sysgenid` check fail quietly instead of killing the
  keeper.
* **Argument checks:** `clone` must have `CLONE_THREAD` unless `proc`;
  `mmap`/`mprotect` never with `PROT_EXEC` (a W^X stand-in, and
  `PR_SET_MDWE` where the kernel has it); `prctl` only `PR_SET_NAME`;
  `socket` only `AF_UNIX` (`unix`) or `AF_INET`/`AF_INET6` (`inet`);
  `openat` read-only unless `wpath`, no `O_CREAT` unless `cpath`;
  `tgkill` only to our own process.
* **Inheritance.** A seccomp filter survives exec and stacks, so the
  parent's filter must allow what its children need: `pledge` takes
  OpenBSD's `execpromises` and on Linux allows the union, plus the
  dynamic loader's calls when `exec` is promised. Children then install
  their own, narrower filter, which the kernel ANDs with the parent's.
  Landlock stacks the same way: the parent unveils `/` read/execute and
  its data directory read/write/create, so no vaultd process can write
  outside it.
* **Per process** (spec's table): store: `stdio rpath wpath cpath flock`,
  Landlock to the data directory; keeper, attest, policy: `stdio`, empty
  Landlock (no filesystem at all); frontend: `stdio inet` (sockets of
  the inet families only; it creates none), empty Landlock; parent: `stdio
  rpath proc exec` with the children's union as execpromises.
  `NO_NEW_PRIVS` is set first, and the filter is synchronised to every
  thread (`SECCOMP_FILTER_FLAG_TSYNC`). Landlock binds only the calling
  thread, so each child now confines itself before it starts any thread
  (the parent-watch thread moves after `restrict`).
* **Fail closed.** No seccomp or no Landlock (kernel < 5.13, or disabled)
  is `Unsupported`, and vaultd refuses to serve without `-D`, as before.
  The Linux smoke then runs without `SMOKE_DEV`.
* **Tests:** for each vaultd process, a re-executed test child applies
  that process's restriction and makes one forbidden call (`socket` for
  the keeper, attest, policy and store; `openat` of a file for the
  frontend; `ptrace` for the parent) and must die of `SIGSYS`; the store
  child must get `EACCES` opening a file outside its directory.
* **vault-agent** second, in the same step: its promises (`stdio inet
  dns unix getpw`, plus the TPM device and `/proc` for caller
  identification) get their own trace before their allowlist is written.

## Step 2–4 protocol details (written before the code, 2026-12-10)

Order of work: steps 2 and 4 run in the keeper first, as M2's enrollment
does (N11.1), so the acceptance tests can pass. Step 3 then moves the TPM
parsing and checks into the attest process without changing the protocol.

### Evidence on the wire

`ATTEST_RESPONSE` with `kind = TpmQuote`:

* `quote` is a `TpmEvidence`, five `u16`-length fields: the identity key's
  DER signature over the usual transcript (`id | nonce |
  SHA-512/256(enrollment_evidence)`), the quote's `TPMS_ATTEST`, its
  `TPMT_SIGNATURE`, and the `TPM2_Certify` attestation and signature for
  the identity key. The certify fields are empty on renewal.
* `enrollment_evidence` on first enrollment is the M2 layout (`code |
  identity point | KEM key`) followed by four `u16`-length fields: EK
  `TPMT_PUBLIC`, AK `TPMT_PUBLIC`, identity key `TPMT_PUBLIC` and the EK
  certificate (empty if the TPM has none). Empty on renewal.
* A new trailing field, `activation` (at most 32 bytes): empty, or the
  credential the agent recovered (below).
* The quote's `extraData` is the 32-byte challenge nonce; the PCR set is
  SHA-256 0, 2, 4, 7, 8 and 9.

### First enrollment: checks, then credential activation

The vault checks, in order: nonce, code, the identity signature; each
public area parses in an accepted shape and is TPM-resident; the identity
point equals the identity public area; the AK certified the identity key
(`TPM2_Certify` names it, nonce-bound, AK signature valid); the quote is
nonce-bound and AK-signed over the expected PCR set.

Then, without storing anything, it answers with a new message,
`ATTEST_CREDENTIAL` (0x0a): `request_id`, `nonce`, and a credential blob
made with `crypto::tpm::make_credential` for the EK and the AK's name. The
credential is stateless: `HMAC-SHA-256(nonce key, "openvault/activate/v1" |
nonce | SHA-512/256(enrollment_evidence))`, first 32 bytes. The agent
activates it and sends the same `ATTEST_RESPONSE` again with `activation`
set. The vault re-runs every check, compares the credential in constant
time, and only then consumes the code and records the host as pending.

The record keeps the EK, AK and identity public areas, the EK certificate,
and the golden PCR mask and digest.

### Tiers

* **T1:** the EK certificate chains to a trusted EK CA, its key equals
  the EK public area, and the latest quote matches the golden PCRs.
* **T2** (vTPM on a T1 host): deferred. It needs a link from the guest's
  enrollment to its host's, and the owner's answer on the KVM-host TPMs.
* **T3:** a TPM key with no trusted EK certificate, or a software key.
* Never more than the admin's ceiling.

Trusted EK CAs are an admin-signed record, `sys/ekca`, pushed with
`vaultctl ekca push FILE` (PEM bundle), signed and kept fresh like a policy
push (N13, N16).

### Renewal

A TPM-enrolled host must renew with a fresh quote. Possession evidence is
refused (no downgrade). The quote must be nonce-bound, AK-signed, over the
golden PCR set, with the golden digest. Any failure suspends the host:
state `Suspended` (tier none), `ATTESTATION_FAILED` to the agent, no
certificate, and fetches denied. An admin re-approves with `vaultctl
approve`; `pending` shows the old and new PCR digests, and approval adopts
the new ones.

## Acceptance tests

- **swtpm host enrolls at T1:** an integration test starts swtpm with a
  test EK CA, enrolls an agent, approves it, and fetches. It runs on Linux
  under the memory cap; the vault side also runs on the OpenBSD VM against
  evidence recorded on Linux.
- **Altered PCR drops it to none:** extend PCR 8 on the swtpm, force a
  renewal, see "none", REVOKED pushed and fetches refused. Re-approval
  restores it.
- **Clone detection fires:** the M2 test (N15.1) re-run with TPM-backed
  identities. (2026-12-10: for TPM hosts the stronger property holds and
  is tested in tools/m3-tpm/run.sh: a copy of the state directory can't
  even start on another TPM, since the key blobs fail to load there,
  TPM_RC_INTEGRITY. Session-level detection (N15) is key-type agnostic and
  stays covered by the M2 tests.)
- **Plus:** a credential-activation mismatch (another TPM's EK) is refused;
  a replayed quote with an old nonce is refused; the same admin can't
  approve their own operation; an expired pending operation is refused; a
  removed admin's signature is refused; fuzz targets for the TPM structure
  parsers and the pending-operation records.

## M3 result (2026-12-10)

All three "done when" criteria pass on swtpm (`tools/m3-tpm/run.sh`, Linux,
under sudo): T1 enrollment and a T1-only fetch; PCR 7 extended, the host
suspended and fetches refused until re-approval; a copied state directory
can't start on another TPM. The vault side builds and passes its tests and
the m2 smoke on OpenBSD.

Every step is built: 0 to 6, 8 and 9 as planned; 7 as a seam (the YubiKey
back end waits for hardware, N27); and #11617 (N26), which went through an
independent review and fixes. Fuzz targets cover the new parsers
(pending-op and admin records, the policy and attest process handlers), and
found nothing in 10-minute runs each. Owner questions still open are listed
below and in the end-of-day report.

## Owner questions this milestone touches

Two Before-M3 checks from the spec's Loose ends are for the owner. Neither
blocks the code, which is tested on swtpm:

- Do OCI Shielded or Confidential VM shapes expose a verifiable vTPM or
  attestation report? Until answered, OCI VMs stay T3 (decision 11).
- Are the physical TPMs enabled on the on-prem KVM hosts, and can swtpm use
  our own EK CA there? This decides whether T2 is reachable in production.

## Admin traffic sealed to the keeper (ask #11617, beyond the spec)

The open question in N16: should admin traffic be protected from a
compromised frontend? Dan said yes, in M3, on 2026-12-09. M3 also does this:

- At init, the keeper creates an X-Wing key pair, and vaultctl pins its
  public key the same way it pins the CA.
- vaultctl seals `put` and `rotate` values, unseal shares, and the request
  for a `-g` read to that key (the same `crypto::e2e` construction as for
  agents, with its own context label). The keeper seals `-g` replies to a
  per-request vaultctl key.
- The keeper signs a receipt for `revoke`, `policy push`, approvals and
  admin-list changes. vaultctl checks it, and reports failure without one.
- About one day of work, done alongside step 7, since both change vaultctl's
  signing and pinning.

### Design (written 2026-12-10, before the code; built the same day, N26 — receipts became one signature over the request hash on every `ADMIN_OK`)

Threat: the frontend is compromised. Today it sees put/rotate values,
unseal shares and break-glass replies in plaintext, and it can tell
vaultctl that an operation succeeded when it didn't. After this change it
sees ciphertext only, can't redirect a reply, and can't fake a result.

* **Keys, all made at `vaultd init`:**
  - *Admin seal key* (X-Wing), its seed in the keys blob under RK, with
    the signing seeds and CA key. It opens put/rotate values. Usable only
    while unsealed.
  - *Unseal key* (X-Wing), its seed in a new file `unseal.key` (0600),
    which only the store reads. It opens unseal shares. Shares arrive
    while the keeper is sealed, so this key can't be under RK: it is the
    one secret at rest outside the sealed blobs. Trade-off: someone who
    can read the vault's disk *and* runs the frontend can read shares.
    Today the frontend alone can.
  - *Receipts* are signed with the existing root signing key (label
    `openvault-receipt`). No new signing key.
* **Pinning.** `init -o` writes `keeper.pub`: version, unseal public key,
  admin seal public key, root public key. vaultctl reads it (default: next
  to `OPENVAULT_CA`; or `OPENVAULT_KEEPER`) as it reads `ca.crt`, and
  refuses sealed operations without it.
* **Sealing** uses `crypto::e2e`'s construction unchanged (X-Wing,
  HKDF-SHA-512 with the context, XChaCha20-Poly1305 with the context as
  AAD), with its own context: `"openvault/admin-seal/v1" | purpose |
  request_id | fields`.
  - put/rotate value: purpose `put`, fields = name.
  - unseal share: purpose `unseal`, fields = the keeper's *unseal nonce*.
    That is 16 random bytes made per keeper start and returned by
    `status`, so a share sealed for one start can't be replayed after a
    restart (a frontend that kept old sealed shares could otherwise
    unseal the vault without the admins).
  - break-glass reply: vaultctl makes a one-time X-Wing key pair for each
    collect. The admin's collect signature now covers the SHA-512/256 of
    its public key, so the frontend can't swap in its own. The keeper
    seals the value to that key (purpose `get`, fields = op ID, name,
    version).
* **Receipts:** `ADMIN_RECEIPT {request_id, kind, body, signature}`
  replaces `ADMIN_OK` for put/rotate (body: name, version, SHA-512/256 of
  the sealed value as the keeper received it), revoke (enrollment ID),
  enroll approve (ID, fingerprint, host, tier), approve (op ID, review
  hash, outcome) and collect (op ID). The keeper signs `request_id | kind |
  body`. vaultctl checks the signature against the pinned root key, the
  request ID it sent, and the body it expects. It reports failure
  otherwise, even if the reply said OK.
* **Not covered:** names and versions are still visible to the frontend
  (they route requests, and the policy and lists show them anyway), and
  `list`, `status` and `ops` replies are not signed (they are read-only;
  approval already checks the record itself).

