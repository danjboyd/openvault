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

### 1. Agent: `KeyBackend` and the TPM back end (`crates/platform-tpm`) (back end done 2026-12-10, DECISIONS N19; agent wiring next)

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

### 2. Evidence on the wire

- `EvidenceKind::TpmQuote` (already in proto): EK certificate or EK
  public key, AK public area, identity key public area plus its
  certification by the AK (`TPM2_Certify`), and a quote over the PCR set
  (default 0, 2, 4, 7, 8, 9) with the challenge nonce as qualifying data.
- Enrollment adds one round trip: the vault sends the MakeCredential blob,
  and the agent returns the activated secret. This proves that the AK, and
  through it the identity key, live in the TPM holding that EK.
- Renewal: a fresh quote over the same PCR set, nonce-bound.

### 3. The attest process

- A new privsep child, `pledge("stdio")` on OpenBSD and seccomp strict on
  Linux. It holds nothing secret. It takes evidence bytes and returns a
  verdict: tier supported, PCR digest, EK identity, or a reason for
  refusal.
- It is the only process that parses TPM structures, so a parser bug can't
  reach the master key.

### 4. Tiers and golden PCRs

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

### 5. The policy process

The policy process holds the policy and the enrollment registry, and
answers `authorize`. The keeper keeps the master key and CA key and still
re-checks what it signs: it issues a certificate only for an enrollment
the policy process reports active, and only after verifying the admin
signatures over that enrollment's approval (N13 stays in force).

### 6. Two-person approvals

- A generic `pending/<id>` record under `sys/`: the operation, its signed
  request, the first admin, and the expiry (24 h).
- `vaultctl approve <id>` from a different admin, whose signature the keeper
  verifies as in N13. The same admin, an expired operation or a replayed
  approval are refused.
- It covers what the spec lists: `delete`, `get` (break-glass, when
  enabled), `policy push`, `enroll approve` (when config asks for it),
  `restore --allow-rollback` (M6), and `rekey-shares` / `rotate-master`.
- vaultctl's current `approve ID FP HOST [TIER]` for enrollments becomes
  `enroll approve`. A bare `approve <id>` is the second admin's step for any
  pending operation.

### 7. Admin keys: YubiKey PIV seam

- vaultctl signs through a small `AdminSigner` trait. The software key from
  M2 stays as the default until hardware is in hand. The PIV back end goes
  through PC/SC (`pcsc` crate, justified at the time), slot 9a for TLS and
  9c for signatures.
- Testing needs a physical YubiKey on a test host. That will be a hands-on
  ask to Dan when the code is ready, not before.

### 8. Admin certificate revocation

Admin certificates are valid for 365 days and today can't be revoked. M3
adds an allowlist of admin certificate fingerprints under `sys/admins`.
It is changed only through a two-person operation, and checked by the
keeper on every admin signature and by the frontend at TLS. Removing an
admin takes effect at once.

### 9. Linux sandbox (carried over from M2, DECISIONS N18)

seccomp allowlists and Landlock rules for vaultd's children and for
vault-agent, the Linux half of `crates/sandbox`, as the spec's process
table lists them. Each process's allowlist is tested by a child that
attempts one forbidden call and must be killed.

## Acceptance tests

- **swtpm host enrolls at T1:** an integration test starts swtpm with a
  test EK CA, enrolls an agent, approves it, and fetches. It runs on Linux
  under the memory cap; the vault side also runs on the OpenBSD VM against
  evidence recorded on Linux.
- **Altered PCR drops it to none:** extend PCR 8 on the swtpm, force a
  renewal, see "none", REVOKED pushed and fetches refused. Re-approval
  restores it.
- **Clone detection fires:** the M2 test (N15.1) re-run with TPM-backed
  identities.
- **Plus:** a credential-activation mismatch (another TPM's EK) is refused;
  a replayed quote with an old nonce is refused; the same admin can't
  approve their own operation; an expired pending operation is refused; a
  removed admin's signature is refused; fuzz targets for the TPM structure
  parsers and the pending-operation records.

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
