# M5 design: the Windows service and its keys

This is the design for docs/m5-plan.md steps 1 and 5, written before the
code. Spec: § Platform key back ends (Windows: identity key in the
Platform Crypto Provider; KEM private key encrypted under a TPM-backed
key; Windows service, virtual service account) and § Hardening (Windows:
restricted service token, DEP and CFG, no interactive desktop).

Nothing here is tested yet; the Windows host test plan (docs/m5-plan.md,
W2 and W4) is where each claim gets its test.

## Build target

The shipped agent is built for `x86_64-pc-windows-msvc`. Control Flow
Guard exists only there (`-C control-flow-guard`, stable rustc), and the
MSVC linker sets `/DYNAMICBASE`, `/HIGHENTROPYVA` and `/NXCOMPAT` (DEP) by
default. `x86_64-pc-windows-gnu` stays as the Linux cross-check
(`tools/win-check/run.sh`) only. The Windows host therefore also needs the
Visual Studio Build Tools for aws-lc's C code under MSVC.

## Service

`vault-agent install` (run once by an administrator) registers the
service with the Service Control Manager:

- **Account:** the virtual account `NT SERVICE\vault-agent`: no password,
  no profile shared with anything else, and its own service SID.
- **Service SID type: restricted.** The token then carries the service SID
  as a restricting SID, so the process can write only to objects whose
  ACLs name that SID. A compromised agent can't write to files the
  account could otherwise reach.
- **Required privileges:** only `SeChangeNotifyPrivilege` (and
  `SeIncreaseWorkingSetPrivilege`, for locking memory), so the SCM strips
  every other privilege from the token.
- **Not interactive:** `SERVICE_INTERACTIVE_PROCESS` is never set; the
  service runs in session 0 with no desktop.
- **Start:** automatic, with recovery restarting it after a crash (the
  cache is lost then, as on Linux).
- `vault-agent uninstall` stops and removes it; it doesn't delete keys.

At start, before reading any key, the process turns on mitigations with
`SetProcessMitigationPolicy`, refusing to run if any call fails:

- dynamic code prohibited (`ProcessDynamicCodePolicy`): the Windows
  equivalent of `MemoryDenyWriteExecute`;
- no child processes (`ProcessChildProcessPolicy`);
- image loads only from System32-signed images, never from remote shares
  or low-integrity files (`ProcessImageLoadPolicy`,
  `ProcessSignaturePolicy` with Microsoft-signed DLLs only; our own code
  is one static executable);
- extension points disabled (`ProcessExtensionPointDisablePolicy`: no
  AppInit DLLs, no legacy hooks);
- strict handle checks (`ProcessStrictHandleCheckPolicy`).

## Files

The state directory is `%ProgramData%\OpenVault\agent`, created with a
protected DACL (no inherited entries): full control for `SYSTEM` and the
service SID, and read for `Administrators` (for support). It holds:

- `id`: the enrollment ID;
- `pcp.keys`: the names of the PCP keys (identity, AK, seed key);
- `kem.sealed`: the X-Wing seed encrypted under the PCP seed key.

None of these is secret on its own: the private keys never leave the TPM.
The Linux `write_private` and `private_dir` gain Windows versions that
create files with this DACL, replacing today's fail-closed stubs.

## Keys in the Platform Crypto Provider

All three are machine keys (`NCRYPT_MACHINE_KEY_FLAG`), created by
`vault-agent enroll` and non-exportable. Their security descriptors
(`NCRYPT_SECURITY_DESCR_PROPERTY`) grant use to `SYSTEM` and the service
SID, and deletion to `Administrators` (for re-enrollment).

| Key | Algorithm | PCP usage | Purpose |
| --- | --- | --- | --- |
| Identity | ECDSA P-256 | signature only | Signs attestation responses and TLS handshakes |
| AK | RSA 2048 or ECC P-256, as the TPM supports | identity key | Quotes; certifies the identity key; credential activation |
| Seed key | RSA 2048 | decryption only | Encrypts the X-Wing KEM seed |

### The KEM seed

As on Linux, the X-Wing seed (32 bytes) is generated in software at
enrollment, the public key is sent to the vault, and the seed is stored
only encrypted to the TPM:

- **seal:** `NCryptEncrypt` with the seed key, RSA-OAEP with SHA-256 (32
  bytes fits easily in 2048-bit OAEP);
- **unseal:** at each start, `NCryptDecrypt` straight into a locked buffer
  (memlock's Windows mapping), then the plaintext is never copied.

Not bound to PCRs: Windows updates change PCR values, and a seed that
won't decrypt after Patch Tuesday would take the host offline. The
vault's attestation, which checks PCRs against golden values at every
session, is where boot state is enforced; that matches the Linux back
end, which seals without a PCR policy too.

### Attestation

- **EK:** `NCRYPT_PCP_EKPUB_PROPERTY` and `NCRYPT_PCP_EKCERT_PROPERTY`
  (or `NCRYPT_PCP_EKNVCERT_PROPERTY`) on the provider handle.
- **Quote:** `NCryptCreateClaim` with the AK, the vault's nonce and the
  PCR mask. The returned blob holds `TPMS_ATTEST` and its signature; the
  vault already parses and verifies those (`proto::tpm`,
  `crypto::tpm::verify_attest`).
- **Certify the identity key:** `NCryptCreateClaim` with the identity key
  as subject and the AK as authority.
- **Credential activation:** `NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY` on
  the AK, given the vault's `TPM2B_ID_OBJECT` and
  `TPM2B_ENCRYPTED_SECRET`; reading the property back returns the
  credential.
- **Boot log:** `Tbsi_Get_TCG_Log`, parsed by `proto::tcglog`; the vault
  replays it (`crypto::tpm::replay`) and believes its PCR values only if
  they reproduce the quoted digest.

The claim and activation blobs are laid out as Microsoft's PCP toolkit
documents them, not in the SDK headers. Their parsers are written from
that documentation, unit-tested on Linux against hand-built blobs, and
then checked against real output on the Windows host (W2), whose blobs
become test fixtures. If PCP can't produce something the vault needs,
the fallback is raw TPM 2.0 commands through `Tbsip_Submit_Command`
(docs/m5-plan.md, decision section).

## The pipe

The agent creates `\\.\pipe\vault-agent` with:

- `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, so the agent
  fails at start if another process already owns the name (squatting,
  seen from the server side);
- `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit deny for the `NETWORK`
  SID in the DACL;
- a DACL granting read and write to `vault-clients` and full control to
  the service SID, and nothing to anyone else.

Each connection's caller is `GetNamedPipeClientProcessId`, then the
client's token (`OpenProcessToken` on that process, or
`ImpersonateNamedPipeClient` plus `OpenThreadToken` and `RevertToSelf`):
the user SID is the policy's `account`, and `QueryFullProcessImageNameW`
gives the advisory `app`. The client, in turn, checks the server
(`GetNamedPipeServerProcessId`, then its token must carry the service
SID) before it sends anything.

## Open points for the Windows host

- Whether a restricted service SID can use machine keys whose
  security descriptor names that SID (expected yes; W2 checks it).
- Whether `ProcessSignaturePolicy` (Microsoft-signed DLLs only) blocks
  anything the PCP loads into our process.
- The exact sizes of a real Windows boot log against the 120 KiB limit
  in `proto::tcglog`; if real logs are bigger, the evidence message needs
  to carry the log in parts.
