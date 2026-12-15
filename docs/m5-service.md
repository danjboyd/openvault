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
- **Service SID type: unrestricted, and a write-restricted agent (N48,
  N66).** The Platform Crypto Provider can't open the TPM from a
  write-restricted token, so the service process keeps the unrestricted
  service SID and is only a **TPM broker**: it loads the agent's keys,
  starts the agent proper (`vault-agent [conn] child`) under a
  write-restricted copy of its own token, and answers a fixed set of TPM
  requests over the child's standard input and output (sign a digest,
  quote its own PCR set, activate a credential, unseal the KEM seed once).
  The child is what talks to the network and serves the pipe; it refuses
  to start unless its token is restricted. The child's restricting SIDs
  are the account, Everyone, `WRITE RESTRICTED` and the logon SID, as the
  Service Control Manager would give a restricted service. The child is
  in a job that dies with the broker, and the broker stops when the child
  exits, so the service manager restarts both.
- **Required privileges:** only `SeChangeNotifyPrivilege` (and
  `SeIncreaseWorkingSetPrivilege`, for locking memory), so the SCM strips
  every other privilege from the token.
- **Not interactive:** `SERVICE_INTERACTIVE_PROCESS` is never set; the
  service runs in session 0 with no desktop.
- **Start:** automatic, with recovery restarting it after a crash (the
  cache is lost then, as on Linux).
- `vault-agent uninstall` stops it (waiting up to 30 s) and removes it;
  it doesn't delete keys. `vault-agent [-d STATEDIR] uninstall --purge`
  also deletes the agent's keys from the Platform Crypto Provider and
  then its state directory (if the keys can't be opened, the directory
  stays, so the purge can be run again). Revoke the host on the vault
  too: `vaultctl revoke ID`. Checked on the Windows test host
  (2026-12-15, 175be45): with the service running, it stopped and removed
  it, deleted the enrollment's three keys from the Platform Crypto
  Provider and the state directory; run again, it found nothing to do.
- **Command line:** `"EXE" -H … -N … -c … -d … -s … -g … service`:
  options first, as the agent parses them.
- **Clients' group:** the administrator creates the local group the pipe
  admits (`-g`, default `vault-clients`) and adds the accounts that may
  fetch, before starting the service; the agent refuses to start without
  it. Membership takes effect at the member's next logon.

  ```powershell
  New-LocalGroup vault-clients
  Add-LocalGroupMember vault-clients -Member HOST\app-account
  ```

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

The state directory is `%ProgramData%\OpenVault\agent`. Its objects get a
protected DACL (no inherited entries), owner Administrators, full control
for `SYSTEM`, Administrators and the service SID, named explicitly: never
the account running the command, which during `enroll` is an
administrator's own user. So `vault-agent install` comes first (it
creates `NT SERVICE\vault-agent`), then `enroll`.

Ordinary users can create folders under `%ProgramData%`, so the directory
and its parent are opened without following reparse points and must be
owned by `SYSTEM`, Administrators or `TrustedInstaller`; a folder or
junction someone made first is refused. A missing parent is created with
the same DACL; an existing parent is only checked, never re-permissioned.

It holds:

- `enrollment`: the enrollment ID;
- `tpm.blobs`: the PCP key names and public areas, and the X-Wing seed
  encrypted under the PCP seed key;
- `tcti`: `pcp`.

None of these is secret on its own: the private keys never leave the TPM.
There are no software keys on Windows (`-t pcp` is the only choice): they
would be files every process of an administrator could read.

## Keys in the Platform Crypto Provider

All three are machine keys (`NCRYPT_MACHINE_KEY_FLAG`), created by
`vault-agent enroll` and non-exportable. Before each is finalized its
DACL (`NCRYPT_SECURITY_DESCR_PROPERTY`) is set to the same explicit list
as the files: `SYSTEM`, Administrators and the service SID.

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
- **unseal:** at each start, `NCryptDecrypt` into a zeroizing buffer that
  the agent copies into locked memory and wipes, as on Linux.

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

Built in `crates/platform-win/src/pipe.rs`; the agent's request loop is
the Unix one (`agent::local::handle_conn`).

The agent creates `\\.\pipe\vault-agent` with one security descriptor
for every instance:

- **owner:** the agent's own account (`NT SERVICE\vault-agent` as a
  service);
- **DACL (protected):** full control for `SYSTEM` and the agent's
  account; for `vault-clients` only read data, write
  data, read attributes, read control and synchronize (`0x120083`). Not
  `FILE_APPEND_DATA`, which on a pipe is the right to create an instance,
  so clients can't add instances of their own. The group is looked up
  as `HOST\vault-clients` and must be a local group: on a domain-joined
  host an unqualified name could resolve to a domain group or user;
- `PIPE_REJECT_REMOTE_CLIENTS`: the only remote-access control. An
  earlier draft also denied the `NETWORK` group, but every local process
  started from an ssh or WinRM session carries that group, so it shut out
  deployment scripts and remote-admin sessions while adding nothing
  against remote clients (found on the Windows host; DECISIONS N41);
- `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance: the agent fails
  at start if anyone already holds the name. After that it always keeps
  one unconnected instance, creating the next before handing a connection
  out, so the name is never free while it runs.

Each request's caller: the client's token, through
`ImpersonateNamedPipeClient` (identification level is enough), read with
the effective-token pseudo-handle (no open, so no access check against
the client token's DACL), then `RevertToSelf`; the process aborts if
reverting fails. The token's user
is the policy's `account` (`DOMAIN\name`). `GetNamedPipeClientProcessId`
and `QueryFullProcessImageNameW` give the advisory `exe` and `app`, empty
if Windows won't say.

The client opens only `\\.\pipe\…` names (a remote pipe could have any
owner and would get our credentials over SMB), asks for exactly the
rights the DACL grants (`0x120083`), and opens at identification level only (so the server
can't act as the client) and, before sending anything, checks that the
pipe object's **owner** is the agent's account
(`$OPENVAULT_AGENT_ACCOUNT`, default `NT SERVICE\vault-agent`). A process
that creates the name first can only make itself the owner, so a squatter
fails the check. This replaces the earlier plan to open the server's
process with `GetNamedPipeServerProcessId`: an ordinary account can't
open a service's process, but can read the owner of a pipe it may use
(the DACL grants read control).

Known limits:

- The caller's `exe` is often empty: the service account usually can't
  open another user's process. Policy rules naming an executable then
  deny; on Windows, write policy by account. The PID is recorded at
  connect, so a handle passed on is judged as the connecting process.
- Any local user can hold the pipe name while the agent is stopped (for
  example during the 5 s restart delay); the agent then refuses to start
  until the name is free. Closed, but an outage.

Known gap: synchronous pipe I/O has no timeout. A hung agent blocks the
client, and a silent client holds one of the agent's 256 connection
slots (only members of `vault-clients` can connect). Fix with overlapped
I/O when the Windows host can test it.

## Open points for the Windows host

Settled on the host (2026-12-10): the PCP makes P-256 identity keys
(NULL scheme, signed per call with SHA-256), but ECC AKs only with a
fixed ECDSA-SHA-1 scheme, so AKs are RSA 2048 RSASSA/SHA-256 (N42).
Also settled: the platform claim quotes the SHA-256 bank and carries no
event log (TBS supplies it); the key claim can't be signed by our AK, so
the identity key is bound by its own credential activation (N43).
Still open: the test vTPM has no EK certificate, and the fetched-cert
property returns a serialized certificate store, which isn't parsed yet;
on hardware with a manufacturer certificate, check where it comes from.

- Which PCR bank the PCP quotes (there is no hash-algorithm parameter);
  the vault accepts SHA-256 only, so a SHA-1 quote fails enrollment.
- On a stop request the control handler returns at once and a thread
  ends the process (calling `exit` inside the handler broke the SCM's
  control call). `exit` still runs DLL detach while other threads may be
  in NCrypt or TBS; if that misbehaves, signal the serving loop instead.

- Whether a restricted service SID can use machine keys whose
  security descriptor names that SID: no, the TPM can't be opened at all
  from a write-restricted token (W4; N48).
- Whether `ImpersonateNamedPipeClient` gives a queryable token when the
  service's token lacks `SeImpersonatePrivilege` (expected yes, at
  identification level).
- Whether `ProcessSignaturePolicy` (Microsoft-signed DLLs only) blocks
  anything the PCP loads into our process.
- The exact sizes of a real Windows boot log against the 120 KiB limit
  in `proto::tcglog`; if real logs are bigger, the evidence message needs
  to carry the log in parts.
