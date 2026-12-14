# M5 plan: the Windows agent

Spec acceptance for M5: **the agent enrolls with the TPM via TBS, and the
Python and Perl client tests pass on Windows.**

Spec sources: § Per-platform evidence (Windows: TPM via TBS, identity key
in the Microsoft Platform Crypto Provider, quote plus the TCG measured
boot log), § Local protocol (named pipe `\\.\pipe\vault-agent`, DACL for
`vault-clients`, caller from `GetNamedPipeClientProcessId` and the token
SID), § Platform key back ends (Windows: KEM private key encrypted under
a TPM-backed key; Windows service with a virtual service account),
§ Hardening (restricted service token, DEP and CFG, no interactive
desktop), § Client libraries (Python wheels for Windows, Strawberry Perl).

## What already exists

- The agent's key seam from M3 (N19): software keys (T3), or TPM keys
  through `crates/platform-tpm` (Linux, `tss-esapi`). The agent signs
  attestation responses and TLS handshakes through the seam and unseals
  the X-Wing seed once into locked memory.
- The vault verifies TPM evidence without tpm2-tss (N17): hand-written
  parsers in `proto::tpm`, `crypto::tpm::verify_attest` and
  `make_credential`. These don't care which OS produced the quote.
- The client core, C ABI and the three bindings (M4), with
  `vault-fake-agent` and `tools/m4-suite/run.sh`. All of them speak the
  local protocol over a Unix socket today.
- `crates/platform-win` is an empty placeholder.

## Decision before code: TBS and NCrypt directly, not tpm2-tss

The spec asks for this to be settled before M5: does `tss-esapi` work on
Windows through TBS, or does the agent call TBS and NCrypt directly?

**Recommendation: call them directly, through `windows-sys`.**

- The spec puts the identity key in the Platform Crypto Provider. The PCP
  owns its TPM keys (it creates them under its own storage key, with its
  own authorization). A key that tss-esapi created through TBS is not a
  PCP key, so tss-esapi alone can't satisfy the spec, and the agent
  would need both stacks.
- What tss-esapi would add on Windows is covered by the PCP and TBS:
  - keys: `NCryptCreatePersistedKey` on `MS_PLATFORM_CRYPTO_PROVIDER`;
  - quote: `NCryptCreateClaim` with a platform claim and our nonce;
  - EK public key and certificate: PCP properties;
  - credential activation: the PCP activation property;
  - the measured boot log: `Tbsi_Get_TCG_Log`.
- tss-esapi on Windows needs tpm2-tss built for Windows (a separate C
  build with its own toolchain) and a TBS TCTI. That's more native code
  to ship and audit, for less spec coverage.
- `windows-sys` is Microsoft's raw binding crate: no runtime, no COM
  wrappers. It would be justified in DEPENDENCIES.md and scoped to Windows
  targets only, like tss-esapi is to Linux.

This is recorded as a decision behind the existing key seam. If PCP
turns out unable to do something the vault needs, for example a quote
format the verifier can't accept, the fallback is raw TPM commands over
`Tbsip_Submit_Command`. The vault already parses those structures. That
check is the first thing step 1 does on real hardware.

## Pieces, in build order

### 0. Windows target in the build

- `cargo check` and `clippy` for `x86_64-pc-windows-gnu` from Linux, under
  the memory cap. Gate the Unix-only code (memlock's mmap, `SO_PEERCRED`,
  fork guards, seccomp, Landlock) behind `cfg(unix)`, so the agent and
  client crates compile for Windows before any Windows code is written.
- Add `windows-sys` with only the features used. Update cargo-deny and
  cargo-vet.

**Progress (2026-12-10): step 0 done.** `sh tools/win-check/run.sh`
runs clippy for `x86_64-pc-windows-gnu` over the whole workspace except
client-py (which needs a Windows Python to link against), with
`-D warnings`. aws-lc's C code is compiled with the system clang against
Debian's MinGW-w64 headers, unpacked without root. What's gated off on
Windows, and fails closed or says so:
- memlock (no locked memory until step 4);
- the client's transport, the agent's local socket and caller identity
  (step 3), and the fake agent's server;
- the agent's private key files and directory (they need ACLs: step 5);
- the vault-agent binary (the service entry point: step 5);
- vaultd, which runs only on OpenBSD and Linux;
- sandbox's descriptor passing (vaultd only).
Only the Windows host can show that any of it runs: linking, the
TPM/PCP calls, the pipe, the service.

### 1. Platform Crypto Provider back end (`crates/platform-win`)

The same interface as `platform-tpm`:

- an ECDSA P-256 identity key in the PCP, non-exportable;
- an AK, created as a PCP identity (attestation) key: RSA 2048 with
  RSASSA/SHA-256, because the PCP signs with ECC AKs over SHA-1 only (N42);
- the EK public key and certificate, if the TPM has one;
- a nonce-bound quote over the configured PCRs, plus the TCG log;
- credential activation of the vault's MakeCredential blob for the AK;
- the X-Wing seed encrypted under a PCP RSA-2048 key (OAEP), and
  decrypted once at start into locked memory.

The PCP keeps the private keys; `statedir` holds only key names and the
encrypted seed. Tests run against the real TPM (or vTPM) on the Windows
host. The first test checks that the PCP quote verifies with
`crypto::tpm::verify_attest`, and that the vault's MakeCredential
activates through PCP.

**Progress (0b54ac6):** `crates/platform-win`: `Pcp` with
`platform_tpm::Tpm`'s methods, picked by target in the agent; parsers
tested on Linux; compiled for Windows. Unverified until the host: the
PCP-toolkit layouts and whether the PCP makes a P-256 AK (DECISIONS N35).

### 2. TCG event log on the vault

- A parser for the TCG PC Client event log (crypto-agile format), with a
  fuzz target like every other parser. It rejects trailing bytes and
  oversize fields.
- Replay the log's PCR extends and require the result to equal the
  quoted PCR digest; then compare with the golden values as on Linux.
  Linux agents can send their log too (optional there, as IMA is off).

### 3. Local transport: named pipe

- Agent: a `\\.\pipe\vault-agent` server with a DACL that grants
  `vault-clients` and the service's own SID, rejects remote clients
  (`PIPE_REJECT_REMOTE_CLIENTS`), and accepts one instance per client.
- Caller identity: `GetNamedPipeClientProcessId`, then the client token's
  user SID (the policy's `account`) and `QueryFullProcessImageNameW` (the
  advisory `app`), forwarded with each FETCH as on Linux.
- Client core: open the pipe instead of the socket. The frame format and
  the read-straight-into-the-locked-buffer path stay the same.
- Before sending a request, the client checks who serves the pipe
  (`GetNamedPipeServerProcessId`, then that process's token must be the
  agent's service SID). Otherwise any local process that created
  `\\.\pipe\vault-agent` first could collect requests and serve fake
  secrets (pipe squatting). Reads and writes use overlapped I/O with the
  same timeouts as the Unix socket.

**Progress:** `platform_win::pipe` (server, caller identity, client
with the pipe-owner check); the agent's request loop is shared with the
Unix socket; the client library and `vault-fake-agent` use the pipe on
Windows. Compiled for Windows; not yet run (W4, W5). No I/O timeouts yet
(docs/m5-service.md, "The pipe").

### 4. Locked memory on Windows (`crates/memlock`)

- `VirtualAlloc` and `VirtualLock`, with the working set raised as
  needed, then `VirtualFree` after a zeroize.
- Excluding the buffer from crash dumps: Windows Error Reporting can be
  told to exclude a block. The plan records honestly what each kind of
  dump does and doesn't respect.
- No fork on Windows, so no wipe-on-fork; the pid guards are no-ops there.
- The seven-rule tests from M4 step 0 get Windows variants, or are marked
  as not applicable with a reason.

**Progress:** `memlock`'s Windows mapping: `VirtualAlloc`, `VirtualLock`
(the working set grows when the quota is the problem), registered with
`WerRegisterExcludedMemoryBlock`, wiped, then unregistered, unlocked and
released. Any failed step refuses the buffer. What Windows dumps respect:
Windows Error Reporting (crash reports and WER `LocalDumps`) skips the
block; a debugger or `MiniDumpWriteDump` run by an administrator or
`SYSTEM` reads it. WER keeps a limited number of exclusions (512 by the
SDK's constant), fewer than the agent cache's 4096 entries, so on Windows
a busy agent can hit "out of locked memory" before its cache is full: to
measure on the host (W4). Compiled for Windows; not yet run.

### 5. Windows service

Design: [`m5-service.md`](m5-service.md) (service account and token,
process mitigations, file and key ACLs, the PCP keys and the sealed
seed, the pipe).

- A Windows service running as a virtual service account
  (`NT SERVICE\vault-agent`), with a restricted token, no interactive
  desktop, DEP and CFG on (linker flags), and an install and uninstall
  path in the agent binary.
- The MSI is packaging (M9's job); M5 installs with the agent's own
  `install` command.

**Progress:** `platform_win::service` (install with the virtual account,
unrestricted service SID (N48), two privileges and restart on failure;
uninstall; SCM dispatch), `platform_win::mitigate` (six process
mitigations, fail closed), `platform_win::fs` (protected-DACL state
directory and files, used by the agent's identity store), and
`win_main.rs` (`enroll`, `install`, `uninstall`, `run [-D]`, `service`).
The shared CLI moved to `cli.rs`; the Unix smoke test still passes.
Compiled for Windows; not yet run (W4). Locked memory (step 4) is in as well.

### 6. Client libraries on Windows and the acceptance run

- `vault-fake-agent` on a named pipe, so `m4-suite` runs on Windows.
- Python: an abi3 wheel for Windows (`maturin` or a plain cargo build plus
  the `.pyd` rename). The Python runner passes.
- Perl: Strawberry Perl with its MinGW toolchain, linking the
  `libvaultclient` DLL. The Perl runner passes.
- Objective-C on Windows waits until the GNUstep toolchain there is
  confirmed (the C ABI build must match it).
- Acceptance: on the Windows host, `vault-agent enroll` against a test
  vaultd, admin approval, then a FETCH through each binding, with the
  agent running as the service.

## Windows host test plan

What runs on the Windows host, in order, and what passes. The vault never
runs on Windows: vaultd runs on iep-agent1 in development mode (loopback
only), and an ssh reverse tunnel carries the Windows agent's connection
to it, so no port opens anywhere. Commands are PowerShell unless they're
marked as run on iep-agent1. Each session ends by stopping the VM.

### W0. One-time setup (I do it, as the VM's admin)

Windows Server 2022 has no winget. `tools/win-host/setup.ps1` downloads
pinned installers (Git, Python 3.12, Strawberry Perl, CMake, NASM, the
MSVC Build Tools, rustup), checks each one's SHA-256 and Authenticode
signature, installs them silently and clones the repo to `C:\ov`. It
refuses to go on without a ready TPM 2.0. About 20 minutes; safe to rerun.

```powershell
scp tools/win-host/setup.ps1 openvault-win-build:setup.ps1   # from iep-agent1
powershell -ExecutionPolicy Bypass -File setup.ps1           # on the VM, elevated
```

Pass: it ends with `W0 setup: PASS`, having printed the TPM state
(present, ready, spec 2.0) and the versions of git, Python, Perl, CMake,
NASM, rustc and cargo.

### W1. Build and unit tests

```powershell
cd C:\ov
cargo build --release --workspace --exclude openvault-client-py
# vaultd is the server: OpenBSD and Linux only; its tests don't apply here.
cargo test --workspace --exclude openvault-client-py --exclude openvault-vaultd
```

Pass: the build links (the first real proof for everything `win-check`
only type-checks), and every test passes or is skipped with a stated
Windows reason. Expected skips are listed in the test output, not
discovered here.

### W2. PCP and TBS back end against the TPM

```powershell
cargo test -p openvault-platform-win -- --include-ignored
```

The ignored tests need the TPM. Pass, each a separate test:
- an identity key created in the PCP, reopened by name in a new process,
  signs a digest that `crypto::ident::verify` accepts;
- the KEM seed, encrypted under the PCP key, decrypts to the same bytes
  and nothing else does;
- a nonce-bound quote that `crypto::tpm::verify_attest` accepts with the
  AK, whose PCR digest matches `crypto::tpm::replay` of the log from
  `Tbsi_Get_TCG_Log` (the parser's first real Windows input: the log is
  saved as a test fixture, public data only);
- the vault's `make_credential` for the AK activates through the PCP, and
  one made for another key doesn't;
- the EK certificate (if the vTPM has one) chains under the vendor's CA,
  or its absence is reported.

### W3. Enrollment through TBS against a test vault

On iep-agent1 (development vault, loopback only; same setup as
`tools/m2-smoke/run.sh`):

```sh
SMOKE_KEEP=1 sh tools/m2-smoke/run.sh "$PWD/target/release"   # SMOKE_KEEP (to add): leave vaultd up
ssh -F ~/.cache/openvault-build/oci/ssh_config -R 7443:127.0.0.1:7443 win
vaultctl enroll win01                    # prints id and code
```

On the Windows host:

```powershell
.\target\release\vault-agent.exe -H 127.0.0.1:7443 -N vault -c C:\ov\ca.crt -d C:\ov-agent install
$code | .\target\release\vault-agent.exe -d C:\ov-agent enroll $id   # keys in the PCP
```

Then `vaultctl enroll approve $id <fingerprint> win01` on iep-agent1.
Pass: the agent's state directory holds key names and the encrypted seed,
never a private key; `vaultctl pending` showed TPM evidence (EK, AK,
quote, log); the vault recorded the host at T1 if the EK certificate
chains to a trusted CA, else T3 (the OCI test vTPM has none, so T3 there);
approving the wrong fingerprint failed.

W2 passed on the OCI vTPM on 2026-12-10, after the fixes it found (N42,
N43, the PCP's real blob layouts, the event-log bank rule).

### W4. The agent as a service, and a fetch

```powershell
Start-Service vault-agent        # installed in W3, before enrolling
.\target\release\examples\fetch.exe app/key     # through \\.\pipe\vault-agent
```

Pass: the service runs as `NT SERVICE\vault-agent` with a restricted
token (checked with `Get-Process -IncludeUserName` and the token's
privileges); the fetch returns the secret; a process outside
`vault-clients` is refused at the pipe; a fake pipe server started first
is detected and the client refuses it; `vaultctl revoke` makes the next
fetch fail.

### W5. Python client suite

```powershell
$env:OPENVAULT_REQUIRE_ALL = "0"
sh tools/m4-suite/run.sh          # from MSYS2's shell; python runner
```

Pass: the Python runner passes every case against the fake agent on a
named pipe. The /proc memory scan is Linux-only; on Windows the scan uses
`ReadProcessMemory` on our own process if step 4 adds it, else it's
skipped with that reason.

### W6. Perl client suite

Same run, Perl runner, with Strawberry Perl's `perl` and `gmake` on PATH.
Pass: all Perl tests pass, or are skipped with a Windows reason (fork:
Windows has no fork; Perl's emulation is threads and is refused).

### Acceptance

M5 passes when W3 (enrollment with the TPM through TBS) and W5 and W6
(the Python and Perl tests on Windows) pass, with W1, W2 and W4 green.

### Results on the OCI vTPM host (2026-12-10)

- W0 setup, W1 build and tests: pass.
- W2: pass after the fixes it found (N42, N43, the PCP's blob layouts,
  the event-log bank rule).
- W3: pass. Enrolled through TBS via `tools/win-host/dev-vault.sh` and a
  reverse tunnel; `vaultctl pending` showed both keys activated, no EK
  certificate (T3), and the PCR digest; a wrong fingerprint was refused.
- W4: the service runs as `NT SERVICE\vault-agent`; a vault-clients
  member fetched `app/key`; a squatted pipe was refused (owner check);
  revoke failed the next fetch. Found and fixed: the service command
  line's argument order, the stop handler, backslashes in policy
  accounts. The restricted service SID type blocks the TPM: Dan chose
  `unrestricted` now and a TPM-broker split in M9 (N48, done as N66).
  The outside-the-group check passed on 2026-12-14 (under the N66
  broker): a throwaway local user, run as a scheduled task with a
  temporary batch-logon right, got `Access is denied` (os error 5)
  opening the pipe; added to `vault-clients`, the same user reached the
  agent (`refused (vault unavailable)`, no vault running). The user, the
  right and the tasks were removed afterwards. (A process started with
  other credentials straight from an ssh session dies at start with
  0xC0000142, so the check needs a batch or interactive logon.)
- W5: pass (Python, 12 ok, 4 skipped: no fork, no /proc scan).
- W6: pass (Perl, 53 ok, fork blocks skipped).

## What M5 needs that I don't have yet

- **A Windows host with a TPM 2.0** (or vTPM), reachable over ssh, that I
  can start and stop like the OpenBSD build VM. I've asked devops.
  Steps 0, 2 and parts of 3 and 4 can be done from Linux before it exists
  (cross-compile, the event-log parser and fuzzing, the vault side).
- The new dependency (`windows-sys`), justified in DEPENDENCIES.md as
  usual.

## Not in M5

- The MSI package and code signing (M9).
- Objective-C on Windows (waits for the toolchain decision).
- macOS (M7).
