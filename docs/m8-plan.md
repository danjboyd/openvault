# M8 plan: the YubiHSM 2 keeper back end and `hsm-pin` unseal

Spec acceptance for M8: **MK is never present in host memory; throughput
meets 50 unwraps/s.**

Spec sources: § Key hierarchy ("With an HSM, the MK lives in the HSM
instead and RK is not used day to day"; signing keys "stored encrypted
under RK or held in the HSM"), § Algorithms (DEK wrapping: "or the HSM's
wrap-data operation"; wrap done twice and compared), § Unseal (modes
`quorum`, `hsm-pin`, `hsm-auto`), § Processes (keeper: "MK (or HSM
handle)", "HSM via passed fd"), § Replication ("If the standby has no
HSM, it needs a quorum unseal"), Open decision 3 (HSM and one operator
PIN for restarts; quorum for recovery, MK rotation and standby), and the
loose end on the YubiHSM's rate and OpenBSD access.

Built overnight on 2026-12-11 without a device. Everything here runs
against a simulator; the checks that need the real YubiHSM 2 are listed
at the end, for when Dan has one.

## The constraint that shapes it

The YubiHSM 2 can wrap data only with its own wrap keys: AES-CCM, a
13-byte nonce and a 16-byte tag (its "Wrap Data" command; no AAD). It
can't run XChaCha20-Poly1305. And the standby has no HSM: it unseals by
quorum and opens the same replicated records. So:

1. **A second DEK wrap kind.** Records written under an HSM vault carry
   storage format 2: `wrapped_dek` is exactly what Wrap Data returns,
   `nonce(13) || AES-256-CCM(DEK) || tag(16)`, under MK. Format 1 (the
   XChaCha20-Poly1305 wrap bound to the record's AAD) stays for vaults
   without an HSM. The record's own ciphertext is still XChaCha20-Poly1305
   under the DEK with the full AAD, so a wrapped DEK moved to another
   record fails there: the binding the format 1 wrap AAD gave is kept by
   the record AEAD.
2. **One MK, two places.** MK is an AES-256 key. The ceremony makes it
   on the host, puts it into the HSM as a wrap key (Put Wrap Key, with
   only the wrap-data and unwrap-data capabilities and not exportable),
   and seals the same bytes under RK as today, for quorum recovery and
   the standby. Software opens format 2 with AES-256-CCM (RustCrypto
   `ccm` and `aes`, the crates the yubihsm client uses itself).
3. **"Never in host memory" is a property of `hsm-pin` mode.** Unsealed
   by PIN, the keeper never holds MK: every wrap and unwrap is the HSM's.
   Unsealed by quorum (recovery, the standby), MK is in locked memory as
   today. That is the spec's split (decision 3).

## The signing keys

The root and audit signing keys are hybrid Ed25519 + ML-DSA, and the
YubiHSM has no ML-DSA, so they can't live in it. The CA key is P-256 and
could, but one rule is simpler. So `keys.blob` gets a second sealed copy,
`keys.hsm`: the same seeds, sealed with XChaCha20-Poly1305 under a key
that is itself wrapped by the HSM (format 2 wrap under MK). At `hsm-pin`
unseal the HSM unwraps that key, the keeper opens the seeds and wipes the
key. The signing keys are then in host memory, as with quorum; only MK
stays in the HSM.

## Unseal by PIN

- The PIN is the password of a YubiHSM authentication key (the device
  derives the session keys from it). vaultctl seals the PIN to the
  keeper's unseal key with the keeper's nonce, exactly as a share
  (`ADMIN_UNSEAL`, kind `HsmPin`).
- The keeper opens an HSM session with it, unwraps `keys.hsm`'s key,
  checks MK's KCV through the HSM (a fixed test vector wrapped at
  ceremony time and unwrapped now, compared in constant time), and is
  unsealed. A wrong PIN fails the session; the HSM itself counts and
  limits attempts.
- The PIN and the session keys are wiped after use. The session stays
  open while unsealed; a failed HSM call halts the vault (as a failed
  write does).
- Witnesses are asked first, as for quorum (N40).

## Processes and OpenBSD

The keeper keeps `pledge("stdio")`: it can't open a USB device or a
socket. The HSM is reached through `yubihsm-connector` (Yubico's daemon,
HTTP on loopback), by a new `hsm` child with `pledge("stdio inet")` that
only forwards opaque YubiHSM command frames between the keeper and the
connector; the session encryption (SCP03) ends in the keeper, so the
`hsm` process sees ciphertext only. On Linux the same, under seccomp.
(Direct USB from OpenBSD, through `ugen`, is the loose end's other
option; the connector is the supported path and needs no USB code here.)

## The seam

`hsm::Backend`: `wrap(&[u8]) -> Vec<u8>`, `unwrap(&[u8]) -> LockedBuf`,
each on the MK wrap key. Implementations:

- `hsm::Soft`: the format 2 operations in software under an AES-256 key.
  This is quorum mode's implementation for format 2 records, and the
  simulator behind every test.
- `hsm::YubiHsm` (cargo feature `yubihsm`): the `yubihsm` crate's client
  over the connector. Compile-checked only until a device exists.

The keeper's record path asks the backend to wrap twice and compares the
results, as today (Wrap Data picks its own nonce, so the double wrap is
"wrap, then unwrap and compare", spec § Integrity read-back).

## Moving an existing vault onto the HSM

Records are immutable in the log, and an existing vault's records are
format 1 under an MK that was never meant for the HSM. Moving it is an
MK rotation (spec: "quorum for MK rotation"): a new AES-256 MK is put
into the HSM and sealed under RK, and a compaction rewrites every
record's DEK wrap as format 2 under it. Not built tonight: a new vault
can be initialised in HSM mode (`vaultd init --hsm`); moving an existing
one comes with MK rotation (M9).

## Steps tonight

1. `crypto`: format 2 DEK wrap (AES-256-CCM, the YubiHSM layout), tests
   with fixed vectors from the `ccm` crate's own known-answer tests and
   round trips; the double-wrap compare.
2. `vaultd::hsm`: the `Backend` seam, `Soft`, and `YubiHsm` behind the
   feature.
3. Keeper: format 2 records when the vault is in HSM mode; `keys.hsm`;
   `hsm-pin` unseal against `Soft` standing in for the device.
4. `vaultd init --hsm` against the simulator; the M2 smoke drill in HSM
   mode.
5. Then the daily restart (Dan, ask 11876): with PIN unseal, the whole
   set restarts every 24 hours, and the vault asks for the PIN.

## Status (2026-12-11)

Done against `hsm::Simulated` (the seam is `hsm::Device`/`Session`, not
the `Backend` sketched above):

- Format 2 records and the YubiHSM wrap layout, against OpenSSL vectors
  (N58).
- HSM vaults, `keys.hsm`, `hsm-pin` unseal over the admin protocol;
  the shares unseal the same records (N59).
- `vaultctl unseal --pin`; `vaultd -D -H FILE` keeps a simulated device
  in a file for drills.
- The daily restart of an HSM vault, 24 hours after each unseal, and an
  idle keeper that wakes every minute for what is due (N60).
- `tools/m8-hsm/run.sh`: PIN unseal, a wrong PIN refused, quorum unseal
  of the same records, the restart and its audit entry. Passes on Linux
  and OpenBSD.

Not built: the `hsm` child process and the YubiHSM 2 back end (they
need the device and the connector), `keys.hsm` in the backup bundle
(the restore-keys question for Dan), and moving an existing vault onto
the HSM (MK rotation, M9).

## Needs the device (for Dan)

- Wrap Data and Unwrap Data, byte for byte against `hsm::Soft`
  (one test, `tools/m8-hsm/check.sh`, run against a real YubiHSM 2).
- The rate: unwraps per second over the connector (spec target 50/s).
- OpenBSD: `yubihsm-connector` from ports, and the `hsm` process's
  pledge, on the real box.
- That MK never reaches host memory in `hsm-pin` mode: a core dump of
  the keeper under load, searched for MK's bytes (the ceremony prints
  its KCV, not MK).
