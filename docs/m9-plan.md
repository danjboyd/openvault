# M9 plan: hardening, docs, packaging, review

Status 2026-12-11. Done tonight:

- Review of the sandbox, privsep and IPC code by an independent pass;
  four fixes (068107a): TCP/UDP-only sockets under seccomp "inet", a
  read timeout on the keeper's channel once a frame starts, -H/-T
  refused without -D, a lying store's "absent" treated as corrupt.
- Re-seeding a standby after a takeover (`init -S` issues the standby's
  own node certificate), drilled.
- Runbooks (`docs/runbooks/`), each tied to a drill.
- `packaging/install-vaultd.sh`, Debian packages (Depends from the
  binaries' libraries; not yet installed on a fresh machine), the OpenBSD
  port (built, installed and run under rcctl on OpenBSD 8.0), the
  external-review guide and bundle.

## Left, and how

1. **Per-process users.** Done (N64): every child drops to
   `_vaultd`/`vaultd` after locking its memory; drills check it on Linux
   and OpenBSD.
2. **Windows restricted token (N48).** Done (N66): the service is a TPM
   broker and the agent proper runs as its write-restricted child;
   tested on the Windows VM.
3. **Clone claims from the frontend.** Done (N61): a claim suspends the
   host until an admin re-approves it, rather than revoking it for good.
4. **Master key rotation.** Done (N65): `vaultd rotate-master`, an offline
   console ceremony with k shares; drill `tools/m9-rotate`. Moving a
   vault onto an HSM waits on a device (no HSM for now).
5. **Restore onto new hardware.** Done (N62): `vaultd recover`, a console
   ceremony with k shares; drill `tools/m9-recover`.
6. **Lint the man pages** with mandoc on the next OpenBSD start (tonight's
   edits to vaultd.8 and vaultctl.8 are unlinted).
7. **Off-host backups** (N63): done. Uploader, local drill, and one real
   upload to the bucket from the OpenBSD VM; devops locks the 90-day
   retention. The timer is switched on with the production hosts.
8. **Release signing** with signify(1), a key the owner holds. Scripts
   and drill done (`packaging/release/`, `tools/release-sign`); the owner
   still makes the key and commits its public half.
