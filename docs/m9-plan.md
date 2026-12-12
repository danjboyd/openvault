# M9 plan: hardening, docs, packaging, review

Status 2026-12-11. Done tonight:

- Review of the sandbox, privsep and IPC code by an independent pass;
  four fixes (068107a): TCP/UDP-only sockets under seccomp "inet", a
  read timeout on the keeper's channel once a frame starts, -H/-T
  refused without -D, a lying store's "absent" treated as corrupt.
- Re-seeding a standby after a takeover (`init -S` issues the standby's
  own node certificate), drilled.
- Runbooks (`docs/runbooks/`), each tied to a drill.
- `packaging/install-vaultd.sh`, Debian packages, an OpenBSD port
  skeleton, the external-review guide and bundle.

## Left, and how

1. **Per-process users.** Every vaultd child runs as root today, for
   `mlockall`. Plan: each child locks its memory (`MCL_CURRENT |
   MCL_FUTURE`, with `RLIMIT_MEMLOCK` raised first), then, before its
   sandbox, drops to `_vaultd` (OpenBSD) / `vaultd` (Linux) with
   setgroups, setgid, setuid, and checks it can't get root back. The
   store and the logger keep the data directory, owned by that user.
   `install-vaultd.sh` creates the user. A drill needs a host where it
   may create that user (the OpenBSD VM).
2. **Windows restricted token (N48).** Split the agent: a small TPM
   broker with the unrestricted service SID that only signs and
   decrypts with the agent's key, and the agent itself under a write-
   restricted token, talking to the broker over a pipe with a fixed
   message set. Needs the Windows VM to build and test.
3. **Clone claims from the frontend.** Done (N61): a claim suspends the
   host until an admin re-approves it, rather than revoking it for good.
4. **Master key rotation**, which also moves an existing vault onto an
   HSM (m8-plan.md): a new MK, a compaction that rewraps every DEK, two
   admins. The compromise runbook waits on it.
5. **Restore onto new hardware.** Done (N62): `vaultd recover`, a console
   ceremony with k shares; drill `tools/m9-recover`.
6. **Lint the man pages** with mandoc on the next OpenBSD start (tonight's
   edits to vaultd.8 and vaultctl.8 are unlinted).
7. **Off-host backups** (N63): done. Uploader, local drill, and one real
   upload to the bucket from the OpenBSD VM; devops locks the 90-day
   retention. The timer is switched on with the production hosts.
8. **Release signing** with signify(1), a key the owner holds.
