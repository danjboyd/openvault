# Packaging

| Path | What | Checked |
| --- | --- | --- |
| `install-vaultd.sh` | Server install for OpenBSD and Linux (spec § Install artifacts) | Linux, into a scratch root (`DESTDIR`) |
| `openbsd/` | rc.d scripts; the port skeleton | port built and installed on OpenBSD 8.0; `vaultd` started and stopped under rcctl from the package; `vault_collect` and `vault_agent` rc scripts not yet run |
| `linux/vaultd.service`, `linux/vault-agent.service` | systemd units | `systemd-analyze verify` |
| `debian/build-deb.sh` | `openvault-agent` and `openvault-vaultctl` .debs from release binaries | built, inspected and unpacked into a scratch root; `Depends` from the binaries' NEEDED libraries (it had missed tpm2-tss); `libc6` from the newest `GLIBC_` symbol version used, not the build host's glibc (so `vaultctl` installs on Ubuntu 24.04, glibc 2.39; Debian 12 is refused); `libvaultclient.so.0` has a SONAME. `openvault-vaultctl` installed, run (`keygen`) and purged with dpkg in a scratch root. `openvault-agent`'s tpm2-tss versions still need Debian 13. Not yet installed on a fresh machine (agent postinst unrun) |
| `macos/build.sh`, `install.sh`, `uninstall.sh` | the agent, Secure Enclave helper and client library on a Mac (macOS 14+, Apple silicon), signed ad hoc; the launchd job starts only once the Mac is enrolled | the scripts' logic on Linux with stand-ins for the macOS tools (`tools/macos-pkg/run.sh`), and a real build, install, two updates and removal on a macOS 15 CI runner (`tools/macos-pkg/on-mac.sh`). Not yet run with an enrolled Mac |
| `windows/build-vaultctl.sh` | `vaultctl.exe` for Windows (x86_64), cross-built here with clang, lld and Debian's MinGW-w64 files, unpacked without root | needs only Windows' own DLLs. On a Windows Server 2022 VM: `keygen`, `unseal` with three shares, `status`, `admin list`, `audit verify`, and `approve` answering the yes prompt on the console (now `CONIN$`/`CONOUT$` on Windows, `/dev/tty` elsewhere). Not code-signed |

Not built yet: the .rpm, the Windows MSI and a macOS .pkg (not needed
for Macs an admin installs: docs/macos-packaging-plan.md), and release signing (signify(1), with a key the owner holds).

## Off-host backups

`backup-upload.sh` installs as `openvault-backup-upload` with vaultd. It
sends new backup bundles to the backup bucket's write-only URL (N63;
docs/runbooks/restore.md). Linux: `linux/openvault-backup-upload.timer`
(installed, not enabled). OpenBSD: a root crontab line, which the
install script prints, and `pkg_add curl`. The OpenBSD port installs it
too and depends on curl (added after 0.0.1p0, whose package lacked both;
not yet built). Drill: `sh tools/m9-upload/run.sh`.

## Standby freshness

`root-metrics.sh` writes this node's committed root (counter, tree size,
signing time) as Prometheus textfile metrics. It is read-only and needs
no vault login, so it runs from a root crontab every minute on the
primary and on the standby. An alert compares the two counters: a
standby whose counter trails the primary's for some minutes would lose
writes at a failover. Drill: `sh tools/root-metrics/run.sh [target/release]`.

## Pending two-person operations

From vaultd 0.0.2, `root-metrics.sh` also exports
`openvault_pending_ops` (operations waiting for a second admin) and
`openvault_pending_ops_oldest_age_seconds`, read from `DATADIR/pending`,
which the vault rewrites after each commit. Each admin may hold at most 8;
the ninth request is refused ("vault error 12") until one is approved,
withdrawn with `vaultctl cancel OPID`, or lapses after 24 hours. The file
says when each was asked but not by whom (that is sealed), so the alert is
on the total; `vaultctl ops` shows each admin's count. A rule to start
from (primary only; a standby holds the same records):

```yaml
- alert: OpenVaultPendingOpsHigh
  expr: openvault_pending_ops{role="primary"} >= 6
  for: 5m
  annotations:
    summary: "{{ $value }} vault operations wait for a second admin; one admin may be close to the limit of 8"
- alert: OpenVaultPendingOpStale
  expr: openvault_pending_ops_oldest_age_seconds{role="primary"} > 6 * 3600
  annotations:
    summary: "A vault operation has waited over 6 hours for approval; it lapses at 24"
```

From vaultd 0.0.3 it also exports each node's collector shipping state
(`openvault_collector_state{state=...}`, with the time it began in
`openvault_collector_state_since_seconds`) and each child's resident
memory (`openvault_process_resident_bytes{role=...}`). The store keeps
every version in memory, about 1 KiB each (docs/memory-plan.md), and
`openvault_root_tree_size` is the version count. Rules to start from:

```yaml
- alert: OpenVaultCollectorNotCurrent
  expr: openvault_collector_state{state!="current"} == 1
  for: 15m
  annotations:
    summary: "{{ $labels.instance }} hasn't shipped its audit log to the collector for 15 minutes ({{ $labels.state }})"
- alert: OpenVaultVersionsHigh
  expr: openvault_root_tree_size > 700000
  annotations:
    summary: "The vault holds {{ $value }} versions, about {{ $value | humanize1024 }}B of store memory per node; plan for docs/memory-plan.md option 2 before 1 million"
- alert: OpenVaultStoreMemoryHigh
  expr: openvault_process_resident_bytes{role="store"} > 0.7 * 2 * 1024 * 1024 * 1024
  for: 30m
  annotations:
    summary: "The store uses over 70% of a 2 GiB data limit; set the 2 to the node's own limit (OpenBSD: the daemon login class's datasize)"
```

## Release signing

See `release/README.md`.

