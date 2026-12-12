# Packaging

| Path | What | Checked |
| --- | --- | --- |
| `install-vaultd.sh` | Server install for OpenBSD and Linux (spec § Install artifacts) | Linux, into a scratch root (`DESTDIR`) |
| `openbsd/` | rc.d scripts; the port skeleton | port built and installed on OpenBSD 8.0; `vaultd` started and stopped under rcctl from the package; `vault_collect` and `vault_agent` rc scripts not yet run |
| `linux/vaultd.service`, `linux/vault-agent.service` | systemd units | `systemd-analyze verify` |
| `debian/build-deb.sh` | `openvault-agent` and `openvault-vaultctl` .debs from release binaries | built, inspected and unpacked into a scratch root; `Depends` from the binaries' NEEDED libraries (it had missed tpm2-tss); `libvaultclient.so.0` has a SONAME. Not yet installed on a fresh machine (postinst unrun) |

Not built yet: the .rpm, the Windows MSI and the macOS .pkg (M5 and M7
hosts), and release signing (signify(1), with a key the owner holds).

## Off-host backups

`backup-upload.sh` installs as `openvault-backup-upload` with vaultd. It
sends new backup bundles to the backup bucket's write-only URL (N63;
docs/runbooks/restore.md). Linux: `linux/openvault-backup-upload.timer`
(installed, not enabled). OpenBSD: a root crontab line, which the
install script prints, and `pkg_add curl`. Drill: `sh tools/m9-upload/run.sh`.

