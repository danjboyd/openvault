# Backups and rolling back

Drill: `tools/m6-rollback`, `tools/m6-replicate`, `tools/m9-recover`;
`tools/restore-drill` runs the whole path at the go-live settings (3 of
5 shares, two admins): bundle, upload, host lost, recover from the
bucket's copy, unseal, every secret read back and compared. With
`OV_EMPTY_HOST=1` the recovery runs on a stand-in for a new, empty
machine (a bubblewrap sandbox: the system's programs, an empty `/var`,
no network) given only the package, the bundle, the collector's log, the
admins' key files and the shares. Machine time there is about a second
for a vault of 1,000 secrets; the real time is gathering the
shareholders and fetching the bundle.

## Backups

The vault writes a bundle every night to `/var/openvault/backup/` and
checks the newest one weekly by restoring it into a scratch directory.
A bundle holds the records (values sealed under the master key), the
signed root, and the master and signing keys sealed under the shares:
useless without k shares, but keep it private. It holds none of the
machine's keys (TLS, unseal, logger, node). By hand:

```sh
vaultctl backup now
vaultctl backup verify
```

Bundles go off the host nightly: `openvault-backup-upload` (installed
by install-vaultd.sh) sends each new one to the backup bucket, write-only.
Set it up once the bucket exists:

```sh
umask 077; echo 'https://objectstorage.REGION.oraclecloud.com/p/TOKEN/n/NS/b/openvault-backups/o/' \
    > /etc/openvault/backup-url                   # from devops; a credential
openvault-backup-upload                          # sends what's in the spool; prints "N sent"
systemctl enable --now openvault-backup-upload.timer   # Linux; OpenBSD: the crontab line it printed
```

A failed upload says so and is sent on the next run. The bucket keeps
every bundle for 90 days; nobody can delete one early. Secret names,
versions and times are readable in a bundle; values and keys are not.
To restore from the bucket, get a read credential from devops, fetch the
bundle you want, and use it as below.

## A disk that was rolled back

If the vault refuses to unseal with `rolled back`, the database on disk
is older than what the collector saw. Find out why before anything else
(a restored VM snapshot, the wrong disk, tampering). If the newer data
exists (the standby, the right disk), use it. Only if it is truly lost,
roll back on purpose (below).

## A full or read-only disk

This is not damage, and you need no backup. A write that doesn't fit is
refused whole (the client sees `internal error`) and leaves nothing
behind; everything acknowledged before it is still there. vaultd logs
`No space left on device` or `Read-only file system` with what to do.
`tools/disk-drill` checks both.

- **Full:** if the audit log can't grow either, vaultd restarts its
  children sealed and won't unseal until there is room. Free space on
  the data directory's disk (old bundles under `backup/` that have been
  copied off, other files on that disk), or raise the quota. Then unseal
  as usual if it is sealed; writes take the next version. Check with
  `vaultctl audit verify` and `vaultctl status` (no fault shown).
- **Read-only:** usually the kernel remounted the disk after I/O errors.
  vaultd refuses to start and changes nothing. Check the system log and
  the disk's health first: if the disk is failing, take over on the
  standby ([standby.md](standby.md), "Taking over") rather than remount
  it. Otherwise make it writable (`mount -uw /var` on OpenBSD,
  `mount -o remount,rw /var` on Linux, for the data directory's
  filesystem), start vaultd and unseal; then
  `vaultctl audit verify`.

## A damaged database or audit log

vaultd checks its database (`log`, `root`) and its audit log
(`audit/log`) every time it starts. A record cut off by a crash before
it was acknowledged is dropped without fuss, and so is an audit entry
cut off the same way. Anything else that fails the checks (a flipped
byte, an acknowledged record cut short, bytes that aren't an entry) is
refused: vaultd logs `storage corrupt: it was left as it is...` or
`audit log is damaged: ...`, restarts its children sealed, and will not
unseal. It never repairs the files or serves around the damage, because
that could hide a lost write or tampering. `tools/damage-drill` checks
each case.

1. Copy the whole data directory aside, as it is, before anything else.
   Damage you can't explain (no crash, no disk errors in the system log)
   may be tampering: see [compromise.md](compromise.md).
2. If the standby is current, take over on it
   ([standby.md](standby.md), "Taking over"), then re-seed this node from
   it ("Re-seeding"). Nothing acknowledged is lost.
3. With no standby, restore from the newest backup as under "Onto new
   hardware" below, on this machine and into an empty directory, with the
   collector's log if it survives. Secrets written after that backup are
   gone: put them again.

## Rolling back to a backup, on purpose

Two admins; the vault must be unsealed. The bundle's counter is its file
name, without leading zeros:

```sh
ls /var/openvault/backup/                    # e.g. 0000000000000042.ovb
vaultctl restore --allow-rollback 42         # alice: prints "op OPID"
vaultctl approve -y OPID                     # bob (alice can't approve her own)
```

The vault checks the bundle (its root, its tree, that it is this vault's),
installs it under a new, higher counter (so the witnesses accept it),
and tells every agent to drop what it cached. Secrets written after the
backup are gone: put them again. The restore is in the audit log and in
the vault's log (`restored backup 42`).

## Onto new hardware (both nodes lost, or VM to bare metal)

You need the newest bundle, k shareholders at the new machine's
console, and, if the audit collector survives, a copy of its log
(`audit/log` in its directory, e.g. `/var/openvault-collect/audit/log`).
Install vaultd on the new machine, then:

```sh
vaultd recover -d /var/openvault -b 0000000000000042.ovb -s vault1.example \
    -A collector-log -o /root/recover-out        # each holder types a share, Enter
```

It checks that the shares open the bundle, writes the database under a
new root, and issues new machine keys from the vault's own CA. Then:

1. Give every admin the new `keeper.pub` from `/root/recover-out`. Their
   certificates still work; with the old `keeper.pub`, unseal is refused.
2. Start the vault (`rcctl start vaultd` or `systemctl start vaultd`)
   and unseal with the shares, as usual.
3. Hosts reconnect on their own: the CA is the same. If the vault's
   address changed, update their `-H`.
4. Secrets written after the bundle are gone: put them again.
5. With a standby: give `recover` `-S vault2.example` too (it issues the
   standby's certificates, as `init -S` does), then set the standby up
   afresh as standby.md says.

With `-A`, the audit chain carries on and the collector accepts the
new vault. Without it the vault starts a fresh log, and a collector that
still holds the old chain refuses it, so the vault won't unseal. Bring
the copy, or, if the collector was lost too, start it afresh. A vault
that had an HSM comes back without one and unseals with the shares.

