# Backups and rolling back

Drill: `tools/m6-rollback`, `tools/m6-replicate`.

## Backups

The vault writes a bundle every night to `/var/openvault/backup/`
(ciphertext, the signed root and its proof; no keys) and checks the
newest one weekly by restoring it into a scratch directory. By hand:

```sh
vaultctl backup now
vaultctl backup verify
```

Copy the bundles off the host (the off-host target is not set up yet).

## A disk that was rolled back

If the vault refuses to unseal with `rolled back`, the database on disk
is older than what the collector saw. Find out why before anything else
(a restored VM snapshot, the wrong disk, tampering). If the newer data
exists (the standby, the right disk), use it. Only if it is truly lost,
roll back on purpose (below).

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
