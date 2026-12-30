# Runbooks

Each runbook is for an operator at a terminal. Each one names the drill
(`tools/*/run.sh`) that runs its commands end to end against real vault
processes. The drills pass on Linux and OpenBSD 8.0; a runbook whose
drill fails is wrong. Run a drill with `sh tools/NAME/run.sh target/release`
(root, or doas/sudo, for memory locking).

| Runbook | Covers | Drill |
| --- | --- | --- |
| [recovery.md](recovery.md) | One page: each failure message and what to do | disk-drill, damage-drill, crash-drill, restore-drill, m6-replicate |
| [ceremony.md](ceremony.md) | First install: keys, shares, admins, a test unseal | m2-smoke, m6-replicate |
| [unseal.md](unseal.md) | Daily unseal: by PIN (HSM) or by quorum; with no witness | m8-hsm, m6-rollback |
| [standby.md](standby.md) | Setting up a standby; takeover when the primary fails; re-seeding | m6-replicate |
| [restore.md](restore.md) | Backups, checking them, rolling back to one; a rolled-back disk; recovery onto new hardware | m6-rollback, m6-replicate, m9-recover |
| [hosts.md](hosts.md) | Adding a host; revoking a stolen one; adding or removing an admin | m2-smoke, m3-tpm |
| [upgrade.md](upgrade.md) | Upgrading the collector, standby and primary one at a time; 0.0.2 to 0.0.3 | collector-upgrade, compat-drill, upgrade-drill |
| [compromise.md](compromise.md) | Suspected master key compromise: rotating the master key | m9-rotate |

Throughout, `vaultctl` reads its connection from the environment:

```sh
export OPENVAULT_ADDR=vault1.example:7443 OPENVAULT_NAME=vault1.example \
    OPENVAULT_CA=/etc/openvault/ca.crt \
    OPENVAULT_CERT=$HOME/.openvault/alice.crt OPENVAULT_KEY=$HOME/.openvault/alice.key
```
