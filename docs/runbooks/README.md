# Runbooks

Each runbook is for an operator at a terminal. Each one names the drill
(`tools/*/run.sh`) that runs its commands end to end against real vault
processes. The drills pass on Linux and OpenBSD 8.0; a runbook whose
drill fails is wrong. Run a drill with `sh tools/NAME/run.sh target/release`
(root, or doas/sudo, for memory locking).

| Runbook | Covers | Drill |
| --- | --- | --- |
| [ceremony.md](ceremony.md) | First install: keys, shares, admins, a test unseal | m2-smoke, m6-replicate |
| [unseal.md](unseal.md) | Daily unseal: by PIN (HSM) or by quorum; with no witness | m8-hsm, m6-rollback |
| [standby.md](standby.md) | Setting up a standby; takeover when the primary fails; re-seeding | m6-replicate |
| [restore.md](restore.md) | Backups, checking them, rolling back to one; a rolled-back disk | m6-rollback, m6-replicate |
| [hosts.md](hosts.md) | Adding a host; revoking a stolen one; adding or removing an admin | m2-smoke, m3-tpm |
| [compromise.md](compromise.md) | Suspected master key compromise | none: MK rotation isn't built |

Not written yet, because they wait on a decision: loss of both nodes and
moving the vault to new hardware (VM to bare metal). Both need a restore
onto a machine that has none of the vault's keys, and how those keys get
there is an open question for the owner (backups leave them out on
purpose).

Throughout, `vaultctl` reads its connection from the environment:

```sh
export OPENVAULT_ADDR=vault1.example:7443 OPENVAULT_NAME=vault1.example \
    OPENVAULT_CA=/etc/openvault/ca.crt \
    OPENVAULT_CERT=$HOME/.openvault/alice.crt OPENVAULT_KEY=$HOME/.openvault/alice.key
```
