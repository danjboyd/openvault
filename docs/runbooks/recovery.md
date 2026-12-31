# Recovery at a glance

One page: find the vault's message below, then do what it says. The
details are in [restore.md](restore.md) and [standby.md](standby.md).
Every case here is run end to end by a drill: `tools/disk-drill`,
`tools/damage-drill`, `tools/crash-drill`, `tools/restore-drill`,
`tools/m6-replicate` and `tools/takeover-collector`.

**First, look:**

```sh
grep vaultd /var/log/daemon | tail -20     # OpenBSD
journalctl -u vaultd -n 50                 # Linux
vaultctl status                            # sealed? standby current? a fault?
vaultctl audit verify                      # "ok: N entries ..."
```

In every case below, nothing acknowledged was lost, unless the case
says otherwise.

| The log says | What happened | Do this |
|---|---|---|
| `No space left on device ... disk is full` | A write didn't fit and was refused whole. If the audit log couldn't grow, the vault restarted sealed. | Free space (`df -h /var/openvault`; old bundles in `/var/openvault/backup` that are copied off can go). Then `vaultctl unseal` if sealed, and `vaultctl audit verify`. |
| `Read-only file system ... disk is read-only` | Usually the kernel remounted the disk after I/O errors. vaultd won't start, and it changed nothing. | Check `dmesg \| tail -30`. A failing disk: take over on the standby (below). Otherwise `mount -uw /var` (OpenBSD) or `mount -o remount,rw /var` (Linux), then `rcctl start vaultd`, unseal and `vaultctl audit verify`. |
| Nothing unusual after a crash or power cut | A record or audit entry cut off before it was acknowledged is dropped at start. | Start and unseal as usual. Check with `vaultctl audit verify`. |
| `storage corrupt: it was left as it is` or `audit log is damaged` | A flipped byte or an acknowledged record cut short. vaultd won't serve from it and doesn't repair it. | `rcctl stop vaultd`, then `cp -Rp /var/openvault /root/openvault-damaged-$(date +%F)`. Take over on the standby (below) and re-seed this node, or restore (below). If you can't explain the damage, read [compromise.md](compromise.md). |
| `collector's chain differs from this log` or `collector holds N entries, this log M`, on a vault promoted from standby | Expected after a takeover: the collector still holds the old primary's history. On a standby the second line is normal. | standby.md, "The collector after a takeover". On a primary that was never a standby, treat it as `rolled back` (next line). |
| `rolled back` | The disk is older than the collector says. | Find the newer data before anything else: restore.md, "A disk that was rolled back". |
| The clock was set back (a restored snapshot) | Pending operations, enrollment codes and attestation codes from "the future" count as expired. Backups and checks run on schedule. Corrections up to 5 minutes change nothing. | Re-request any operation that was refused as expired. |

**The primary is lost:** about a minute, if the standby is current.

```sh
export OPENVAULT_ADDR=vault2.example:7443 OPENVAULT_NAME=vault2.example
vaultctl unseal                  # k shares
vaultctl promote                 # first admin
vaultctl promote                 # a second admin
```

Hosts keep serving cached secrets meanwhile (fresh for an hour, up to a
day while no vault answers), so there is time to gather the holders.

- **Agents:** an agent given both nodes (`-H vault1:7443,vault2:7443
  -N vault1,vault2`, from 0.0.2) moves to vault2 by itself within
  seconds. An agent given only vault1 must be pointed at vault2 by
  vault2's name (`-H`, `-N`) and restarted.
- **Collector:** with a 0.0.3 collector there's nothing to do: the new
  primary goes on shipping along its own chain. With a 0.0.2 collector,
  give it a fresh copy the same day; until then the new primary's audit
  entries stay on its host (standby.md, "The collector after a
  takeover").
- **The old node:** keep it stopped until it is re-seeded (standby.md,
  "Re-seeding").

**Both nodes are lost:** restore from the newest bundle onto a new
machine, into an empty directory. Collect k shareholders and, if the
collector survives, a copy of its `audit/log`.

```sh
vaultd recover -d /var/openvault -b 0000000000000042.ovb -s vault1.example \
    -S vault2.example -A collector-log -o /root/recover-out
rcctl start vaultd               # or: systemctl start vaultd
vaultctl unseal                  # k shares
```

- **Speed:** in the drill, `recover` took 0.3 s for 1,000 secrets, and
  1.3 s through to every secret checked, on a stand-in for an empty
  machine (`OV_EMPTY_HOST=1`). The real time is gathering the
  shareholders and fetching the bundle.
- **A damaged bundle:** it is refused before anyone types a share, with
  `the backup is damaged ... Use an older bundle`. Fetch the previous
  night's bundle and run the same command.
- **Older releases:** a bundle and collector log made by 0.0.1 restore
  with 0.0.2 and 0.0.3.
- **Afterwards:** give every admin the new `keeper.pub` from
  `/root/recover-out`. Secrets written after the bundle are lost: put
  them again.
