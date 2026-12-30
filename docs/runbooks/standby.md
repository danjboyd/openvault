# The standby: setting it up, taking over, re-seeding

Drill: `tools/m6-replicate` (all three parts).

## Setting it up

1. At the ceremony, `vaultd init -S vault2.example ...` (ceremony.md).
2. Copy the primary's data directory, as it is after `init`, to the
   standby host, **without** `node.crt` and `node.key`. Install from the
   ceremony output: `standby.crt`/`standby.key` as `tls.crt`/`tls.key`,
   and `standby-node.crt`/`standby-node.key` as `node.crt`/`node.key`.
3. Start the standby, then the primary:

   ```sh
   vaultd serve -d /var/openvault -l 0.0.0.0:7443 -L vaultlog.example:7444 --standby   # vault2
   vaultd serve -d /var/openvault -l 0.0.0.0:7443 -L vaultlog.example:7444 -R vault2.example:7443   # vault1
   ```

4. Unseal the primary. `vaultctl status` shows `standby=current` after
   the next write. A standby works sealed; it only needs unsealing to
   take over.

If the standby is down, writes are refused (and undone) and reads go
on; it catches up on the first write after it is back.

Restart with `rcctl restart vaultd` (or stop, then start): `rcctl stop`
returns once the parent has stopped its children, so the port is free
for the start (N71).

## Taking over (the primary is dead or its disk failed)

Only once you are sure the primary is down: two primaries would each
take writes.

```sh
export OPENVAULT_ADDR=vault2.example:7443 OPENVAULT_NAME=vault2.example
vaultctl unseal                  # k shares (the standby has no HSM)
vaultctl promote                 # alice: "needs a second admin's approval"
vaultctl promote                 # bob
```

Every write the old primary confirmed is on the new one. Point clients
at vault2 **by vault2's name**: each agent's `-H` and `-N` (or
`OPENVAULT_ADDR` and `OPENVAULT_NAME`), then restart it. Moving a DNS name
alone isn't enough: the agent checks the server certificate against `-N`,
and vault2's certificate carries only its own names (from `init -S`). The
enrollment needs nothing: the same client certificate works on vault2.
Until an agent is repointed it keeps serving what it has cached, for the
lease (by default an hour, at most a day), and nothing new.
Agents started with both nodes (`-H vault1:7443,vault2:7443 -N
vault1,vault2`) need none of this: they move to vault2 on their own once
it is promoted, within seconds. An agent never goes back to a node on
its own while the one it uses still serves; still, keep the old primary
stopped until it is re-seeded as the new standby. `tools/failover-agent`
drills both.

A shared service name does the same with one name for both nodes. Make it at
init: `-s vault1,openvault` for the primary, and `-S vault2,openvault` for the
standby. Both certificates then also carry `openvault`. Admins and agents
use `-N openvault` (or `openvault,openvault` with both addresses), whichever
node they reach. A single-address agent, such as a 0.0.1 agent, then needs only
its address changed after a takeover, not its name, and a DNS alias moved to
vault2 does exactly that. Names on the certificates are fixed when they are
issued: a vault made without the shared name gets it only from a
recovery (`vaultd recover` takes the same `-s`/`-S` lists), which is why the live
vaults use the node list instead. `tools/shared-name` drills it.

The promoted vault now runs without a standby: it takes writes on its
own, with no second copy until you re-seed, so re-seed next. (Its
`vaultd serve` flags still say `--standby`, which a promoted vault
ignores; give it `-R` when you re-seed.)

If the old primary comes back, it can no longer write (its standby
won't confirm), and a promoted vault ignores `--standby`.

### The collector after a takeover

Do this on the day of the takeover. Until you do, nothing the new
primary logs leaves its host, and the collector, which is also the
rollback witness, stays at the old primary's last root.

**Why:** the new primary's audit log is the copy it was seeded with,
then its own entries. The collector holds the old primary's longer
chain. The two part where the standby was seeded, so the new primary's
log says, every minute:

```
vaultd logger: shipping to ...: collector's chain differs from this log at entry N: this log was rolled back or replaced
```

(or `collector holds N entries, this log M: ...`). Retrying won't help.
A standby started with `-L` says the second line all along, which is
expected: a standby writes no entries of its own.

**The step:** give the collector a fresh copy, and keep the old one as
the record of the old primary's history.

1. Check the counters. If the new primary is behind the collector, stop
   here: the collector has seen roots the new primary doesn't hold, so
   find out why (restore.md, "A disk that was rolled back") before
   touching anything.

   Run these where you run vaultctl (`audit check` uses the vault's
   public keys next to your `ca.crt`); `loghost` is the collector's host:

   ```sh
   ssh loghost doas cat /var/openvault-collect/audit/log > collector-log
   vaultctl audit check collector-log         # "... last root N"
   vaultctl status                            # "counter=M": M must be N or more
   ```

2. On the log host, move the copy aside and start the collector again:

   ```sh
   rcctl stop vault_collect
   mv /var/openvault-collect/audit /var/openvault-collect-before-takeover-$(date +%F)
   rcctl start vault_collect                  # its log line says "0 entries"
   ```

   The new directory sits outside the collector's own (it can only reach
   `/var/openvault-collect/audit`), so nothing writes to the old copy.

3. Within a minute the new primary's next retry ships its whole log,
   roots included, and later entries follow. Check:

   ```sh
   ssh loghost doas cat /var/openvault-collect/audit/log > collector-log
   vaultctl audit check collector-log         # last root = the new primary's counter
   ```

The vault doesn't restart, and its flags don't change. Until step 3
completes, an unseal of the new primary would find a collector that has
seen no root yet and accept any; step 1 is what stands in for that
check. `vaultctl audit check` on the moved copy still verifies, through
the old primary's last root. `tools/takeover-collector` drills all of
it.

From 0.0.3, the vault also records the shipper's state in
`/var/openvault/audit/ship-state`, and `openvault-root-metrics` exports
it as `openvault_collector_state` (N82). Alert when a node's state isn't
`current` for more than a few minutes.

**With a 0.0.3 collector none of the steps above is needed** (N83). The
collector keeps more than one chain: the standby's log (the seed, then
its own replication entries) parts from the primary's, so the collector
keeps it as a branch, `audit/log.1` beside `audit/log`, from the moment
the standby first ships. After a takeover the new primary simply goes
on shipping to that chain, and the old primary's history stays in
`audit/log`. The witness answers with the highest root across every
chain, so a rolled-back node still finds the newer root. Each chain is
an ordinary log: `vaultctl audit check` reads `audit/log.1` like
`audit/log`. The collector keeps at most 8 chains; each re-seeded
standby adds one. When it is full, shipping from a new standby is
refused (`unreachable`, "collector is full (8 chains)"). Move the
chains aside but leave `audit/witness`, the newest root the collector
has seen: without it the collector would answer "seen nothing" and stop
guarding against a rollback until the nodes ship again.

```sh
rcctl stop vault_collect
d=/var/openvault-collect-chains-$(date +%F); mkdir -m 700 $d
mv /var/openvault-collect/audit/log /var/openvault-collect/audit/log.* $d/
rcctl start vault_collect      # "0 entries"; it still answers the kept root
```

Keep `$d`: it is the history, and `vaultctl audit check` reads each file
in it. Every node ships its whole log within a minute.
With a 0.0.2 collector, or a 0.0.2 vault, the steps above still apply,
and a standby's state is `ahead`.

When you re-seed the old primary as the new standby (below), start it
with `-L` too: the collector is its rollback witness at unseal.

## Re-seeding: the old primary becomes the new standby

On vault2 (the new primary), stop it and restart it replicating:

```sh
vaultd serve -d /var/openvault -l 0.0.0.0:7443 -L vaultlog.example:7444 -R vault1.example:7443
```

On vault1, discard its database (it may hold writes nobody confirmed)
and start from a copy of vault2's, keeping vault1's own `tls.crt` and
`tls.key`:

```sh
mv /var/openvault /var/openvault.old
# copy vault2's /var/openvault here, then:
rm /var/openvault/node.crt /var/openvault/node.key /var/openvault/promoted
cp /var/openvault.old/tls.crt /var/openvault.old/tls.key /var/openvault/
vaultd serve -d /var/openvault -l 0.0.0.0:7443 -L vaultlog.example:7444 --standby
```

Unseal vault2 (k shares); after the next write, `status` there shows
`standby=current`. Delete `/var/openvault.old` once you're satisfied.

A standby on new hardware, with no certificate of its own, needs a new
server certificate; that waits on the restore-keys decision (README).
