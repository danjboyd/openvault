# Upgrading a running vault

For an operator upgrading a primary, its standby and their audit
collector, one host at a time, with the vault serving throughout except
while each node restarts. Each step names what to check before the next.

Drills: `tools/rolling-upgrade OLD NEW` runs the whole roll and back with
a host fetching every 0.2 s throughout (none may fail), `tools/collector-upgrade
OLD NEW` the collector's part end to end (both ways), `tools/compat-drill
OLD NEW` the vaults', agents' and vaultctl's, and `tools/upgrade-drill` the
data files. Run them on the two builds before a live upgrade.

## Before you start

- Read the release notes for the version: anything that must happen
  before installing is listed there.
- `vaultctl audit verify` against the primary must say `ok`. It is
  read-only. If it fails, stop: recovery.md says what the message means.
- `vaultctl status` on the primary: `standby=current`.
- Each node's shareholders (or its PIN) will be needed to unseal it after
  its restart; see unseal.md.
- Keep the old package at hand: every step below can be undone by
  installing it again and restarting.

## Order

1. **The collector.** Install, restart `vault_collect`. Its log line says
   `N entries` (and how many branches, from 0.0.3). The nodes keep
   shipping to it unchanged; nothing is unsealed. Check that the copy
   grows after the next write.
2. **The standby.** Install, restart, unseal it. Write once on the
   primary (any ordinary write), then `vaultctl status` on the primary
   says `standby=current`.
3. **The primary.** Install, restart, unseal it: the unseal asks the
   collector, the rollback witness, and must pass. A restarted primary
   shows its standby `behind` until its first write; write once, then
   `standby=current`.
4. **vaultctl and the agents,** in any order and in rounds.

Hosts don't notice the vault's steps: each agent serves its cached
secrets while the primary restarts (the drill sees no failed fetch), and
only writes pause, for the restart plus the time to unseal. An agent from
0.0.4 on also rides through its own restart: a fetch in that second
waits for it (up to 3 s) instead of failing. An older agent refuses a
fetch that arrives while it restarts, so upgrade those when few programs
are starting.

**Going back:** take the vault back in the reverse order (primary,
standby, collector), and leave hosts on the new agent, which serves an
older vault. Roll an agent back only if the agent itself is the problem.

## From 0.0.2 to 0.0.3: the collector

0.0.3's collector keeps more than one chain (N83). What you see during
the steps above:

| After step | Collector | Primary's `audit/ship-state` | Standby's |
| --- | --- | --- | --- |
| (before) | 0.0.2, one chain | (not written by 0.0.2) | (not written) |
| 1 | 0.0.3 opens the old copy as chain 0; `audit/witness` appears | (0.0.2: not written) | (0.0.2: not written) |
| 2 | the standby's own log becomes a branch, `audit/log.1` | (0.0.2: not written) | `current` |
| 3 | the primary goes on along chain 0 | `current` | `current` |

A node that isn't `current` for more than a few minutes is worth a look
(`openvault_collector_state` in root-metrics): `unreachable` is the
network or the collector; `diverged` or `ahead` on a primary means its
log and the collector's copy differ (standby.md).

**Rolling the collector back to 0.0.2** works at any point: it reads
chain 0 and ignores `audit/log.*` and `audit/witness`, which stay on disk
for when it is upgraded again. That is only safe while chain 0
(`audit/log`) is the primary's, as it is when the collector was upgraded
from 0.0.2. After a takeover under 0.0.3, the new primary ships along its
own branch (`audit/log.N`), which a 0.0.2 collector ignores: its witness
would then stay at the old primary's last root. Don't roll the collector
back after a takeover; if you must, follow the 0.0.2 takeover step in
standby.md first. A 0.0.3 primary then logs "the collector
keeps one chain only (0.0.2)" once and ships as 0.0.2 did. A 0.0.3
standby against a 0.0.2 collector shows `ahead`, as every standby did
under 0.0.2: harmless.

**Rolling a node back** follows the release notes for its version; the
collector needs nothing.
