# The audit collector after a takeover: the problem and a proposal

**Decided 12-29 (Daniel):** the proposal below. The 0.0.2 procedure is in
docs/runbooks/standby.md, "The collector after a takeover", drilled by
`tools/takeover-collector`; it resets the collector's copy rather than
running a second instance, since the shipper keeps retrying and no vault
flag needs to change. For 0.0.3: a collector=current/diverged field in
status and root-metrics, then one chain per node at the collector.

## What happens today

- **Before:** the primary ships its audit log to the collector
  (`vault-collect`). The collector keeps an append-only copy and answers
  "latest root", which makes it the vault's rollback witness. It refuses
  any entry that doesn't chain onto what it holds.
- **The standby's log:** it starts as a copy of the primary's log, taken
  when the standby was seeded. While it is a standby it writes no audit
  entries of its own (N80).
- **After a takeover:** the new primary's log is that seed copy, then a
  `roots-elsewhere` entry, then its own new entries. The collector holds
  the old primary's longer chain. The two part at the seed point, so the
  new primary's shipper stops with "collector's chain differs from this
  log ... rolled back or replaced", and retrying never helps.

## What that costs

- **No off-host audit copy:** nothing the new primary writes after the
  takeover leaves the host. Losing that host would lose those entries.
- **A stale witness:** the collector's latest root stays at the old
  primary's last root. The new primary is ahead of it, so unseal still
  works. But a later rollback of the new primary, to any point after the
  takeover, would go unnoticed.
- **No signal but the log:** the only sign is the shipper's error line,
  repeated, in the vault's log. Nothing in `vaultctl status` shows it,
  and standby.md says nothing about it.

## Options

1. **Document a procedure** (docs only, available now). After a
   takeover, start a second collector instance in a new directory
   (`vault-collect -d /var/openvault-collect-2 -l 0.0.0.0:7445`), and
   restart the new primary with `-L` pointing at it. The new collector
   starts empty and receives the new primary's whole log, roots
   included, on the first connection. Keep the old collector's directory
   as the record of the old primary's history. *Cost:* one restart, and
   one unseal against a witness that has seen no root yet. It agrees to
   anything, so the operator checks the counter by hand first: `vaultctl
   status` on the new primary must be at or past the old collector's
   latest root.
2. **One chain per node at the collector** (collector and protocol
   change, medium). The collector must tell nodes apart. Today it
   checks only that a certificate is a logger's, and a seeded standby
   may hold the primary's logger key. So each node gets its own logger
   certificate (at `init -S` and at re-seeding), and the collector files
   each chain under it. It keeps one log per node and answers "latest
   root" with the newest root across all of them. The keeper
   already verifies that root's signature, so the collector still needs
   no keys. A takeover then needs no operator step: the new primary
   ships into its own slot from its first entry, and the witness keeps
   seeing the newest root. *Cost:* a collector format and protocol
   version. A 0.0.2 vault keeps working against a new collector in its
   slot; a new vault against an old collector falls back to today's
   behaviour.
3. **Replicate the audit log to the standby** (large). The new primary
   would continue the old chain, except for entries the old primary
   wrote but never sent, so a fork is still possible at the tail. That
   needs option 2's handling anyway, at much greater cost.
4. **Surface it** (small, goes with 1 or 2). `vaultctl status` shows
   `collector=diverged` (and `collector=current` or `behind N`), and
   root-metrics exports it for an alert.

## Proposal

- **For 0.0.2:** option 1 in standby.md and recovery.md, as the step
  after "Taking over". Docs only.
- **For 0.0.3:** option 4 at once, then option 2. Option 3 is not worth
  it.
- **Not affected:** nothing is lost from the old primary's history,
  which stays in the old collector's copy. Rollback protection before
  the takeover is unchanged.
