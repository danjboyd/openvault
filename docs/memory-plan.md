# Memory with many versions: measured, and a proposal

Every version of every secret is kept forever (the log is append-only
and signed), and vaultd keeps all of them in memory. This page measures
what that costs and proposes how to limit it. Nothing here changes the
storage format.

## Measured (12-28, rc-0.0.2)

The store's own test `memory_with_many_versions` (store/tests.rs, run
by hand) fills a store with 1,000 secrets of 64-byte values, one signed
root per write as in production. It then opens the store in a fresh
process, as vaultd's store child does at start, and rebuilds the
keeper's ledger from it. The 6-hour soak gave the keeper's real cost per
version (about 240 B: one MAC-guarded leaf hash per version).

| versions | log on disk | store, steady | store, peak at open | keeper (soak rate) | open + ledger rebuild |
|---|---|---|---|---|---|
| 10,000 | 2.7 MiB | 6 MiB | 16 MiB | 2 MiB | 0.1 s |
| 100,000 | 26 MiB | 62 MiB | 112 MiB | 23 MiB | 1.4 s |
| 500,000 | 133 MiB | 308 MiB | 537 MiB | 115 MiB | 7.4 s |

- **Per version:** about 650 B in the store and 240 B in the keeper,
  primary and standby alike. A larger secret adds its own size.
- **Peak at open:** about the steady size plus the whole log, because
  the store reads the log into one buffer before parsing it.
- **Backups:** a bundle carries every version too, at about the log's
  size: about 130 MiB nightly at 500,000.
- **How soon:** at today's fleet rate (tens of secrets, put on rotation),
  500,000 versions is decades away. One secret rotated every 5 minutes
  adds about 105,000 versions a year by itself. So the limit matters
  only for heavy rotation.

## Option 1 done (12-29, rc-0.0.3)

The store now reads its log one entry at a time, at open and in scrub,
and moves records instead of copying them. On the same 500,000-version
store, one process, store and ledger together:

| | before | after |
|---|---|---|
| store, steady | 308 MiB (646 B/version) | 208 MiB (438 B/version) |
| peak at open, store and ledger | 538 MiB | 336 MiB |
| peak during a scrub | 747 MiB | 336 MiB (nothing added) |
| open + ledger rebuild | 7.9 s | 7.5 s |
| scrub | 2.0 s | 1.1 s |

The ledger measures 255 B/version here (122 MiB), as the soak said.

## Option 3 done (12-29, rc-0.0.3)

The keeper keeps each secret's leaf hashes in chunks of 64 versions,
one MAC per chunk. Same store:

| | before | after |
|---|---|---|
| keeper's ledger | 122 MiB (255 B/version) | 17 MiB (36 B/version) |
| peak at open, store and ledger | 336 MiB | 288 MiB |
| ledger rebuild | 6.0 s | 6.7 s (each append re-MACs its chunk) |

Since 12-28, a node at 500,000 versions has gone from 747 MiB at its
worst moment (a scrub) to 288 MiB.

## Option 5 done (12-29, rc-0.0.3)

No protocol change: a 0.0.2 vaultctl would refuse a status reply with
new fields.

- **At start:** the store logs `vaultd[store]: N versions held, about M
  MiB`. Past 70% of the process's data limit (the login class's datasize
  on OpenBSD, `LimitDATA` under systemd), the line is a `WARNING` that
  says to raise the limit.
- **Metrics:** `openvault-root-metrics` exports
  `openvault_process_resident_bytes{role=...}` for each vaultd child,
  beside `openvault_root_tree_size` (the version count), so an alert can
  watch both.
- **Status:** `vaultctl status`'s `counter` already tracks the version
  count closely: one root per write.
Scrub runs on a schedule on a live vault, so its old peak (log plus a
second copy of every record) was the real ceiling, not the open.

## Options

1. **Read the log in pieces at open** (no format change, small). The
   peak drops by the log's size, to about the steady size. Open still
   checks every record and the Merkle tree against the signed root.
2. **Keep values on disk, only the index in memory** (no format change,
   medium). The store already keeps every record's offset in the log.
   Old versions' ciphertext would be read back on demand, with the same
   checks as `read_back`. That brings the store to an estimated
   150 B/version. *Cost:* a read of an old version touches the disk (the
   page cache makes it cheap), and damage in an old record is found when
   it is read, not only at open. Open still verifies everything once.
   The latest version of each secret stays in memory.
3. **Pack the keeper's leaves** (no format change, small to medium).
   Today each version has its own MAC-guarded entry in a map. Packing
   the leaf hashes per secret, under one MAC, gives an estimated
   40 B/version. Memory-corruption checks stay, at secret rather than
   version granularity.
4. **Prune old versions** (*format change*, large). Keep the last K
   versions of each secret, plus a signed record of what was dropped.
   This is the only option that bounds disk and backups too. It needs a
   new snapshot form that keeps pruned leaves as hashes only, so the
   Merkle tree and the collector still agree. It also changes what
   "every version is kept" promises to auditors. Not before a decision.
5. **Watch it** (docs and status, small). Show the version count and
   the store's memory in `vaultctl status`. Warn in the log past a
   threshold, for example 70% of the process's data limit. Size the
   VMs: about 1 KiB per version per node, plus the peak at open.

## Proposal

- **For 0.0.2:** no code change. The sizing line goes in the install
  runbook.
- **For 0.0.3:** options 5, 1 and 3, all small and without format
  changes. All three are done (above).
- **Later:** option 2 only if the measured count heads past 1 million.
  Option 4 only if disk or backup size becomes the problem, and only
  after deciding what auditors are promised.
