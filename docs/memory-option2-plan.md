# Option 2: old versions on disk, a plan (not built)

docs/memory-plan.md measured option 2 on a prototype (branch
`proto-option2`): the store at 500,000 versions goes from 209 MiB to
37 MiB, and its peak while starting from 289 MiB to 44 MiB. This page
says how it would be built, tested and shipped. Nothing here is built,
and nothing here should start without a decision (below).

## What changes

Today the store child holds every record (`Store::records`, a
`Vec<Record>`). After the change it holds:

- **For the latest record of each name:** the record itself, as now.
  Every ordinary `get` and every `list` stays a memory read.
- **For every older record:** where it is and what it must hash to, in
  a `Vec` indexed like `records` today: file (snapshot or log), offset
  (u64), length (u32) and its Merkle leaf hash (32 bytes). About 48
  bytes, against about 400 today.
- **A pending record:** held whole until its root commits, as now.

Reading an old record: `pread` at the offset, recompute the leaf hash,
compare in constant time, then decode. A mismatch is `Corrupt`, never a
wrong answer. There is no new file and no format change: the log
already has an offset for every entry (`log_offsets`), and the snapshot
is `count × (u32 length | record)`, so its offsets are known after one
pass at open.

A second check already exists. The keeper checks every record the store
returns against its own MAC-guarded ledger leaf (option 3's chunks), so
a store that lies or reads bad bytes is caught a second time, outside
the store's process.

## Every path that reads records today

| Path | Today | After |
|---|---|---|
| `get` latest, `list` | memory | memory (unchanged) |
| `get NAME VERSION` (old) | memory | `pread` + hash check (~3 µs warm, ~0.1 ms cold) |
| `record(i)`: keeper's ledger rebuild at unseal | memory, in order | a streaming walk of the snapshot and the log in order (no per-record seek) |
| `record(i)`: standby catch-up (service.rs 1057, 1333) | memory | the same walk, from the standby's position |
| `read_back(i)`: write path step 4 | fresh file handle | unchanged (already reads disk) |
| `read_back(i)` below `log_base` | reads the **whole snapshot** for one record | `pread` of that record (a fix in passing) |
| `compact()` | writes `&self.records` | streams: old records copied file to file, the latest from memory; then every offset is re-pointed at the new snapshot |
| `scrub()` | compares each disk record byte for byte with memory | old records: the disk record's leaf hash against the held hash; latest records: byte for byte as now; the Merkle root rebuilt from leaf hashes, so nothing extra is held |
| `discard_pending`, catch-up abandon | truncate `records` | truncate the location `Vec` the same way |
| backup bundle | reads files | unchanged |

## The one behaviour change

Today a damaged byte in an old record on disk is found at open or by
the next scrub (scheduled), and until then the record is served from
memory. After the change, a read of that version fails with `Corrupt`
at once. That is the same rule the write path already applies to new
records (`read_back`). The vault logs it, and the read becomes a scrub
failure: the vault stops serving, as a scrub failure does today, rather
than serving everything except the damaged versions. The other choice
is to fail only that read and keep serving. That is gentler on
availability, but it leaves a node running with known-bad storage. I
recommend the first, to match scrub. This is the decision that needs
Daniel.

A read error from the disk (EIO) is treated the same way. A failed
`fsync` already sets `failed`, and this adds failed reads.

## Order of work

1. **Location index:** a `Held` enum (whole record, or location) in
   place of `Record` in `Store::records`, filled at open from the walk
   option 1 added. Latest per name stays whole; when a new version
   commits, the previous one becomes a location. Unit tests: every
   version reads back after open, after a write, after a restart.
2. **Reads:** `get` and `record` return owned records (they do already
   across the IPC; inside the store, `&Record` becomes `Record`). The
   hash check, and `Corrupt` on mismatch. Tests: a byte flipped in an
   old record (snapshot and log) fails that read and only that read,
   and the scrub.
3. **Streaming walk** for the ledger rebuild and the catch-up, in
   place of `record(i)` in a loop. Tests: the existing ledger and
   replica tests, unchanged.
4. **Compaction:** stream into the new snapshot and re-point offsets;
   the old file handle is closed only after the rename. Crash points
   before and after the rename (crashtest.rs), as for the log today.
5. **Scrub** against hashes; the damage drill gains "a flipped byte in
   an old version".
6. **Measure again:** `memory_with_many_versions` at 500,000 (target
   under 50 MiB steady); the soak's store budget drops from 1,024 to
   128 B per write, so growth past the index is caught.

## Testing before it ships

- Unit tests for each step above, plus the store fuzz target
  (`store_open`) extended to read every version after open.
- Drills: crash (600 rounds), damage, restore, upgrade (0.0.3 data
  opened by the new build and back), mixed-version standby (no format
  change, so either side can be either version), soak 6 h.
- OpenBSD: the store child's pledge already allows `rpath` on its
  directory; checked by running the drills under the sandbox.

## Cost and when

About a day and a half of my time, with tests and drills; review
mostly in steps 2 and 4. No format change, so it can ship in any point
release, and a node can go back to the older build.

**Recommendation: not yet.** Options 1, 3 and 5 already took a node at
500,000 versions from 747 MiB at worst to 288 MiB, and the fleet is
decades from that count at today's rate. Option 5's warning says when
a node nears its data limit. Build option 2 when either:

- a node's version count heads past 1 million (`openvault_root_tree_size`),
  or
- the store's memory warning fires on a sized VM,

or sooner if Daniel wants the smaller footprint for its own sake. The
prototype branch stays as the reference for the measurement.

## Decision needed

1. Build it now, or wait for the trigger above? I recommend waiting.
2. When built: should a damaged old version stop the vault, as a scrub
   failure does? I recommend yes. Or should only that read fail?
