# M6 plan: replication, rollback protection, backups, scrub, audit

Spec acceptance for M6: **a standby takeover drill; a rollback refused;
a backup restore that verifies.**

Spec sources: § Integrity, replication and backup (write path, detection,
rollback protection, replication, backups, audit log), § vaultd server
(the logger process; children restart every 24 hours), § vaultctl
(`status`, `audit tail / verify`, `backup now / verify`,
`restore --allow-rollback`), open decisions 13 (manual failover) and 15
(off-box audit and backup target).

A draft, written while M5 waits for its Windows host. Nothing here is
built yet.

## What already exists

- The write path's steps 1–4 and 6–7 on one node (M1): the key check
  value, the double DEK wrap, append and `fsync`, read-back and
  constant-time compare, then a new signed root (Ed25519 + ML-DSA-65)
  with counter + 1. Crash tests abort at every step.
- The store: an append-only record log, an RFC 6962 Merkle frontier
  (SHA-512/256), compacted snapshots, record MACs.
- The keeper's ledger (N-notes from M1): the keeper keeps its own
  frontier and counter, so a compromised store can't get a reordered,
  truncated or replayed history signed.
- An audit signing key, generated with the root key at the ceremony and
  sealed with it (`keys.blob`), and never used yet.
- Two-person operations (M3): pending op, a second admin approves within
  24 hours.
- No logger process, no standby, no backups, no scrub.

## Decisions to record before code

Each follows the spec's recommendation, behind a seam (DECISIONS.md):

Recorded as N44-N47.

1. **Failover is manual** (open decision 13): `vaultctl promote` on the
   standby. I'd make `promote` a two-person operation even though the
   spec's table doesn't list it, because a wrong promotion is a split
   brain; the spec's "after confirming the primary is down" is exactly
   the judgment a second admin should share.
2. **Off-box targets** (open decision 15): backups to object storage with
   a retention rule (ciphertext only); the live audit stream to a local
   log host. The seam: vaultd writes **bundles to a spool directory**
   and a separate, unprivileged shipper sends them. vaultd's own
   processes never get outbound internet, and the storage provider's API
   client stays out of the vault.
3. **The off-box collector is also a rollback witness.** The audit
   stream carries every signed root, so the collector knows the highest
   counter it has seen. A small `vault-collect` (ours) stores entries and
   roots append-only and answers "highest root you've seen". It holds no
   keys: vaultd verifies the root's signatures itself.
4. **TPM NV counter on Linux servers** (spec): through `platform-tpm`
   (`tss-esapi`), an NV index of type counter, bumped with every root.
   OpenBSD has no TPM stack, so there the witnesses are the standby and
   the collector.

## Pieces, in build order

### 0. Audit log (the logger process)

- A seventh child, `logger`: appends hash-chained entries to its log
  directory (unveiled alone; `pledge("stdio wpath cpath")` here, plus
  `inet` only if it ships directly, which decision 2 avoids).
- Entry: `seq, prev_hash, time, request_id, who, op, name, version,
  decision`, never values; signed by the keeper's audit key (the keeper
  signs a digest; the logger never holds the key).
- Every signed root is also an entry, so the chain and the roots
  interlock.
- `vaultctl audit tail [n]` and `audit verify` (chain, signatures, roots
  in order).
- Tests: chain breaks, a dropped, reordered or edited entry, a forged
  signature; crash at every logger step.
- **Progress (2026-12-10):** the entry format, hash chain and `verify`
  (`crates/vaultd/src/audit.rs`), and the logger's file with torn-tail
  recovery (`audit/file.rs`), 11 tests. While sealed the keeper has no
  audit key, so entries then (unseal attempts) are written unsigned; the
  next signed entry covers them through the chain, and `verify` reports
  unsigned entries after the last signature as "unanchored".
- **Progress (later the same day):** the `logger` child runs in the set
  (descriptor 5 of the keeper; unveiled to `audit/` only; the log 0600 in
  a 0700 directory). The keeper logs every request, and every root a
  request produced, before releasing the reply (`audit/recorder.rs`); a
  logger failure withholds the reply and restarts the set sealed. The M2
  smoke test checks that the log fills.
- `vaultctl audit tail [N]` and `audit verify` work end to end (the smoke
  test runs both). Verify runs in the keeper with its public keys, and
  also fails if the store's root is newer than the log's last root. The
  log starts at the first `serve`, so roots signed by `vaultd init`
  (counters 1–2) are not in it; the log's first root is checked against
  nothing before it. The offline verifier is done: `audit::verify_file`
  and `vaultctl audit check LOG`, with `audit.pub` written at init and
  copied by `init -o` (the collector, piece 1, uses the same check).
  Tested at every truncation point and against a changed byte (unit
  tests, and the M2 smoke). Crash tests are done: a write that fails, a
  logger that dies before writing, and one that dies after its fsync but
  before answering all withhold the reply and stop the keeper; a
  restarted logger carries the chain on and the log verifies
  (`ipc::tests::keeper_withholds_replies_the_logger_did_not_confirm`;
  checked against a mutant that replies first). A write torn mid-entry is
  cut at reopen (`audit::file` tests). Piece 0 is done.

Crash tests (2026-12-10): the logger killed with a torn write, before
its `fsync` and after it; each time the log reopens with its chain
intact (a torn tail cut), and the next entry chains on.

### 1. Shipping and the collector

- The logger ships the stream itself (spec process table; N45): a
  shipping thread connects to `vault-collect` over TLS (the vault's
  hybrid PQ configuration, mutual auth, certificates from the internal
  CA), asks for the collector's head, and sends entries from the log
  file from there on. The file is the buffer: an outage loses nothing,
  and there is no spool.
- `vault-collect`: append-only store (the same `AuditFile`); refuses an
  entry that doesn't chain; answers `LATEST_ROOT` with the newest root
  entry. Holds no keys (N46).
- Backups are bundles for a separate uploader (piece 5).
- Status (2026-12-10): built. `vaultd init -o OUT -C NAME` issues the
  collector's certificate; init always issues the logger's
  (`urn:openvault:logger`). `vaultd serve -L HOST:PORT` ships;
  `vault-collect -d DIR -l ADDR:PORT` (vault-collect(8)) admits the
  logger's certificate only and confines itself to `DIR/audit` and
  `inet`. Tested: catch-up, follow, resume, both divergences (unit), and
  in the M2 smoke a sandboxed collector on loopback whose copy equals
  the vault's log and passes `audit check`. Not yet run on OpenBSD.
  Found on the way: the Linux filter has no `ioctl`, so the shipper uses
  a blocking `connect` (not `connect_timeout`, which sets FIONBIO).

### 2. Rollback protection

- At unseal, before serving, the keeper collects witnesses: the
  standby's latest root, the collector's latest root (through the
  frontend, verified by the keeper), and on Linux the TPM NV counter.
- Refuse to serve (stay sealed, say why in `status`) if the local root's
  counter is below any witness. An unreachable witness is reported. When
  **all** are unreachable: refuse, unless two admins approve a one-time
  `unseal --without-witnesses`, logged (Dan, ask 11735; DECISIONS N40).
- `vaultctl restore --allow-rollback BUNDLE`: two-person; installs an
  older database, bumps the counter past every witness (a rollback is
  then a new, higher root), logs both counters.
- Drill: copy the data directory, write more, restore the copy, start:
  refused.
- Status (2026-12-10): the collector witness is built (`witness`
  module; the keeper asks through the logger, `L_WITNESS`). Checked
  before any key blob opens; error codes 10 (rolled back) and 11 (no
  witness). `-N` for no witness at all (N49). The drill is
  `tools/m6-rollback/run.sh`: restored copy refused (10), collector down
  refused (11), collector back unseals, then two admins approve an
  unseal with the collector down. Done since: the two-admin
  `unseal --without-witnesses` (N56) and `restore --allow-rollback`
  (N55). Still to do: the TPM NV counter (N47; M8, with the HSM work).

### 3. Replication and the standby

- `vaultd standby`: the same binary and process layout, a standby role.
  It accepts replication while sealed (records and roots are
  ciphertext).
- Write path step 5: after the primary's read-back, the record goes to
  the standby, which appends, `fsync`s, recomputes the Merkle root and
  confirms the root and size; only then does the keeper sign. Synchronous:
  no standby, no write (fail closed). `status` shows the standby's lag
  and state.
- The signed root goes to the standby after signing; the standby
  refuses a root whose counter isn't exactly one more than its last.
- Transport: the vault protocol framing over mutual TLS, a node
  certificate for each side from the internal CA.
- `vaultctl promote` (two-person, decision 1): the standby becomes
  primary, needs a quorum unseal (no HSM in v1), and the old primary must
  be fenced by the operator (runbook).
- Crash tests extend to the standby: abort the primary or the standby at
  each new step; a write is confirmed only if both have it.
- Drill: kill the primary mid-load, promote, unseal, fetch every secret,
  write, and check `audit verify` across the takeover.

#### Design (2026-12-10)

Setup. `vaultd init ... -S NAME[,NAME]` also issues the standby's
server certificate and a node client certificate for the primary
(`urn:openvault:node`), into `-o`. The operator copies the initialised
data directory to the standby host once (it holds only ciphertext and
public keys), plus the standby certificate.

Processes. The keeper has no network, so the primary gets one more
child, `replica` (`pledge("stdio inet")`, keeper channel 6), which holds
the TLS connection to the standby and nothing else. `vaultd serve -R
HOST:PORT` names the standby. A standby is `vaultd serve --standby`: the
same processes; its frontend admits the primary's node certificate for
the replication messages only, and its keeper applies them to its store
whether sealed or not (they need only `root.pub`).

Messages (new `VaultMsg` types, vault framing over TLS):
- `REPL_HELLO` → the standby's tree size and root (a witness answer, and
  where catch-up starts).
- `REPL_APPEND{index, record}` → the standby appends and `fsync`s, and
  answers its tree state; the primary's keeper compares it with its own
  before signing (spec step 5).
- `REPL_ROOT{signed root}` → the standby verifies it against `root.pub`,
  checks the counter is exactly one more, and commits it.
- `REPL_CATCHUP{records…, latest root}` → after an outage: the records
  the standby lacks and the primary's current root, committed together
  (the counter may jump; it never goes back). The primary keeps no
  historical roots, so this is the only way to bring a standby current.

Write path. `Vault::commit` gains a `Replica` seam (a no-op without
`-R`): after read-back and the tree check, `REPL_APPEND` must return the
same size and Merkle root, else no root is signed and the write fails
(fail closed: no standby, no write); after the root is committed
locally, `REPL_ROOT`. A crash between the two leaves the standby with a
pending record, which its store discards at restart, exactly as the
primary's does; the next `REPL_HELLO` shows where to resume.

Unseal. The primary does `REPL_HELLO`, then catch-up if behind, before
serving; the standby's root is also a rollback witness (refuse if
ahead).

Promote (N44). `vaultctl promote` on an unsealed standby, two-person:
the role file flips to primary and replication messages are refused
from then on. Fencing the old primary is the operator's (runbook).

Steps: (a) store batch catch-up and the standby's apply path, unit
tested; (b) the `Replica` seam in `Vault::commit` with a channel client,
crash-tested; (c) the processes, certificates and flags; (d) promote;
(e) the drill.

Status (2026-12-10, overnight):
- (a) done: `replica::apply` on a standby (sealed or not), from
  `Principal::Node` only; catch-up as a stream; a record the primary
  never signed is dropped when it writes that index again
  (`Store::discard_pending`). A standby serves only status and unseal.
- (b) done: `replica::Link` and `Vault::set_link`. Hello and catch-up
  before a write when the standby isn't known current; the record before
  signing; the root after. No standby, no write: the primary undoes its
  own append and refuses (UNAVAILABLE) without halting. A standby ahead
  is a rollback (refused); same counter, other root is divergence (never
  written over). Crash tests run with a standby at every step.
- (c) done: `init -S`, `serve -R` (the `replica` child, `stdio inet`,
  keeper channel 6), `serve --standby`; the frontend maps the node
  certificate to `Principal::Node`. The parent resolves `-L` and `-R`
  before it confines itself (glibc's resolver opens netlink and Unix
  sockets, which the children's filters refuse). Drill:
  `tools/m6-replicate/run.sh` (writes, standby down, catch-up, the
  standby refuses secrets, the same root byte for byte).
- (d) done (N51): `vaultctl promote` on an unsealed standby, two
  different admins within 15 minutes, each signing their own request;
  the `promoted` marker keeps it primary across restarts, and it refuses
  replication from then on (the old primary can no longer write).
- (e) done: the drill kills the primary in the middle of writes (70 of
  70 confirmed writes on the standby), promotes with two admins, writes,
  `audit verify`s, and shows the old primary can't write.
- Independent review (2026-12-10): fixed per N52. A vote for promote
  (or any signed request) replayed after a keeper restart, and the
  CatchupBegin root checked only after discarding: fixed per N67. Left
  for M9: an unsealed standby
  rebuilds its ledger on each replicated root (O(n) per write); an
  overall deadline per replication call (each read is bounded, not the
  whole call).
- Left for later: the standby's own audit log records replicated
  records, not the primary's roots (each vault's log is its own);
  `status` doesn't show the standby's lag yet; `-R` takes one standby.

### 4. Scrub and restarts

- Every 24 hours: the store re-reads every record and checks its MAC and
  the Merkle root against the signed root; when unsealed, the keeper
  checks every inner AEAD tag. Any failure stops the vault (no repair in
  memory) and is logged; `status` shows the last scrub and its result.
- Children restart every 24 hours to re-read state from disk (staggered
  so the keeper restart, which reseals, is a planned event: the spec's
  unseal mode decides how disruptive that is; with quorum-only until M8
  it means a daily unseal, which I'd flag to you before turning it on).
- In-memory MACs on long-lived structures (policy, enrollments, Merkle
  frontier), checked on use: a flipped bit stops the process.

Status (2026-12-11): the scrub is done (N53): store and keeper parts,
daily, halting on any mismatch, `status` shows the last pass. The
in-memory MACs are done (N57): the keeper's ledger tree, each name's
head and each leaf, and the policy process's policy text. The daily
child restarts move to M8 (Dan, ask 11876): any restart reseals the
whole set until `hsm-pin` unseal.

### 5. Backups

- Nightly: snapshot plus signed root, already encrypted, written as a
  bundle to the spool; the shipper uploads it to the object store with a
  retention rule (write-once, 90 days by default).
- `vaultctl backup now` and `backup verify`: restore the newest bundle
  into a scratch directory and check every MAC and the root; weekly.
- Restore uses piece 2's `restore --allow-rollback`.
- Drill: back up, destroy the data directory, restore, unseal with real
  shares, verify.

Status (2026-12-11): bundles, `backup now`, `backup verify`, daily and
weekly runs done (N54); the replication drill backs up and verifies.
Restore on the same vault done (N55): `restore --allow-rollback`,
two-person, a newer root; the rollback drill restores, restarts and
unseals past its witness. Not done: restoring onto other hardware
(bringing the unseal and TLS keys, which bundles leave out), shipping
off-box (needs a bucket).

### 6. Docs and runbooks

- vaultd(8), vaultctl(8) and vault-collect(8) updates; runbooks for
  takeover, restore, a failed scrub and a refused unseal.

## For M9 hardening (found in M6)

- The logger's `inet` promise is broad (any connect, listen): narrow it
  with Landlock network rules for the collector's port (N50).
- Windows: split the agent into a small unrestricted TPM broker and a
  write-restricted network/pipe process, to meet the spec's "restricted
  service token" (N48).

## What M6 needs that I don't have yet

- Your go before daily keeper restarts reseal the vault (piece 4).
- For the drills: two hosts or two loopback instances (tests use
  loopback; the real drill wants two machines), and an object-storage
  bucket with a retention rule for the backup target (spend: yours to
  approve when we get there).

## Not in M6

- Automatic failover (decision 13: manual in v1).
- HSM-backed unseal (M8).
- macOS agent (M7).
