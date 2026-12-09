# M1 plan: single-node vaultd

Deliverable (spec § Milestones): vaultd single node, software keeper, quorum
unseal, `vaultctl put/get/list`. Acceptance: store and fetch over hybrid PQ
TLS; non-hybrid handshake refused; crash tests pass; OpenBSD pledge/unveil in
place.

## Build order

1. **Storage format** (`vaultd::store`): append-only log, snapshot, Merkle
   state, signed-root file, crash recovery. Testable alone.
2. **Keeper** (`vaultd::keeper`): key ceremony (generate RK, MK, signing
   keys, CA and TLS keys; split RK), MK blob on disk, quorum unseal, the
   write path's crypto steps, root signing.
3. **Service core** (`vaultd::service`): sealed/unsealed state machine and
   request handling, wired in-process first so the write path and crash
   tests run without process separation.
4. **Transport**: rustls frontend (TLS 1.3, X25519MLKEM768 only, mutual
   auth) and `vaultctl`.
5. **Privilege separation**: parent re-execs itself per child role
   (frontend, keeper, store, logger; policy and attest arrive in M3) and
   connects them with framed socketpairs (`proto::imsg`).
6. **Sandbox** (`crates/sandbox`): pledge/unveil on OpenBSD; seccomp and
   Landlock on Linux; `mlockall`, `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`.
7. **Crash tests**: kill -9 at every write-path step, restart, verify.

## Storage format (on disk, data dir)

```
data/
  log            append-only record log (current segment)
  snapshot       compacted checkpoint: all records up to N + Merkle frontier
  root           latest signed database root (atomic replace)
  mk.blob        MK sealed under RK (keeper writes via store at ceremony)
  keys.blob      signing/CA/TLS seeds sealed under RK
```

- **Record** (spec field list): `format_version u16 | name (u8 len) |
  version u64 | policy_hash [32] | created_at u64 (unix s) | kind u8
  (1 = value, 2 = tombstone) | wrapped_dek (u16 len) | nonce [24] |
  ciphertext (u32 len) | record_mac [32]`.
- **`record_mac`** is SHA-512/256 over a domain label and every preceding
  field. It is a corruption check the store can run while the vault is
  sealed; authenticity comes from the Merkle root, which only the keeper can
  sign. (The spec calls it a MAC; an unkeyed hash is what lets the sealed
  store scrub. Recorded in DECISIONS.)
- **Log entry**: `u32be length | record bytes`. The file starts with a
  magic and format version.
- **Merkle tree**: RFC 6962 over records in append order; leaf =
  `leaf_hash(record bytes)`. The store keeps the compact frontier (one hash
  per level), so appends are O(log n).
- **Signed root**: `format | tree_size u64 | merkle_root [32] | counter u64 |
  timestamp u64 | Ed25519 sig | ML-DSA-65 sig`, label `"db-root"`.
  `tree_size` is added to the spec's field list so recovery knows which log
  records are committed.

## Write path (spec § Integrity, mapped to code)

1. keeper: check MK KCV.
2. keeper: `crypto::record::seal` (fresh DEK, double wrap compared).
3. store: append record, `fsync`.
4. store: read record back from disk; keeper: `verify_readback`.
5. (standby verify: M6)
6. keeper: sign new root (counter + 1, new tree size); store: write `root`
   via temp file, `fsync`, rename, directory `fsync`.
7. Reply success to vaultctl; wipe plaintext.

## Recovery rules

- Log records beyond the signed root's `tree_size` are uncommitted: a crash
  happened between steps 3 and 6. They are truncated, and the write was
  never acknowledged.
- A torn final entry (short length, bad `record_mac`) beyond `tree_size` is
  truncated the same way.
- Anything wrong at or below `tree_size` (missing record, bad MAC, Merkle
  root mismatch, bad signature) is fatal: refuse to serve and log it.

## Seams for later milestones

- Admin identity: spec wants a YubiKey (PIV). M1 authenticates admins with a
  client certificate from the vault CA whose key sits behind an
  `AdminKey` trait; the YubiKey PIV backend plugs in behind it.
- Policy: M1 allows admins only; client `FETCH` arrives with the agent (M2)
  and policy (M3).
