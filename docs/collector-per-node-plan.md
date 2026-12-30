# Plan: the collector keeps more than one chain (0.0.3)

Status: Daniel chose B (branches) on 12-29 (ask 14495); built on
rc-0.0.3 (DECISIONS N83). What changed from this plan while building:

- **A branch is a full copy.** Each chain is an ordinary log file holding
  the shared prefix too, so `vaultctl audit check` reads any chain as it
  is and a branch needs no parent pointer. It costs the prefix again per
  branch, at most 8 chains.
- **Branching is its own request** (`C_BRANCH`), apart from
  `C_APPEND_AT`: an append that finds its chain moved on is refused, and
  the shipper locates again; it never makes a branch by accident.
- **The standby branches from the start.** Its log holds replication
  entries of its own, so it parts from the primary's at the seed point
  and the collector keeps it as a branch as soon as it ships. After a
  takeover the new primary just goes on shipping there; no `branched`
  state was needed.
- **A 0.0.2 collector** drops a connection on `C_VERSION`; the shipper
  then uses the old requests until the connection fails. Follows docs/collector-after-takeover.md
(option 2, chosen by Daniel on 12-29). Goal: after a standby takeover the
new primary ships to the collector with no operator step, and the
collector stays a rollback witness for both histories.

## What has to hold

- **No step at takeover.** The new primary's log (the seed copy, then a
  `roots-elsewhere` entry, then its own entries) is accepted as is.
- **The witness never loses a root.** "Latest root" stays the newest root
  the collector has ever stored, across everything it holds. A node rolled
  back to any earlier point still finds a newer root and refuses to unseal.
- **No keys at the collector.** It still checks no signatures; the keeper
  verifies the root it gets back, as today.
- **Old and new mix.** A 0.0.2 vault keeps working against a 0.0.3
  collector, and a 0.0.3 vault against a 0.0.2 collector behaves as today
  (diverged after a takeover, now visible in `ship-state`, N82).

## Two ways to tell the chains apart

**A. One slot per logger certificate** (the design note's option 2).
`init -S` issues the standby its own logger certificate; the collector
files entries by certificate. Same three protocol ops; only the
collector's layout changes.
*Against:* today a standby is seeded by copying the primary's directory,
logger key included, so both nodes would present the same certificate
until re-issued. Re-issuing needs the CA, which only an unsealed keeper
holds: a new admin operation, and a step for every existing deployment,
the live one included. A standby that ships with `-L` would also fill its
slot with a copy of the shared prefix: harmless, but double the storage.

**B. One branch per fork** (no new certificates). The collector keeps a
tree: a log may continue any stored chain from any point where it agrees,
and a log that agrees up to entry N and then differs starts a branch at N.
The witness answers the newest root across all branches.
*For:* nothing changes at `init`, at seeding or on the live vaults; a
takeover just becomes a branch. A rolled-back node that ships from an old
point makes a branch too, but cannot hide the newer root on the other
branch, so rollback detection is unchanged.
*Against:* more protocol: the shipper has to find where its log meets the
collector's, which takes a few round trips; and anyone with a logger key
could make branches, so they need a cap.

**Recommendation: B.** It removes the operator step without touching
certificates or the live deployment, and the witness rule ("newest root
across everything stored") is simple to check. Because this changes the
mechanism Daniel approved, I asked him first: he chose B.

## B in detail

- **Layout.** `DIR/audit/log` stays the first chain, unchanged, so a
  0.0.2 collector's directory is a valid 0.0.3 one. Each branch is
  `DIR/audit/branch-K` (K = 1, 2, …), a file in the same format whose
  first line records the parent chain and the fork point: entry N and the
  hash of entry N-1. `vaultctl audit check` reads each branch together
  with its parent's prefix.
- **Protocol.** A version op first: `C_VERSION` → 2 (a 0.0.2 collector
  answers "unknown op", and the shipper falls back to today's three ops).
  Then:
  - `C_LOCATE seq hash` → which chains hold entry `seq` with that hash,
    and each one's length. The shipper bisects over its own log (about
    log2(n) asks, around 20 for a million entries) to find the longest
    chain that agrees with it, and where they part.
  - `C_APPEND_AT chain seq count stored…` → appends to `chain` if `seq`
    is its end; if `seq` is earlier and the entry at `seq` differs, starts
    a branch there (refused past the cap, say 8 branches).
  - `C_LATEST_ROOT` → the newest root across all chains, by counter.
- **Shipper.** Locate, then append from the meeting point. "Ahead" (the
  collector is past us on our own chain) stays a state, now only on a
  standby or a rolled-back node; "diverged" becomes "branched" and is
  normal right after a takeover. `ship-state` (N82) gains `branched`.
- **Witness.** Unchanged for the keeper: it asks for the latest root and
  verifies the signature. A collector with two histories answers with the
  root from whichever one is newer.

## Migration

- **Live collector.** Install 0.0.3 over 0.0.2: the existing
  `audit/log` is chain 0 as it is. Nothing to convert.
- **After a takeover under 0.0.2's procedure.** The moved-aside copy can
  be kept outside, as the runbook says, or imported as a branch with a
  one-off `vault-collect import` (later; not needed for correctness).
- **Runbooks.** standby.md's "The collector after a takeover" becomes
  "nothing to do; `ship-state` says `branched`, then `current`".

## Tests and drills

- Unit tests for locate, append-at, branch creation, the branch cap, the
  newest root across branches, and `audit check` on a branch.
- A fuzz target on the collector's request handling with several chains.
- `tools/takeover-collector`: the takeover without the reset step; then a
  second takeover back to the old primary (a branch of a branch); then a
  rolled-back node shipping from an old point is still refused at unseal.
- Mixed versions: a 0.0.2 vault against a 0.0.3 collector, and a 0.0.3
  vault against a 0.0.2 collector.

## Size

About three days with tests and drills: two for the collector and
protocol, one for the shipper, drills and docs.
