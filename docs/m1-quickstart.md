# M1 quickstart: a single-node vault

This walks through what M1 can do today: a key ceremony, a
privilege-separated `vaultd`, quorum unseal, and `vaultctl`
put/get/list/delete over hybrid post-quantum TLS. It is for development and
review. The production key ceremony is in `docs/runbooks/` (coming with M9),
and YubiKey admin keys arrive in a later milestone.

## Build

```sh
cargo build --release -p openvault-vaultd -p openvault-vaultctl
```

The binaries are `target/release/vaultd` and `target/release/vaultctl`.

## 1. Each admin makes a key (on their own workstation)

```sh
vaultctl keygen alice      # writes alice.key (0600, keep private) and alice.spki
```

The admin sends `alice.spki` (a public key) to whoever runs the ceremony. In
M1 the private key is a P-256 software key; with YubiKeys it never leaves the
token and nothing else changes.

## 2. Key ceremony (on the vault host)

```sh
vaultd init -d /var/openvault -k 3 -n 5 -s vault.example.org,10.0.0.5 \
    -a alice=alice.spki -a bob=bob.spki -o ./admin-out
```

- `-k 3 -n 5`: any 3 of 5 shares unseal the vault.
- `-s`: the names and addresses clients use to reach the vault, which go
  into the TLS server certificate.
- `-a NAME=SPKI`: issues an admin client certificate per admin into `-o`,
  alongside `ca.crt` and `keeper.pub`, and lists them as the vault's admins. Give at least
  three: deleting, changing policy and changing admins need two different
  admins, and an admin can be removed only while two others remain.

`init` prints five `share N: <hex>` lines once. Give each to a different
holder, then clear the terminal. The data directory is mode 0700 and every
file in it is 0600. `mk.blob` and `keys.blob` (MK, the signing keys and the
CA key, sealed under the root key) are useless without 3 shares. `tls.key`
is stored unencrypted by design (DECISIONS F4). So is `unseal.key`, which
opens unseal shares sealed to the keeper (DECISIONS N26).

Each admin receives `ca.crt`, `keeper.pub` and their own `NAME.crt`.
vaultctl seals values and shares to the keys in `keeper.pub`, so the
vault's network-facing process never sees them; keep it next to `ca.crt`
or point `OPENVAULT_KEEPER` at it.

## 3. Run the vault

```sh
vaultd serve -d /var/openvault -l 0.0.0.0:7443 -L loghost.example:7444
```

`-L` ships the audit log to `vault-collect` on a log host
(vault-collect(8)), which is also a rollback witness: at unseal the vault
refuses if the collector has seen a newer database than it holds, or if
no witness can be reached. A single test node with no collector runs
with `-N` instead.

`serve` starts a parent and three children: store, keeper and frontend.
Every process disables core dumps and locks its memory, and refuses to run
if it cannot, so run it as root or raise the memlock limit. On OpenBSD each
child also pledges and unveils itself (see `crates/vaultd/src/privsep.rs`).
Elsewhere there is no sandbox yet, so vaultd refuses to serve. `-D` runs
anyway, with loud warnings, for development only. If any child dies, the
parent restarts all three and the vault comes back sealed. If the parent
dies, the children stop within a second.

Admin reads of secret values (`vaultctl get`) are off by default, as the
spec requires; start `serve` with `-g` to allow them.

## 4. Admin commands

Set the connection once:

```sh
export OPENVAULT_ADDR=vault.example.org:7443 OPENVAULT_NAME=vault.example.org \
       OPENVAULT_CA=ca.crt OPENVAULT_CERT=alice.crt OPENVAULT_KEY=alice.key
```

| Command | Effect |
| --- | --- |
| `vaultctl status` | `sealed` or `unsealed`, and the signed-root counter |
| `echo <hex> \| vaultctl unseal` | Submit one share; after k distinct shares the vault unseals |
| `printf %s "$VALUE" \| vaultctl put app/db/password` | Store a new version (value read from stdin, never argv) |
| `vaultctl get app/db/password [VERSION]` | Ask for a break-glass read (needs `serve -g`; two-person since M3). Once a second admin approves, `vaultctl get --op OPID app/db/password` prints it, for the admin who asked, once |
| `vaultctl list [PREFIX]` | Names and latest versions |
| `vaultctl delete app/db/password` | Ask to tombstone the name (two-person since M3); old versions stay readable by version |
| `vaultctl ops`, `vaultctl approve OPID` | List operations waiting for a second admin; approve one (a different admin) |
| `vaultctl admin list`, `admin add NAME SPKI`, `admin remove NAME` | The admin allowlist; add and remove are two-person (M3) |

While sealed, the vault answers only `status` and `unseal`. Errors print as
`vault error N`. The codes are in `crates/proto` (`3` not found, `4` sealed,
`2` denied).

## What M1 guarantees

- **Transport:** TLS 1.3 only, X25519MLKEM768 only. Classical-only and TLS
  1.2 clients fail the handshake (tested).
- **Admin authentication:** only certificates issued by the vault's own CA
  with an `urn:openvault:admin:<name>` identity are accepted.
- **Every write** follows the spec's write path: MK check, encryption with a
  fresh DEK wrapped twice under MK, append, fsync, read-back and decrypt
  check, then a new dual-signed (Ed25519 + ML-DSA-65) database root. A crash
  at any step leaves the vault at the previous or the new version, never
  in between (crash tests in `crates/vaultd/src/crashtest.rs`).
- **The keeper** (MK, signing keys) never opens a file or a socket. It
  reaches the store over a socketpair.

## Not yet

Agents, enrollment and policy (M2–M3), audit log (M4), replication and
backup (M5), client libraries (M6), HSM (M8). Linux seccomp and Landlock
follow OpenBSD's pledge/unveil.
