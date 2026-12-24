# Hybrid admin signatures (design and prototype; not adopted)

## The gap

The vault's own keys are post-quantum: the database root, the audit log and policy carry an Ed25519 signature and
an ML-DSA-65 signature, and both must verify. The admins' approvals are not. Every two-person operation (policy
push, delete, break-glass, enrollment approval, promote) is authorised by one P-256 signature
(`crates/vaultd/src/adminsig.rs`, N13). The admin's certificate is issued by the vault's CA, which also signs with
P-256.

An attacker who can break P-256 could therefore:
- forge an admin certificate, by forging the CA's signature;
- or recover an admin's private key from their public key;
- then sign whatever a second admin is needed for.

Two such forgeries make a full two-person approval. Everything else in the vault would still hold. This one link
would not.

The other plan for admin keys, a YubiKey (N27), protects the key against theft. It doesn't help here: PIV keys are
P-256 too.

## Design

An admin signature has two halves, and the vault accepts it only if both verify.

| Half | Key | Where it lives | What it signs |
|---|---|---|---|
| Classical | P-256, as today | the YubiKey's PIV slot 9c (N27); a software file until then | `adminsig` label and message, unchanged |
| Post-quantum | a dual key: Ed25519 and ML-DSA-65 (`crypto::sign::DualSigningKey`, as the root uses) | software, on the admin's machine, encrypted under a passphrase | label `admin-pq/<label>`; message: the classical certificate's key ID, then the message |

- **Where the post-quantum public key is bound.** In the admins record (`sys/admins`, N24), next to the admin's
  name. That record is signed by the vault's dual root key. The key is not in the X.509 certificate, because a P-256
  CA signature over it would be the very thing a quantum attacker forges.
- **Binding the halves.** The post-quantum half signs the classical certificate's key ID. So a post-quantum
  signature can't be paired with another certificate, and a forged certificate gains nothing without the
  post-quantum key bound to that name.
- **Why each half is needed.** A quantum attacker can make the P-256 half but not the ML-DSA half. Someone who
  steals the laptop's file has the post-quantum key, but not the P-256 key, which never leaves the YubiKey. The admin
  keeps today's property, that the key that matters is in hardware, and gains a post-quantum one.
- **Size.** A signature grows from about 72 bytes to about 3.4 KB, plus about 2 KB of public key per admin in the
  record. That's negligible for admin operations, which happen a few times a day.

## Protocol sketch

- `AdminAuth` gains `pq_signature: Vec<u8>`, at the end of the message. Empty means classical only.
- The admins record gains an optional `pq_public: DualPublicKey` per admin.
- `vaultctl keygen` also writes `NAME.pq.key`, encrypted under a passphrase, and `NAME.pq.pub`.
  `vaultctl admin add NAME SPKI PQPUB` is a two-person operation, as now.
- The keeper verifies with `hybrid_admin::verify` (the prototype). The post-quantum key comes only from the
  root-signed admins record, never from the request.
- **Roll-out, in three steps:**
  1. Vaults accept both forms. vaultctl sends the hybrid form when it has a post-quantum key.
  2. Each admin registers a post-quantum key (two-person).
  3. A two-person "require hybrid" switch: from then on, a classical-only signature is refused. The keeper refuses
     to turn it on while any admin lacks a post-quantum key, so nobody is locked out.
- **Recovery.** A lost post-quantum file is replaced like a lost admin key today (the ceremony's spare-key
  procedure). The P-256 half alone never suffices once the switch is on.

## Prototype

`crates/vaultd/src/hybrid_admin.rs`, behind the off-by-default `hybrid-admin` feature. It covers signing and
verifying, with tests. Nothing in the protocol, vaultctl or the keeper calls it yet. The tests show it refuses:
- another message or another purpose;
- a post-quantum half made with the wrong admin's key;
- one admin's post-quantum half paired with another's certificate;
- a broken P-256 signature;
- an admin with no post-quantum key;
- damage to either the Ed25519 half or the ML-DSA half;
- a certificate from another CA (standing in for a forged one).

## Draft decision (for DECISIONS.md once Daniel agrees)

**N77 (proposed). Admin signatures become hybrid.** Admin operations carry a P-256 signature (the hardware key,
N27) and an Ed25519+ML-DSA-65 dual signature, from a software key bound to the admin in the root-signed admins
record. Both must verify. The post-quantum half signs the certificate's key ID and the message under
`admin-pq/<label>`.

The switch happens in three steps:
1. Vaults accept both forms.
2. Each admin registers a post-quantum key (two-person).
3. A two-person "require hybrid" switch turns off the classical-only form. The keeper refuses the switch while any
   admin lacks a post-quantum key.

This closes the one place where a P-256 break would defeat the two-person rule.
