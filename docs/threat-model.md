# Threat model notes

Working notes that tie the spec's threat model (spec § Threat model) to the
code. Each row says where the defense lives, or which milestone delivers it.
The spec stays authoritative; update this file whenever a defense lands.

## Adversaries → defenses → code

| Adversary | Required defense | Where / status |
| --- | --- | --- |
| Network attacker | Hybrid PQ TLS 1.3, mutual auth, E2E secret encryption | E2E: `crypto::e2e` (M0, done). TLS with X25519MLKEM768 only: `vaultd` frontend (M1). Strict framing that rejects malformed input: `proto` (M0, done, fuzzed). |
| Future quantum attacker | ML-KEM in every key exchange and in E2E wrapping | `crypto::e2e` uses X-Wing (ML-KEM-768 + X25519) (M0). TLS group restricted to X25519MLKEM768 (M1). Long-lived signatures are dual Ed25519 + ML-DSA-65 (`crypto::sign`, M0). |
| Stolen client credential | Non-exportable client keys; 1-hour certs | `platform-tpm` / Secure Enclave helper (M2–M3, M5, M7); CA in keeper (M3). |
| Compromised client host (root) | Policy and tier limits, per-app accounts, audit, fast revocation | Policy engine (M3), audit log (M1/M6), `REVOKED`/`INVALIDATE` messages (`proto`, M0) handled by agent (M2). |
| Other user on a client host | Agent checks caller OS identity | Local socket peer credentials in agent (M2). |
| Cloned or rolled-back VM | Re-enrollment on move; concurrent-use detection | Enrollment + clone detection (M3). |
| Thief of a vault disk or backup | Holds ciphertext only | Per-secret DEKs double-wrapped under MK (`crypto::record`, M0); MK only ever on disk encrypted under RK (M1); OpenBSD softraid CRYPTO (ops). |
| Thief of the whole vault box | Unseal needs a PIN or quorum | Shamir 3-of-5 with checksummed shares (`crypto::shamir`, M0); quorum unseal (M1); HSM PIN (M8). |
| Malicious or careless admin | Two-person approval; admin reads off | Approvals and `get` gating (M1/M3). |
| Rollback attacker | Signed monotonic root witnessed elsewhere | Dual-signed root (`crypto::sign`) over an RFC 6962 Merkle tree (`crypto::hash`) (M0 primitives); counter + witnesses (M6). |
| Memory bit flips | Read-back verification, key check values, double wrapping | Double DEK wrap and read-back compare (`crypto::record`), KCVs (`crypto::kcv`), self-verify after every signature (`crypto::sign`), AEAD everywhere so flips become decryption failures (M0). In-memory MACs on long-lived structures (M1). |

## Properties the M0 tests pin down

- Every single-bit flip in a sealed record (wrapped DEK, nonce, ciphertext)
  and in an AEAD message is detected (`record::tests`, `aead::tests`).
- A `SECRET` blob opens only for the request ID, enrollment ID, name and
  version it was made for, and only with the intended agent's key
  (`e2e::tests`).
- Fewer than k Shamir shares, mixed share sets, duplicate shares and any
  one-byte typo are refused; reconstruction is confirmed against the set ID,
  so a wrong root key is never returned (`shamir::tests`).
- A dual signature fails if either half fails, and a signature for one
  purpose label never verifies under another (`sign::tests`).
- Decoders never panic on arbitrary input, reject trailing bytes, oversize
  fields and unknown versions, and every accepted input re-encodes byte for
  byte (`proto` unit tests, proptests, fuzz targets).
- Key material lives in page-aligned, `mlock`ed, dump-excluded buffers that
  are wiped before release (`memlock`).

## Known gaps carried forward

- Shamir arithmetic is not constant time (DECISIONS F2).
- aws-lc-owned key objects are not in `memlock` buffers (DECISIONS N3);
  covered by keeper-wide `mlockall` in M1.
- Share parsing and combining have a fuzz target (`fuzz/fuzz_targets/share.rs`,
  2026-12-15: a combine that succeeds must return the original key). E2E
  blob parsing is covered by exhaustive truncation and bit-flip tests only.
