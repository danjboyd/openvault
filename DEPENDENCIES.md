# Dependencies

Every direct dependency is justified here (spec § Coding standards). The
whole graph must pass `cargo deny check` (licenses, advisories, duplicates,
bans: see `deny.toml`) and `cargo vet` (see `supply-chain/`).

## Runtime dependencies

| Crate | Version | Used by | Why | Alternative considered |
| --- | --- | --- | --- | --- |
| `aws-lc-rs` | 1.19.0 | crypto | Provider for Ed25519, ML-DSA-65, HKDF-SHA-512 and SHA-512/256 (spec § Libraries, decision #2). Also the only mature rustls provider with X25519MLKEM768 (M1). | RustCrypto `ed25519-dalek`, `ml-dsa`, `hkdf`, `sha2`: kept as the fallback if aws-lc-rs fails on OpenBSD (DECISIONS F3). |
| `chacha20poly1305` | 0.11.0 | crypto | XChaCha20-Poly1305, which aws-lc-rs does not provide. Named in spec § Libraries. Built with `zeroize`. | none: aws-lc has ChaCha20-Poly1305 only (12-byte nonce). |
| `sha2`, `hkdf`, `hmac` | 0.11, 0.13, 0.13 | crypto, only with `provider-client` | SHA-512/256, SHA-256, HKDF-SHA-512 and HMAC for clients that aws-lc doesn't build for, such as a page in a browser. Off by default and in none of our own programs. RustCrypto, the same family as `x-wing` and `chacha20poly1305`. A test compares each with aws-lc-rs. | aws-lc-rs: doesn't build for `wasm32-unknown-unknown`. |
| `ccm` | 0.6.1 | crypto | AES-CCM in the YubiHSM 2's "Wrap Data" layout (13-byte nonce, 16-byte tag), so software and the HSM wrap DEKs the same way (M8, DECISIONS N58). RustCrypto, the same family as `chacha20poly1305` (shares `aead` 0.6, `cipher` 0.5); pulls `ctr`. Built `default-features = false` (no `getrandom`: nonces come from `crypto::rng`). Checked against OpenSSL's AES-256-CCM (`tools/m8-hsm/ccm-vector.c`). cargo-vet: exempted with `ctr`, as the other RustCrypto crates. | aws-lc-rs: no AES-CCM. |
| `aes` | 0.9.4 | crypto | AES-256, the block cipher under `ccm`. Built with `zeroize`. cargo-vet: exempted. | aws-lc-rs's AES: not a `cipher` 0.5 block cipher, so `ccm` can't use it. |
| `argon2` | 0.6.0 | crypto, only with the `passphrase` feature (off by default) | Argon2id for danjboyd/PasswordManager, which stretches its passphrase through this crate (DECISIONS N76). Nothing in the vault turns the feature on, so vaultd, vault-agent and vaultctl don't link it. RustCrypto, the same family as `chacha20poly1305`; pulls `blake2` and `base64ct`. Built `default-features = false` with `alloc` and `zeroize`, so `password-hash` and `phc` are in `Cargo.lock` but not compiled. Checked against RFC 9106 section 5.3 and the reference C code. cargo-vet: all four exempted, not audited. | aws-lc-rs: no Argon2. `rust-argon2`: doesn't wipe its memory. |
| `x-wing` | 0.1.1 | crypto | X-Wing KEM exactly as drafted, so we do not compose our own combiner (DECISIONS F1). RustCrypto; pulls `ml-kem`, `x25519-dalek`, `sha3`. | Composing X25519 + ML-KEM-768 ourselves: rejected, that is inventing crypto. |
| `vsss-rs` | 6.0.1 | crypto | GF(256) Shamir sharing of RK (DECISIONS F2). Built with `default-features = false, features = ["std", "zeroize"]`. | `shamirsecretsharing` (constant-time, but uses `rand::random` not the OS RNG and does not zeroize); `sharks` (unmaintained since 2021). |
| `getrandom` | 0.4.4 | crypto | OS CSPRNG only: maps to `getrandom(2)`, `arc4random(3)`, `BCryptGenRandom`, exactly the spec's list. | none |
| `rand_core` | 0.10 | crypto | Trait glue so `x-wing` and `vsss-rs` draw from our `OsRng`. No RNG implementation of its own is used. | none |
| `subtle` | 2.6.1 | crypto | Constant-time comparisons for every tag, MAC and KCV (spec § Libraries). | none |
| `zeroize` | 1.9.2 | crypto, proto, memlock | Wipe-on-drop for key material and secret-bearing buffers (spec § Libraries). | none |
| `rustls` | 0.23.48 | vaultd | TLS 1.3 transport on the aws-lc-rs provider, restricted to X25519MLKEM768 and the spec's two AEAD suites (spec § Libraries). | none mature with hybrid groups. |
| `rustls-webpki` | 0.103.17 | vaultd | Already under rustls. Used directly to read a certificate's SPKI (CA reload check) and the admin URI SAN. | `x509-parser`: tried, dropped; it pulled in ~10 crates incl. a second `syn`. |
| `rustls-pki-types` | 1.16 | vaultd | Certificate and key wrapper types shared by rustls and rcgen. | none |
| `rcgen` | 0.14.12 | vaultd | Issues the internal CA, TLS server and admin certificates (P-256), signing through aws-lc-rs. Built with `default-features = false, features = ["aws_lc_rs", "crypto", "pem"]`; pulls `yasna`, `time`, `pem`. | Hand-written DER: rejected, that is our own X.509 encoder. |
| `libc` | 0.2.191 | memlock, sandbox (unix) | `mmap`, `mlock`, `madvise`, `MAP_CONCEAL` for the memory-locking module; `setrlimit`, `prctl`, `mlockall`, `pledge`, `unveil` for the sandbox. | `memsec`, `region`: more surface than the five calls we need. |
| `pyo3` | 0.30.1 | client-py | The spec's chosen Python binding (§ Client libraries: "Python binds it with PyO3"). Built `default-features = false` with `macros`, `extension-module` and `abi3-py311`; pulls `pyo3-ffi`, `pyo3-macros(-backend)`, `pyo3-build-config`, `portable-atomic`, `target-lexicon` (build-time). Its buffer protocol lends Python a read-only view of the locked buffer without a copy (DECISIONS N30). | Raw CPython C API by hand: more unsafe code of our own for the same result. |
| `libc` (client-py) | 0.2.191 | client-py | `setrlimit(RLIMIT_CORE)` and `prctl(PR_SET_DUMPABLE)` for `harden_process()`. Already in the tree. | none |
| `windows-sys` | 0.61.2 | platform-win, memlock, and through platform-win the agent, client and fake agent (Windows only) | Microsoft's generated bindings for `VirtualAlloc`/`VirtualLock` and WER dump exclusion (memlock), named pipes, tokens and the Service Control Manager (platform-win), `ncrypt.dll` (the Platform Crypto Provider: keys, signing, OAEP, claims, credential activation), `tbs.dll` (`Tbsi_Get_TCG_Log_Ex`) and `BCryptGenRandom`. Already in the tree under rustls, aws-lc and getrandom on Windows; made direct, so it adds no crate. Features: `Win32_Foundation`, `Win32_Security_Cryptography`, `Win32_System_TpmBaseServices`. cargo-vet exemption raised from safe-to-run to safe-to-deploy, as for 0.52.0. | `tpm2-tss` ported to Windows: can't create keys in the PCP, which the spec names (docs/m5-plan.md); hand-written `extern` blocks: the same calls with our own declarations to get wrong. |

## Dev, test and fuzz dependencies

| Crate | Used by | Why |
| --- | --- | --- |
| `proptest` 1.12 | proto, crypto | Property tests for every parser (spec § Testing). |
| `serde_json` 1 | crypto (tests only) | Reads the Wycheproof and X-Wing JSON vector files. |
| `libfuzzer-sys` 0.4.13 | fuzz/ | cargo-fuzz harness, one target per parser. |
| `libc` 0.2.191 | fake-agent (tests only) | `fork(2)` and `waitpid(2)` for the M4 fork test. Already in the tree. |

## Test vectors (data, not code)

`crates/crypto/tests/vectors/`: Project Wycheproof (Apache-2.0, license
alongside), the X-Wing draft's vectors, and `independent_vectors.json`
generated by `gen_independent.py` with libsodium (PyNaCl) and Python hashlib.

## Supply chain status (2026-12-09)

- `cargo deny check`: advisories ok, bans ok, licenses ok, sources ok.
- `cargo vet --no-all-features` (the graph we build): 32 crates fully and 4
  partially audited via imported audits (Mozilla, Google, Bytecode Alliance,
  ISRG, Zcash); 127 exempted. `Cargo.lock` keeps the optional dependencies of
  `rcgen` and `rustls-webpki` (`ring`, `x509-parser` and its parsers), and
  cargo-vet lists them from there. They are not compiled: `cargo tree
  --target all` does not show them and `cargo deny` (which bans `ring`)
  passes. Their exemptions are therefore inert. Reducing exemptions,
  starting with every crate under `crypto`, is an M9 hardening task.
- Vendoring (`cargo vendor`) is set up with the first release build; until
  then `Cargo.lock` pins every version and checksum.
