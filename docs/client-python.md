# vaultclient for Python

`vaultclient` fetches secrets from the local vault-agent. The bytes stay
in locked, wipe-on-release memory owned by the library. CPython 3.11+
(abi3); see DECISIONS N30 for 3.10.

```python
import vaultclient

with vaultclient.fetch("db/prod/password") as s:
    s.use(lambda mv: connect(password_bytes=mv))   # mv: read-only memoryview
```

- `use(fn)` calls `fn` with a read-only `memoryview` of the secret and
  returns `fn`'s result. The view is released when `use` returns. Don't
  keep it, or a slice of it: if anything does, the secret is zeroed at
  once and `use` raises `VaultError`.
- Close the secret as soon as you're done: `with`, or `s.close()`. Relying
  on garbage collection alone is an anti-pattern: the bytes stay in memory
  until the collector runs.
- `str(s)`, `repr(s)` and f-strings print `<vaultclient.Secret: redacted>`.
  `pickle`, `copy`, `deepcopy` and `multiprocessing` refuse a secret, and
  so do `bytes(s)` and `memoryview(s)` outside `use`.
- A secret fetched before `os.fork()` raises in the child. Fetch again
  there.
- `await vaultclient.fetch_async(name)` runs `fetch` in the event loop's
  executor.
- `vaultclient.harden_process()` turns off core dumps and, on Linux,
  `/proc` access to this process's memory by other processes of the same
  user. Call it early. On Windows it raises `NotImplementedError`: there
  is no per-process core-dump limit to set.

## Errors

Every failure raises; there is never an empty secret.

| Exception | When |
| --- | --- |
| `Refused` | The agent or vault refused. `e.code` is the protocol code (2 denied, 3 not found, 4 sealed, 5 host revoked, 6 vault unavailable, 7 internal). |
| `BadName` | The name isn't a valid secret name. |
| `AgentError` | vault-agent can't be reached, or the connection failed. |
| `ProtocolError` | vault-agent sent something malformed. |
| `VaultError` | The base class; also a closed secret, or one from another process. |

The socket is `$OPENVAULT_AGENT_SOCKET`, else `/run/vault-agent/agent.sock`
(Linux) or `/var/run/vault-agent/agent.sock` (macOS, OpenBSD).

## The escape hatch

`s.expose_as_str_unsafe()` returns the secret as a `str`, for a library
that insists on one (many database drivers do). **That copy can never be
wiped.** Python strings are immutable, may be interned, and stay in memory
until freed, and then they are not wiped either. Use it only when there is
no bytes-like alternative, and keep the `str` alive for as short a time as
you can.

## Building

```sh
cargo build --release -p openvault-client-py
cp target/release/libvaultclient_py.so vaultclient.abi3.so   # then import
```

For a 3.10 host: `cargo build --release -p openvault-client-py
--no-default-features` with that `python3` on PATH, and name the file
`vaultclient.so`.
