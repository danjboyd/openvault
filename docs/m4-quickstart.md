# Using a secret without copying it

Every OpenVault client library works the same way. `fetch` reads the
secret from the local vault-agent straight into memory the library owns.
That memory is locked (never swapped), left out of core dumps, zeroed in
a forked child, and wiped when released. Your code borrows the bytes for
the length of one call, then wipes the secret.

What leaks secrets in practice is the copies a program makes without
noticing: a string built for a log line, an exception message, a cache,
a pickled object, a core dump. These libraries make each of those either
impossible or loud. The one exception is the explicit escape hatch, which
exists because some APIs only accept a string.

| Language | Fetch | Borrow the bytes | Wipe | Escape hatch | Page |
|---|---|---|---|---|---|
| Rust | `Client::connect()?.fetch(name)?` | `s.expose(closure)` | drop | `expose_as_str_unsafe()` | crate docs |
| C | `vault_fetch(name, &s, err, n)` | `vault_with_bytes(s, fn, ctx)` | `vault_secret_free(s)` | none: copy deliberately | vaultclient(3) |
| Objective-C | `[VClient fetch:error:]` | `[s withBytes:block]` | `[s wipe]` | `-exposeAsStringUnsafe` | [client-objc.md](client-objc.md) |
| Python | `vaultclient.fetch(name)` | `s.use(fn)` | `with` / `s.close()` | `expose_as_str_unsafe()` | [client-python.md](client-python.md) |
| Perl | `Vault::Client->fetch($name)` | `$s->with_bytes($sub)` | `$s->wipe` | `expose_as_str_unsafe` | [client-perl.md](client-perl.md) |

## The pattern

1. **Fetch as late as you can, and wipe as soon as you're done.** Don't
   keep a secret in a long-lived object "for later": fetch again, since
   the agent answers locally.
2. **Pass the borrowed bytes straight to whatever needs them**: the
   database driver, the TLS library, the HMAC function. Pass a buffer and
   a length where the API allows it. Don't assign them to a variable that
   outlives the call.
3. **Let errors be errors.** `fetch` never returns an empty or partial
   secret. On any failure you get an error with the agent's code (denied,
   not found, sealed, host revoked, unavailable), never a default value.
   Don't catch it and carry on with an empty password.
4. **Fork, then fetch.** A secret fetched before `fork()` is refused in
   the child (and its memory reads as zeros there). Fetch again in the
   child.

## What each library refuses

- Printing: `Display`, `%@`, `str()`, `repr()` and `"$s"` show `redacted`.
- Copying and serializing: `Clone`, `-copy`, `copy.copy`, `pickle`,
  Storable, JSON, `NSCoding` and archivers all refuse, or get nothing.
- Keeping the borrowed view: Rust's borrow checker rejects it at compile
  time. Python zeroes the secret and raises if a view outlives `use()`.
  Perl empties the alias when the callback returns. In C and Objective-C,
  the pointer is documented as valid only during the call.

## The escape hatch, and why to avoid it

`expose_as_str_unsafe` (`-exposeAsStringUnsafe` in Objective-C) returns
the secret as the language's ordinary string type. Some APIs accept
nothing else, so it exists. It is also the one way to make the secret
leak:

- the string lives in ordinary memory that can be swapped and dumped;
- it's immutable, so no code can wipe it (Python may intern it, Perl may
  copy it on assignment, and NSString is freed without being cleared);
- it lives until the garbage collector or allocator reuses the memory,
  which may be never.

The shared test suite proves this. After `expose_as_str_unsafe`, a scan
of the process's own memory still finds the secret once the library has
wiped its copy. After the normal borrow-and-wipe path, the scan finds
nothing.

If you must use it, do it for one call, as close to the API that needs
the string as you can. Then run the process with core dumps off
(`vaultclient.harden_process()` in Python, or `ulimit -c 0`).

## Testing your own code

`tools/m4-suite/run.sh` runs every library against `vault-fake-agent`,
a stand-in agent that serves the cases in `tests/shared/cases.txt`.
You can point your own tests at it the same way: start
`vault-fake-agent SOCKET CASES` and set `OPENVAULT_AGENT_SOCKET=SOCKET`.
