# Vault::Client for Perl

`Vault::Client` fetches secrets from the local vault-agent. It is XS over
`libvaultclient` (the C ABI), so the bytes stay in the library's locked,
wipe-on-release memory. Perl 5.30+.

```perl
use Vault::Client;

my $s = Vault::Client->fetch('db/prod/password');
$s->with_bytes(sub { my ($ref) = @_; connect_db($$ref) });
$s->wipe;
```

- `with_bytes` calls your sub with a reference to a **read-only, tainted**
  scalar whose buffer *is* the locked memory: no copy. After the sub
  returns, the scalar is emptied, so a reference you kept sees `""`.
  `with_bytes` returns your sub's (scalar) result, and a `die` in it
  propagates.
- **Copying `$$ref` into another variable makes an ordinary Perl string
  that can never be wiped.** So does a regex match with captures on it,
  and `expose_as_str_unsafe`. Pass `$$ref` straight to what needs it.
- Call `wipe` (or `close`) as soon as you're done. Waiting for the object
  to go out of scope works, but is an anti-pattern for long-lived scopes.
  A `wipe` from inside the callback takes effect when it returns.
- `"$s"` is `Vault::Client::Secret(redacted)`. Storable (`freeze`,
  `dclone`), JSON (`TO_JSON`) and CBOR/Sereal (`FREEZE`) refuse. A copy of
  the object made behind the library's back (`Clone`, a hand-made `bless`)
  can't read the secret or free it. New ithreads get `undef`.
- A secret fetched before `fork` croaks in the child. Fetch again there.

## Errors

`fetch` dies with a `Vault::Client::Error`: `code` is the protocol's error
code when positive (2 denied, 3 not found, 4 sealed, 5 host revoked, 6 vault
unavailable, 7 internal) and -1 for anything else (the agent can't be
reached, a bad name, a malformed reply); `message` is the text, and the
object stringifies to it.

The socket is `$OPENVAULT_AGENT_SOCKET`, else `/run/vault-agent/agent.sock`
(Linux) or `/var/run/vault-agent/agent.sock` (macOS, OpenBSD).

## Building

```sh
cargo build --release -p openvault-client-ffi
cd crates/client-perl
OPENVAULT_LIBDIR=$PWD/../../target/release perl Makefile.PL && make && make install
```

On Linux the library's SONAME is `libvaultclient.so.0`: from a cargo
build, add the link an install would make,
`ln -s libvaultclient.so target/release/libvaultclient.so.0`.

The module is linked with an rpath to `OPENVAULT_LIBDIR`; install
`libvaultclient.so` there (or in the system library path) on the target.
