# M2 quickstart: hosts, policy, the agent and client libraries

M2 adds the client side: hosts enroll, an admin approves them, a signed
policy says which host, account and program may read which secret, and apps
fetch secrets through the local `vault-agent`. This follows
[`m1-quickstart.md`](m1-quickstart.md) (a running, unsealed vault).

Interim, until M3 (DECISIONS N11–N15): host keys are software keys in a
root-only directory (T3 only, no TPM yet), and admin signatures use the
admin's software P-256 key.

## 1. Write and push a policy

```text
# policy.conf (see crates/vaultd/src/policy.rs for the grammar)
group web { web01 web02 }

secret "db/prod/password" {
    allow group web account "billing" app "/usr/local/bin/billing-api" tier T3
    lease soft 30m hard 4h
}
```

```sh
vaultctl policy policy.conf      # signed with your admin key; prints an operation ID
printf '%s' "$PW" | vaultctl put db/prod/password
```

A policy push is a two-person operation (M3, DECISIONS N23). A second,
different admin reviews it and approves it within 24 hours:

```sh
vaultctl ops                     # ID, who asked, and which grants change
vaultctl approve OPID            # as bob; signs exactly what ops showed
```

`app` is the executable path the agent reports (Linux only; elsewhere a
rule naming an `app` denies). Default deny: a secret with no `allow` line
is readable by no host. Each push must be newer than the last; agents drop
cached copies of every secret whose grant changed.

## 2. Enroll a host

On an admin machine:

```sh
vaultctl enroll web01            # prints: id <ID>, code <CODE>, expires <time>
```

Give the ID and code to the host's operator over a channel you trust. The
code works once, for 15 minutes.

On the host, as root:

```sh
echo "$CODE" | vault-agent -H vault.example.org:7443 -N vault.example.org \
    -c /etc/vault-agent/ca.crt enroll "$ID"
# submitted; waiting for an admin to approve <ID>
# key fingerprint: 2a59f573:548d0c43:2bb533f4:e41363dc
```

The operator reads the fingerprint to the admin, who approves that exact key:

```sh
vaultctl pending                 # shows the same fingerprint
vaultctl enroll approve "$ID" 2a59f573:548d0c43:2bb533f4:e41363dc web01
```

Give the hostname (and tier, if not T3) you enrolled: the signature covers
them, so the vault refuses if the enrollment was altered on the way.
`enroll approve` also refuses if the vault holds a different key for that
enrollment (someone raced the code). Revoke a host with `vaultctl revoke ID`: its
connected agent purges its cache at once and every later request fails.

## 3. Run the agent

```sh
vault-agent -H vault.example.org:7443 -N vault.example.org \
    -c /etc/vault-agent/ca.crt -d /var/db/vault-agent \
    -s /run/vault-agent/agent.sock run
```

It renews its 1-hour certificate, keeps one connection to the vault, caches
secrets under their leases (in locked memory, sealed under a per-process
key, never on disk), and answers apps on the socket (mode 0660; give the
directory the `vault-clients` group). On OpenBSD it then runs under
`pledge("stdio inet dns unix getpw")` with no filesystem access.

## 4. Fetch from an app

Rust (`crates/client`):

```rust
let secret = vault_client::fetch("db/prod/password")?;
secret.expose(|pw| connect_db(pw));
```

C (`crates/client-ffi`, `include/vaultclient.h`, link `libvaultclient.a`):

```c
vault_secret *s; char err[256];
if (vault_fetch("db/prod/password", &s, err, sizeof err) == 0) {
    vault_with_bytes(s, use_password, ctx);
    vault_secret_free(s);
}
```

The socket defaults to `/run/vault-agent/agent.sock` on Linux and
`/var/run/vault-agent/agent.sock` elsewhere; set
`OPENVAULT_AGENT_SOCKET` to override. A cache hit takes well under 1 ms
(measured p50 81 µs on the OpenBSD build VM).

## Checking it end to end

`tools/m2-smoke/run.sh TARGETDIR` runs all of the above with the release
binaries: privilege-separated vaultd, enrollment with a wrong-fingerprint
refusal, the hardened agent (`AGENT_ROOT=1`), a C program, rotate and revoke.
