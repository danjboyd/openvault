# Hosts and admins

Drill: `tools/m2-smoke` (software keys), `tools/m3-tpm` (TPM keys).

## Adding a host

```sh
vaultctl enroll web01                          # admin: prints "id ID" and "code CODE"
vault-agent -d /var/vault-agent enroll ID      # on web01, as root; type CODE; prints its key fingerprint
vaultctl pending                               # admin: compare the fingerprint with the host's
vaultctl enroll approve ID FINGERPRINT web01
```

Approve only a fingerprint you read on the host itself. Then give the
host something to read: edit the policy and push it (a second admin
approves with `vaultctl ops` and `vaultctl approve OPID`).

## Revoking a stolen or retired host

```sh
vaultctl revoke ID
```

The host is refused from then on. Then rotate
every secret the host could read (`vaultctl rotate NAME`), since it may
have them in memory or in its applications.

## Adding and removing an admin

```sh
vaultctl keygen carol                          # on carol's machine; send carol.spki
vaultctl admin add carol carol.spki            # alice: prints "op OPID"
vaultctl approve -y OPID                       # bob
vaultctl admin cert carol > carol.crt          # send to carol
vaultctl admin remove carol                    # alice; then bob approves the op
```

A removed admin is refused at once.
