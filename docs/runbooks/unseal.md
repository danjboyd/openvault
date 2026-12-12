# Unsealing the vault

Drill: `tools/m8-hsm` (PIN, daily restart), `tools/m6-rollback` (no
witness), every drill (quorum).

The vault starts sealed: after a boot, a crash, or (with an HSM) its
daily restart 24 hours after each unseal. While sealed it serves
nothing; agents keep serving what they cached until each lease's hard
expiry (24 h by default).

```sh
vaultctl status                  # "sealed counter=N ..."
```

## With an HSM: the PIN (daily)

```sh
vaultctl unseal --pin            # type the PIN, then Enter
```

The PIN is sealed to this vault's keeper; the frontend never sees it.
`denied` means a wrong PIN. The simulated HSM locks after 8 wrong PINs;
how a real YubiHSM 2 limits attempts is to be checked on the device.
Either way, the shares still unseal the vault (below).

## Without an HSM, or for recovery: k shares

Each shareholder, on their own terminal:

```sh
vaultctl unseal                  # paste the share (hex), then Enter
```

`status` shows `sealed` until the k-th share; then `unsealed`. A
malformed share is refused and the others stay; give it again. If the k
shares don't open the vault together (one belongs to another vault, or
was mistyped in a way the checksum missed), the vault forgets them all:
start again.

## If it says "rolled back" or "no witness"

Before unsealing, the vault asks its rollback witness (the audit
collector) for the newest root it has seen.

- `rolled back`: this disk is older than what the collector saw. Don't
  force it: someone restored an old copy, or the disk is not this
  vault's. See restore.md.
- `no witness`: the collector can't be reached. Bring it up first (after
  a power cut: the collector, then the primary, then the standby). If it
  can't come back soon, two admins can approve one unseal without it:

  ```sh
  vaultctl status                          # note the counter
  vaultctl unseal --without-witnesses      # alice
  vaultctl unseal --without-witnesses      # bob, a different admin
  ```

  then unseal as usual. The vault checks both approvals again once
  unsealed, and asks the collector every minute: the first answer with a
  root this vault didn't sign halts it.
