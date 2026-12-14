# OpenBSD packaging

- `../install-vaultd.sh`: installs vaultd and vaultctl (or, with `-c`,
  vault-collect) from built binaries, with the rc.d script, and prints a
  pf.conf snippet to review. It doesn't run the key ceremony or start
  anything (docs/runbooks/ceremony.md). `DESTDIR=` installs into a scratch
  root.
- `vaultd.rc`, `vault_collect.rc`, `vault_agent.rc`: rc.d scripts.
- `port/`: the `security/openvault` port. **Built and installed on
  OpenBSD 8.0** (2026-12-12) in a ports tree, from a `git archive`
  tarball named as the `DIST_TUPLE` distfile (no release tag yet):
  `make makesum`, `make modcargo-gen-crates` (193 crates), `make
  package` and `port-lib-depends-check` clean, `update-plist` matching.
  Then `pkg_add -D unsigned` created `_vaultd`, `rcctl` started `vaultd`
  with its flags (parent root, the six children `_vaultd`), a second
  `serve` was refused by the directory lock, `rcctl stop` left nothing
  running, and `pkg_delete` removed the files. Per release: tag, set `V`,
  regenerate `crates.inc` and `distinfo` (not kept here: they belong to
  a tag). Needs the signed `cargo-generate-vendor` package installed.
  On 2026-12-14 the test release package `openvault-0.0.1.tgz` (SHA256
  `8fd84429602625beec7fd3def6522173dca7ad72871fa171d6097c230e624904`)
  was built the same way from commit a03e9be (an earlier build from
  1977116 is superseded), with `.include "crates.inc"`
  added and `_vaultd:906` in the PLIST. `pkg_add` then `rcctl` ran
  `vault_collect` and `vaultd -L` together: the vault unsealed with the
  collector as its witness and `vaultctl audit verify` said ok; the
  collector ran as `_vaultd` (N68).
  Later that day `openvault-0.0.1p0.tgz` (REVISION 0; SHA256
  `2a7711ca9d5eb114e04fee92b73036957014289ae6e483891205b64c4052de91`)
  was built from commit f745ce5, with N71: under `rcctl`, 10 of 10
  `rcctl restart vaultd` succeeded and no `rcctl stop` left a child
  running, with the collector up or down. `rcctl set NAME flags` is
  refused for a service that isn't enabled: `rcctl enable` first, or the
  daemon runs with the rc script's default flags (no `-L`, so no
  witness, and unseal is refused).
  `pkg_delete` leaves the `_vaultd` user and group; remove them with
  `userdel` and `groupdel`.
- vaultd's parent runs as root; each child locks its memory, then drops
  to the `_vaultd` user before its `pledge`/`unveil` set and before any
  input (N64; `crates/vaultd/src/privsep.rs`). The parent hands the data
  directory to `_vaultd` at each start. `install-vaultd.sh` creates the
  user; the port's PLIST does too, with uid/gid 800 as a placeholder
  until a number is reserved in ports' `infrastructure/db/user.list`.
