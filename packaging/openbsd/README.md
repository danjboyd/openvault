# OpenBSD packaging

- `../install-vaultd.sh`: installs vaultd and vaultctl (or, with `-c`,
  vault-collect) from built binaries, with the rc.d script, and prints a
  pf.conf snippet to review. It doesn't run the key ceremony or start
  anything (docs/runbooks/ceremony.md). `DESTDIR=` installs into a scratch
  root.
- `vaultd.rc`, `vault_collect.rc`, `vault_agent.rc`: rc.d scripts.
- `port/`: a `security/openvault` port **skeleton**, not yet built in a
  ports tree; its Makefile lists the steps to finish it (makesum, the
  cargo crate list, make test, update-plist).
- vaultd's parent runs as root; each child locks its memory, then drops
  to the `_vaultd` user before its `pledge`/`unveil` set and before any
  input (N64; `crates/vaultd/src/privsep.rs`). The parent hands the data
  directory to `_vaultd` at each start. `install-vaultd.sh` creates the
  user; the port's PLIST does too, with uid/gid 800 as a placeholder
  until a number is reserved in ports' `infrastructure/db/user.list`.
