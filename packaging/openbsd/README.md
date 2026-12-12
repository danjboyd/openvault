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
- vaultd runs as root so every process can `mlockall`; each child drops
  to its `pledge`/`unveil` set before touching input (see
  `crates/vaultd/src/privsep.rs`). A dedicated `_vaultd` user per child is
  M9 hardening work, not done.
