# OpenBSD packaging

- `vaultd.rc`: rc.d script. Install as `/etc/rc.d/vaultd`, then use `rcctl`.
- vaultd runs as root so that every process can `mlockall`. Each child drops
  to its `pledge`/`unveil` set before touching input (see
  `crates/vaultd/src/privsep.rs`). Dropping to a dedicated `_vaultd` user per
  child is planned with the port (M9).
- A ports Makefile follows once the OpenBSD build VM confirms the build.
