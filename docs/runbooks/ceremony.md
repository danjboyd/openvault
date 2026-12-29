# First install: the key ceremony

Drill: `tools/m2-smoke`, `tools/m6-replicate` (with a standby).

Size each node (primary and standby) for every version ever stored: vaultd
keeps them all in memory, about 1 KiB per version, plus the size of the
log while it starts. 100,000 versions take about 135 MiB, 500,000 about
650 MiB at start. See [../memory-plan.md](../memory-plan.md).

1. Each admin, on their own machine, makes a key and sends only the
   `.spki` file to the ceremony:

   ```sh
   vaultctl keygen alice          # alice.key stays here (mode 0600); send alice.spki
   ```

2. On the vault host, as root, with the shareholders present:

   ```sh
   vaultd init -d /var/openvault -k 3 -n 5 -s vault1.example \
       -a alice=alice.spki -a bob=bob.spki -o /root/ceremony \
       -C vaultlog.example -S vault2.example > /dev/tty
   ```

   - `-k`/`-n`: shares needed and shares made (spec: 3 of 5).
   - `-s`: the names clients use for this vault.
   - `-C`: the audit collector's name (it is also the rollback witness).
   - `-S`: the standby's names, if there is one (see standby.md).
   - Each `share N:` line goes to one holder, once. Print nothing else
     anywhere: the terminal is the only copy.

3. Hand out from `/root/ceremony`: `ca.crt`, `keeper.pub` and `audit.pub` to
   every admin; `alice.crt` and the rest to their admins; `ca.crt`, `collect.crt`
   and `collect.key` to the collector host (it won't start without `ca.crt`); `standby.*` and `standby-node.*` to the standby (see
   standby.md). Then delete the directory.

4. Before the shareholders leave, start the vault and unseal it with k
   shares (unseal.md). An unseal that works is the proof the shares are
   right. `vaultctl audit verify` should then say `ok`.

With an HSM (M8): `init` also puts the master key into the HSM behind
the PIN; the shares still unseal the same vault, for recovery.
