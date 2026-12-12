# Suspected master key compromise

Drill: `tools/m9-rotate`.

1. **Rotate the master key.** Stop the vault, then with k shareholders at
   its console:

   ```sh
   rcctl stop vaultd                          # or: systemctl stop vaultd
   vaultd rotate-master -d /var/openvault     # each holder types a share, Enter
   rcctl start vaultd                         # then unseal as usual
   ```

   Every value, old versions too, is sealed again under a new master key
   and new data keys, and a backup is written under it. Shares, admin
   and host certificates and `keeper.pub` don't change. With a standby,
   re-seed it from this vault afterwards (standby.md).

2. **Treat every secret as exposed.** Whoever had the old master key can
   still read the old copies: older backups, the bucket, a stolen disk.
   Change each secret **at its source** (the database password, the API
   key) and put the new value: `printf '%s' "$NEW" | vaultctl rotate NAME`.
   Agents fetch the new version.

3. **Find out how:** `vaultctl audit verify`, then the audit log and the
   collector's copy (`vaultctl audit check FILE`), and the host's logs.

4. **If the host itself is suspect**, rotation on it isn't enough: build
   a new vault on a clean machine with a new ceremony (new master key,
   new shares; ceremony.md), put every secret there, and enroll the hosts
   again. Or recover onto clean hardware (restore.md), then rotate there.

A vault with an HSM can't be rotated yet (`rotate-master` refuses); it
waits on a device.
