# Suspected master key compromise

No drill: rotating the master key (spec: "rotate MK and every secret")
is not built yet (M9). Until it is, the vault can't re-encrypt its
records under a new master key in place.

What you can do now:

1. Treat every secret as exposed. Change each one **at its source** (the
   database password, the API key) and put the new value:
   `printf '%s' "$NEW" | vaultctl rotate NAME`. Agents fetch the new
   version.
2. Find out how: `vaultctl audit verify`, then the audit log and the
   collector's copy (`vaultctl audit check FILE`); the host's logs.
3. If the host itself is suspect, build a new vault with a new ceremony
   (new master key, new shares) and put every secret there; move hosts
   over by enrolling them again.

Old versions of each secret stay in the old vault's records, readable
with the old master key; a new vault is the only clean break today.
