#!/bin/sh
# Ceremony dry run on one Linux host, step by step as docs/runbooks/ceremony.md
# and standby.md: 3 of 5 shares, two admins plus a spare admin key, a collector
# and a standby. Step 7 replaces a lost admin key with the spare's help.
# Ports stand in for hosts: primary 27443, standby 27453, collector 27444.
#   sh tools/ceremony-dryrun/run.sh target/release
# Needs sudo (vaultd runs as root and drops its children to nobody).
set -eu
B=$(cd "$1" && pwd)
W=$(mktemp -d /tmp/ov-dry.XXXXXX); chmod 0711 "$W"; cd "$W"
VU=nobody; P=27443; S=27453; C=27444
stop() { sudo pkill -TERM -f "vault(d serve|-collect) -d $W/" 2>/dev/null || true; sleep 1; }
trap 'rc=$?; stop; [ $rc = 0 ] || { for f in $W/*.log; do echo "--- $f"; tail -20 $f; done; }; sudo rm -rf "$W"; exit $rc' EXIT
echo "== 1. keygen (as each admin)"
"$B/vaultctl" keygen dan; "$B/vaultctl" keygen jared; "$B/vaultctl" keygen spare
echo "== 2. init, exact flags but local names"
sudo "$B/vaultd" init -d "$W/v1" -k 3 -n 5 -s localhost -a dan=dan.spki -a jared=jared.spki -a spare=spare.spki -o "$W/ceremony" -C 127.0.0.1 -S 127.0.0.1 > init.out
sudo chown -R "$(id -u)" ceremony init.out
grep -c '^share' init.out; ls ceremony
echo "== 3a. collector: ca.crt, collect.crt, collect.key"
sudo mkdir coll; sudo cp ceremony/ca.crt ceremony/collect.crt ceremony/collect.key coll/; sudo chown -R $VU coll; sudo chmod 0700 coll
sudo sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$C -u $VU >> $W/collect.log 2>&1 < /dev/null &"; sleep 2
pgrep -f "vault-collect -d $W/coll" >/dev/null || { echo "FAIL: the collector did not start"; exit 1; }
echo "== 3b. standby: copy of v1 without node.*, standby.* as tls.*, standby-node.* as node.*"
sudo cp -a v1 v2; sudo rm -f v2/node.crt v2/node.key
sudo cp ceremony/standby.crt v2/tls.crt; sudo cp ceremony/standby.key v2/tls.key
sudo cp ceremony/standby-node.crt v2/node.crt; sudo cp ceremony/standby-node.key v2/node.key
echo "== 4. start (rcctl flags, local ports)"
sudo sh -c "nohup $B/vaultd serve -d $W/v2 -l 127.0.0.1:$S -L 127.0.0.1:$C --standby -u $VU >> $W/standby.log 2>&1 < /dev/null &"
sudo sh -c "nohup $B/vaultd serve -d $W/v1 -l 127.0.0.1:$P -L 127.0.0.1:$C -R 127.0.0.1:$S -u $VU >> $W/primary.log 2>&1 < /dev/null &"
sleep 2
echo "== 5. unseal: 3 holders"
export OPENVAULT_ADDR=127.0.0.1:$P OPENVAULT_NAME=localhost OPENVAULT_CA=$W/ceremony/ca.crt OPENVAULT_CERT=$W/ceremony/dan.crt OPENVAULT_KEY=$W/dan.key
for i in 1 3; do grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal; done
"$B/vaultctl" status | tee st2; grep -q '^unsealed' st2 && { echo "FAIL: unsealed with 2 shares"; exit 1; } || echo "still sealed after 2 shares: ok"
# The third as copied onto a card: in groups of 8, over several lines.
grep '^share' init.out | sed -n 5p | sed 's/^share [0-9]*: //; s/.\{8\}/& /g; s/\(\([^ ]* \)\{6\}\)/\1\n/g' | "$B/vaultctl" unseal
"$B/vaultctl" status | tee st3
grep -q '^unsealed' st3 || { echo "FAIL: not unsealed after 3"; exit 1; }
printf test | "$B/vaultctl" put test/ceremony
if "$B/vaultctl" get test/ceremony 2>/dev/null; then echo "FAIL: an admin read a secret without break-glass"; exit 1; fi
"$B/vaultctl" status | grep -q standby=current && echo "standby=current: ok" || { echo "FAIL standby"; exit 1; }
"$B/vaultctl" audit verify
echo "jared admin cert works:"; OPENVAULT_CERT=$W/ceremony/jared.crt OPENVAULT_KEY=$W/jared.key "$B/vaultctl" admin list
echo "== 6. backups"
"$B/vaultctl" backup now; "$B/vaultctl" backup verify
echo "== 7. jared's key is lost: dan and the spare add a replacement, then remove the old one"
mv jared.key found-later.key; "$B/vaultctl" keygen jared2   # the old key turns up later, in the wrong hands
"$B/vaultctl" admin add jared2 jared2.spki | tee add.out
OP=$(awk '$1=="op"{print $2}' add.out); [ -n "$OP" ] || { echo "FAIL: no op id"; exit 1; }
OPENVAULT_CERT=$W/ceremony/spare.crt OPENVAULT_KEY=$W/spare.key "$B/vaultctl" approve -y "$OP"
"$B/vaultctl" admin cert jared2 > jared2.crt
OPENVAULT_CERT=$W/jared2.crt OPENVAULT_KEY=$W/jared2.key "$B/vaultctl" admin remove jared | tee rm.out
OP=$(awk '$1=="op"{print $2}' rm.out); "$B/vaultctl" approve -y "$OP"
"$B/vaultctl" admin list | tee admins.out
grep -q '^jared2' admins.out && ! grep -q '^jared	' admins.out || { echo "FAIL: admin list"; exit 1; }
if OPENVAULT_CERT=$W/ceremony/jared.crt OPENVAULT_KEY=$W/found-later.key "$B/vaultctl" ops >/dev/null 2>&1; then echo "FAIL: the removed key still works"; exit 1; fi
echo "replaced a lost admin key: ok"
echo "ceremony-dryrun: PASS"
