#!/bin/sh
# M9 drill (DECISIONS N62; runbooks/restore.md, "Onto new hardware"): a
# vault whose machine is lost comes back on a new data directory from a
# backup bundle and a copy of the audit collector's log, at the console
# with k shares (`vaultd recover`). Admins need its new keeper.pub; their
# certificates still work. The audit chain continues, the collector (a
# rollback witness) accepts the new root, and the vault takes writes.
# Without the collector's log, the collector refuses: unseal is refused
# as a rollback.
#   sh tools/m9-recover/run.sh target/release
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m9rc.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17663
CPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/data" >/dev/null || return 0
        sleep 0.5
    done
}
stop_collector() {
    $SUDO pkill -TERM -f "vault-collect -d $W/coll" 2>/dev/null || true
    sleep 0.5
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    stop_collector
    if [ "$rc" != 0 ]; then echo "--- serve.log"; cat serve.log; echo "--- collect.log"; cat collect.log; fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

start_vault() { # DATA
    $SUDO sh -c "nohup $B/vaultd serve -d $W/$1 -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT $DEV >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
start_collector() {
    $SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU $DEV >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
}
share() { grep '^share' init.out | sed -n "${1}p" | sed 's/^share [0-9]*: //'; }
unseal() {
    for i in 1 2; do share $i | "$B/vaultctl" "$@" unseal || return 1; done
}

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -C 127.0.0.1 $DEV > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
mkdir coll
cp out/ca.crt out/collect.crt out/collect.key coll/
start_collector
start_vault data
unseal
printf 'one' | "$B/vaultctl" put app/a
printf 'bee' | "$B/vaultctl" put app/b
"$B/vaultctl" backup now
"$B/vaultctl" backup verify
printf 'two' | "$B/vaultctl" rotate app/a   # after the backup: lost
sleep 2   # the logger ships the new root
stop_vault

echo "--- the machine is lost; the bundle and the collector's log survive"
$SUDO mv data data.lost
BUNDLE=$W/data.lost/backup/$($SUDO ls data.lost/backup | tail -1)
$SUDO cp "$BUNDLE" bundle.ovb
$SUDO cp coll/audit/log coll.log
$SUDO chown "$(id -u)" bundle.ovb coll.log

echo "--- a bad share is asked again; the ceremony needs k good ones"
printf 'zz\n%s\n%s\n' "$(share 2)" "$(share 3)" \
    | $SUDO "$B/vaultd" recover -d "$W/data" -b "$W/bundle.ovb" -s localhost -A "$W/coll.log" -o "$W/out2" $DEV \
    > recover.out 2> recover.err
cat recover.out recover.err
grep -q "not a share" recover.err || { echo "FAIL: the bad share wasn't refused"; exit 1; }
grep -q "audit chain continues" recover.out || { echo "FAIL: chain not carried over"; exit 1; }
$SUDO chown -R "$(id -u)" "$W/out2"
cmp -s out/ca.crt out2/ca.crt || { echo "FAIL: the CA changed"; exit 1; }
if cmp -s out/keeper.pub out2/keeper.pub; then echo "FAIL: keeper.pub not renewed"; exit 1; fi
if printf 'x\n' | $SUDO "$B/vaultd" recover -d "$W/data" -b "$W/bundle.ovb" -s localhost $DEV 2>/dev/null; then
    echo "FAIL: recovered over an existing vault"; exit 1
fi

echo "--- the old keeper.pub is refused; the new one unseals"
start_vault data
if unseal 2> unseal.err; then echo "FAIL: unsealed with the old keeper.pub"; exit 1; fi
unseal -P "$W/out2/keeper.pub"
grep -q "witness audit collector: root" serve.log || { echo "FAIL: the collector wasn't asked"; exit 1; }
"$B/vaultctl" -P "$W/out2/keeper.pub" status
# app/a: one at the backup (two came after): back to 1. Admin certs work.
"$B/vaultctl" -P "$W/out2/keeper.pub" list app/ | tee list.out
grep -q "^app/a.1$" list.out || { echo "FAIL: app/a not as in the backup"; exit 1; }
grep -q "^app/b.1$" list.out || { echo "FAIL: app/b missing"; exit 1; }
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key \
    "$B/vaultctl" -P "$W/out2/keeper.pub" list app/ > /dev/null || { echo "FAIL: bob's certificate"; exit 1; }
printf 'three' | "$B/vaultctl" -P "$W/out2/keeper.pub" rotate app/a
sleep 2   # shipped: the collector takes the recovered chain
"$B/vaultctl" -P "$W/out2/keeper.pub" audit verify
$SUDO cp coll/audit/log coll2.log; $SUDO chown "$(id -u)" coll2.log
"$B/vaultctl" -P "$W/out2/keeper.pub" audit check coll2.log | tee check.out
[ "$(wc -c < coll2.log)" -gt "$(wc -c < coll.log)" ] || { echo "FAIL: the collector took nothing new"; exit 1; }
if grep -q "refused" collect.log; then echo "FAIL: the collector refused entries"; exit 1; fi
stop_vault
start_vault data
unseal -P "$W/out2/keeper.pub"
"$B/vaultctl" -P "$W/out2/keeper.pub" list app/ | grep -q "^app/a.2$" || { echo "FAIL: lost after restart"; exit 1; }
stop_vault

echo "--- without the collector's log: a fresh chain, refused as a rollback"
printf '%s\n%s\n' "$(share 1)" "$(share 3)" \
    | $SUDO "$B/vaultd" recover -d "$W/data3" -b "$W/bundle.ovb" -s localhost -o "$W/out3" $DEV > recover3.out
cat recover3.out
grep -q "fresh audit chain" recover3.out || { echo "FAIL: no warning"; exit 1; }
$SUDO chown -R "$(id -u)" "$W/out3"
start_vault data3
if unseal -P "$W/out3/keeper.pub" 2> unseal.err; then echo "FAIL: unsealed past the collector"; exit 1; fi
cat unseal.err
grep -q "rolled back" unseal.err || { echo "FAIL: not refused as a rollback"; exit 1; }
stop_vault
echo "m9-recover: PASS"
