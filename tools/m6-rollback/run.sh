#!/bin/sh
# M6 piece 2 drill (docs/m6-plan.md): a vault restored from an older copy
# of its data directory must refuse to unseal, because the audit collector
# (a rollback witness) has seen a newer root; with the collector down it
# must refuse too (N40); with it back, it unseals.
#   sh tools/m6-rollback/run.sh target/release
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m6rb.XXXXXX)
PORT=17643
CPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null || true
    # The children (the frontend holds the port) follow within a second.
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

start_vault() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -L 127.0.0.1:$CPORT $DEV >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
start_collector() {
    $SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT $DEV >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal || return 1
    done
}

"$B/vaultctl" keygen alice >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -o "$W/out" -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
mkdir coll
cp out/ca.crt out/collect.crt out/collect.key coll/
start_collector
start_vault
unseal
printf 'one' | "$B/vaultctl" put app/a
echo "--- the old copy"
stop_vault
$SUDO cp -a data data.old
start_vault
unseal
printf 'two' | "$B/vaultctl" rotate app/a
"$B/vaultctl" status
sleep 2   # the logger ships the new root
stop_vault

echo "--- restored from the old copy: refused"
$SUDO mv data data.new
$SUDO mv data.old data
start_vault
if unseal 2> unseal.err; then echo "FAIL: a rolled-back vault unsealed"; exit 1; fi
cat unseal.err
grep -q "rolled back" unseal.err || { echo "FAIL: not refused as rolled back"; exit 1; }
grep -q "the database was rolled back" serve.log || { echo "FAIL: no reason in the vault's log"; exit 1; }
stop_vault

echo "--- current data, collector down: refused"
$SUDO rm -rf data
$SUDO mv data.new data
stop_collector
start_vault
if unseal 2> unseal.err; then echo "FAIL: unsealed with no witness reachable"; exit 1; fi
cat unseal.err
grep -q "no rollback witness" unseal.err || { echo "FAIL: not refused for want of a witness"; exit 1; }

echo "--- collector back: unseals"
start_collector
unseal
"$B/vaultctl" status
echo "m6-rollback: PASS"
