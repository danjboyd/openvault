#!/bin/sh
# M6 piece 3 drill (docs/m6-plan.md): a primary replicates every write to
# a standby before confirming it. With the standby down, writes are
# refused (no standby, no write) and the primary keeps serving; with it
# back, the next write catches it up. At the end both hold the same
# signed root, byte for byte.
#   sh tools/m6-replicate/run.sh target/release
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m6rep.XXXXXX)
PORT=17653
SPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

stop() { # data dir
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.5
    done
}
cleanup() {
    rc=$?
    set +e
    stop data
    stop sdata
    if [ "$rc" != 0 ]; then echo "--- primary.log"; cat primary.log; echo "--- standby.log"; cat standby.log; fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -N -R 127.0.0.1:$SPORT $DEV >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -N --standby $DEV >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal || return 1
    done
}

"$B/vaultctl" keygen alice >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -o "$W/out" -S 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key

echo "--- the standby: a copy of the initialised directory, its own certificate"
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
start_standby
start_primary
unseal

echo "--- writes reach both"
printf 'one' | "$B/vaultctl" put app/a
printf 'two' | "$B/vaultctl" put app/b
printf 'three' | "$B/vaultctl" rotate app/a

echo "--- standby down: refused, and the primary keeps serving"
stop sdata
if printf 'x' | "$B/vaultctl" put app/c 2> put.err; then echo "FAIL: a write with no standby"; exit 1; fi
cat put.err
"$B/vaultctl" status | grep -q unsealed || { echo "FAIL: the primary stopped serving"; exit 1; }

echo "--- the standby back: the next write catches it up"
start_standby
printf 'four' | "$B/vaultctl" put app/c
printf 'five' | "$B/vaultctl" put app/d

echo "--- the standby serves no secrets"
if OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1 "$B/vaultctl" list 2> ls.err; then echo "FAIL: the standby listed secrets"; exit 1; fi
cat ls.err
grep -q "not available" ls.err || { echo "FAIL: the standby refused for another reason"; exit 1; }

stop data
stop sdata
$SUDO cmp data/root sdata/root || { echo "FAIL: the standby's root differs"; exit 1; }
echo "both at root $($SUDO od -An -tx1 -N8 data/root | tr -d ' ')..."
echo "m6-replicate: PASS"
