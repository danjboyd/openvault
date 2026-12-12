#!/bin/sh
# M6 piece 3 drill (docs/m6-plan.md): a primary replicates every write to
# a standby before confirming it. With the standby down, writes are
# refused (no standby, no write) and the primary keeps serving; with it
# back, the next write catches it up; both hold the same signed root,
# byte for byte. Then the takeover: the primary is killed in the middle
# of a stream of writes, two admins promote the standby, every write the
# primary confirmed is there, the new primary takes writes and its audit
# log verifies, and the old primary, back, can no longer write.
#   sh tools/m6-replicate/run.sh target/release
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m6rep.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17653
SPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

stop_node() { # data dir (not "stop": an alias in ksh)
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.5
    done
}
cleanup() {
    rc=$?
    set +e
    stop_node data
    stop_node sdata
    if [ "$rc" != 0 ]; then echo "--- primary.log"; cat primary.log; echo "--- standby.log"; cat standby.log; fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -R 127.0.0.1:$SPORT $DEV >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby $DEV >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal || return 1
    done
}

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 > init.out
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
echo "--- backup now and verify on the primary"
"$B/vaultctl" backup now
"$B/vaultctl" backup verify
$SUDO ls "$W/data/backup" | grep -q '\.ovb$' || { echo "FAIL: no backup bundle"; exit 1; }
"$B/vaultctl" status | tee st.out
grep -q "standby=current" st.out || { echo "FAIL: the primary doesn't show its standby current"; exit 1; }
pc=$(sed 's/.*counter=\([0-9]*\).*/\1/' st.out)
OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1 "$B/vaultctl" status | tee sst.out
grep -q "role=standby" sst.out || { echo "FAIL: the standby doesn't say so"; exit 1; }
grep -q "counter=$pc " sst.out || grep -q "counter=$pc\$" sst.out || { echo "FAIL: the standby isn't at the primary's counter $pc"; exit 1; }

echo "--- standby down: refused, and the primary keeps serving"
stop_node sdata
if printf 'x' | "$B/vaultctl" put app/c 2> put.err; then echo "FAIL: a write with no standby"; exit 1; fi
cat put.err
"$B/vaultctl" status | tee st.out
grep -q "^unsealed" st.out || { echo "FAIL: the primary stopped serving"; exit 1; }
grep -q "standby=behind" st.out || { echo "FAIL: the primary doesn't show its standby behind"; exit 1; }

echo "--- the standby back: the next write catches it up"
start_standby
printf 'four' | "$B/vaultctl" put app/c
printf 'five' | "$B/vaultctl" put app/d
"$B/vaultctl" status | grep -q "standby=current" || { echo "FAIL: not current after catch-up"; exit 1; }

echo "--- the standby serves no secrets"
if OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1 "$B/vaultctl" list 2> ls.err; then echo "FAIL: the standby listed secrets"; exit 1; fi
cat ls.err
grep -q "not available" ls.err || { echo "FAIL: the standby refused for another reason"; exit 1; }

stop_node data
stop_node sdata
$SUDO cmp data/root sdata/root || { echo "FAIL: the standby's root differs"; exit 1; }
echo "both at root $($SUDO od -An -tx1 -N8 data/root | tr -d ' ')..."

echo "--- takeover: the primary dies in the middle of writes"
start_standby
start_primary
unseal
: > confirmed
( i=0; while [ $i -lt 400 ]; do
    i=$((i + 1))
    if printf 'v%s' $i | "$B/vaultctl" put load/k$i 2>/dev/null >/dev/null; then echo load/k$i >> confirmed; fi
  done ) &
LOAD=$!
sleep 3
$SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/data( |\$)" || true
wait $LOAD || true
stop_node data
echo "$(wc -l < confirmed) writes confirmed before the kill"
[ -s confirmed ] || { echo "FAIL: no write confirmed before the kill"; exit 1; }

echo "--- promote the standby: unseal, then two admins"
export OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1
unseal
if "$B/vaultctl" promote 2> promote.err; then echo "FAIL: one admin promoted"; exit 1; fi
cat promote.err
grep -q "second admin" promote.err || { echo "FAIL: not asked for a second admin"; exit 1; }
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" promote
"$B/vaultctl" list load/ | cut -f1 | sort > held
sort confirmed > want
missing=$(( $(comm -23 want held | wc -l) ))  # (BSD wc pads)
[ "$missing" = 0 ] || { echo "FAIL: $missing confirmed writes missing after takeover"; comm -23 want held | head; exit 1; }
echo "every confirmed write is on the new primary ($(wc -l < held) held)"
printf 'after' | "$B/vaultctl" put app/after
"$B/vaultctl" audit verify

echo "--- the old primary, back, can no longer write"
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost
start_primary
unseal
if printf 'x' | "$B/vaultctl" put app/split 2> split.err; then echo "FAIL: the old primary wrote after the takeover"; exit 1; fi
cat split.err
stop_node data
stop_node sdata
echo "--- restarted with --standby by mistake, the new primary stays primary"
start_standby
grep -q "was promoted" standby.log || { echo "FAIL: the promoted vault took --standby"; exit 1; }
stop_node sdata

echo "--- re-seed (docs/runbooks/standby.md): the old primary becomes the new one's standby"
# The new primary takes its own node certificate, from init -S.
$SUDO cp out/standby-node.crt sdata/node.crt
$SUDO cp out/standby-node.key sdata/node.key
# The old primary's data is discarded (it may hold writes nobody
# confirmed); it starts again from a copy of the new primary's, with
# its own server certificate, no node key and no "promoted" marker.
$SUDO mv data data.old
$SUDO cp -a sdata data
$SUDO rm -f data/node.crt data/node.key data/promoted
$SUDO cp data.old/tls.crt data.old/tls.key data/
$SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N --standby $DEV >> $W/reseed-standby.log 2>&1 < /dev/null &"
$SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N -R 127.0.0.1:$PORT $DEV >> $W/reseed-primary.log 2>&1 < /dev/null &"
sleep 2
export OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1
unseal
printf 'reseeded' | "$B/vaultctl" put app/reseeded
"$B/vaultctl" status | tee st.out
grep -q "standby=current" st.out || { echo "FAIL: the re-seeded standby is not current"; cat reseed-primary.log reseed-standby.log; exit 1; }
stop_node sdata
stop_node data
$SUDO cmp data/root sdata/root || { echo "FAIL: the re-seeded standby's root differs"; exit 1; }
echo "re-seeded standby at the new primary's root"
echo "m6-replicate: PASS"
