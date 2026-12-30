#!/bin/sh
# The audit collector after a standby takeover (docs/collector-after-
# takeover.md; docs/runbooks/standby.md, "The collector after a
# takeover"). A primary and a standby both run with -L to the collector;
# the primary dies; two admins promote the standby. From 0.0.3 (N83) the
# collector keeps the standby's log as a branch, audit/log.1, from the
# start, and the new primary goes on shipping there: nothing else is
# needed. The rest of this note is 0.0.2. Its shipper then
# finds the collector's chain differs from its own log (they part where
# the standby was seeded) and stops sending. The runbook's step: check
# the new primary's counter is at or past the collector's last root, stop
# the collector, move its copy aside, start it again empty. The new
# primary's next retry ships its whole log; later writes follow, and the
# copy verifies. The old copy stays readable as the old history.
#   sh tools/takeover-collector/run.sh target/release [collector-dir]
# collector-dir: where vault-collect comes from, if not target/release
# (a 0.0.2 collector with 0.0.3 vaults, or the other way round).
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
CB=$(cd "${2:-$B}" && pwd)
W=$(mktemp -d /tmp/ov-tocoll.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17863
SPORT=$((PORT + 1))
CPORT=$((PORT + 2))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

fail() { echo "FAIL: $*"; exit 1; }
stop_node() { # data dir
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.5
    done
}
stop_collector() {
    $SUDO pkill -TERM -f "vault-collect -d $W/coll " 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vault-collect -d $W/coll " >/dev/null || return 0
        sleep 0.5
    done
}
cleanup() {
    rc=$?
    set +e
    stop_node data
    stop_node sdata
    stop_collector
    if [ "$rc" != 0 ]; then
        for f in primary standby collect; do echo "--- $f.log"; cat $f.log; done
    fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

start_collector() {
    $SUDO sh -c "nohup $CB/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU $DEV >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
}
start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -R 127.0.0.1:$SPORT -L 127.0.0.1:$CPORT $DEV >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -L 127.0.0.1:$CPORT $DEV >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal || return 1
    done
}
audit_check() { # copy of a log; prints vaultctl's line
    $SUDO cat "$1" > check.log
    "$B/vaultctl" audit check check.log
}
last_root() { sed -n 's/.*last root \([0-9]*\).*/\1/p'; }
counter() { "$B/vaultctl" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p'; }
# 0.0.3 on: the shipper's state in DATADIR/audit/ship-state (root-metrics
# exports it). Checked when the vault writes it.
ship_state() { $SUDO cat "$W/$1/audit/ship-state" 2>/dev/null | cut -d' ' -f1; }
want_state() { # data dir, state
    [ -n "$STATES" ] || return 0
    for _ in $(seq 1 90); do [ "$(ship_state "$1")" = "$2" ] && return 0; sleep 1; done
    fail "$1: ship-state is '$(ship_state "$1")', want $2"
}
wait_root() { # copy, counter: wait until the copy's last root reaches it
    for _ in $(seq 1 40); do
        r=$(audit_check "$1" 2>/dev/null | last_root)
        [ -n "$r" ] && [ "$r" -ge "$2" ] && return 0
        sleep 0.5
    done
    return 1
}

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki \
    -o "$W/out" -S 127.0.0.1 -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key OPENVAULT_KEEPER=$W/out/keeper.pub

echo "== a primary, a standby, both with -L to the collector"
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
$SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
start_collector
start_standby
start_primary
unseal
for i in 1 2 3 4 5; do printf 'v%s' $i | "$B/vaultctl" put app/k$i >/dev/null; done
c=$(counter)
wait_root coll/audit/log "$c" || fail "the collector didn't reach the primary's counter $c"
echo "   the collector holds the primary's log through root $c"
STATES=; [ -n "$($SUDO ls "$W/data/audit/ship-state" 2>/dev/null)" ] && STATES=1
# 0.0.3 on (N83): the standby's log (the seed, then its own replication
# entries) parts from the primary's, and the collector keeps it as a
# branch, audit/log.1. 0.0.2: the standby can't ship ("ahead").
branched() { $SUDO test -f coll/audit/log.1; }
for _ in $(seq 1 20); do branched && break; sleep 1; done
if [ -n "$STATES" ]; then
    want_state data current
    if branched; then
        want_state sdata current
        echo "   ship-state: both current; the standby's own entries are the collector's chain 1"
    else
        want_state sdata ahead
        echo "   ship-state: primary current, standby ahead (a 0.0.2 collector)"
    fi
else
    echo "   (this vaultd writes no ship-state: state checks skipped)"
fi

echo "== the primary dies; two admins promote the standby"
$SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/data( |\$)" || true
stop_node data
export OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1
unseal
"$B/vaultctl" promote 2>/dev/null && fail "one admin promoted"
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" promote >/dev/null
printf 'after' | "$B/vaultctl" put app/after >/dev/null
nc=$(counter)
echo "   promoted; a write after the takeover, counter $nc"

echo "== after the takeover: 0.0.3 ships on to the standby's chain; 0.0.2 stops"
# As a standby it already said "collector holds N entries, this log M"
# (it writes no entries of its own, N80); what counts is after promotion.
# 0.0.3 on (N83): the new primary goes on shipping to its chain at the
# collector, with no step. 0.0.2: the shipper stops (it retries every
# 60 s) until the runbook step gives the collector a fresh copy.
after_promote() { sed -n '/promoted to primary/,$p' standby.log | grep "rolled back or replaced"; }
if branched; then
    wait_root coll/audit/log.1 "$nc" || fail "the branch didn't reach the new primary's counter $nc"
    printf 'later' | "$B/vaultctl" put app/later >/dev/null
    lc=$(counter)
    wait_root coll/audit/log.1 "$lc" || fail "a later write ($lc) didn't reach the branch"
    audit_check coll/audit/log.1
    echo "   its chain verifies and follows the new primary (root $lc), with no step"
    audit_check coll/audit/log | grep -q "last root $c" \
        || fail "chain 0 changed: $(audit_check coll/audit/log)"
    echo "   chain 0 is still the old primary's history, through root $c"
    want_state sdata current
    [ -z "$STATES" ] || echo "   ship-state: current"
    echo "takeover-collector: PASS"
    exit 0
fi
for _ in $(seq 1 90); do after_promote >/dev/null && break; sleep 1; done
after_promote >/dev/null || fail "no divergence reported in the new primary's log after promotion"
echo "   (a 0.0.2 vault or collector: the shipper stops at the different chain)"
after_promote | tail -1
r=$(audit_check coll/audit/log | last_root)
[ "$r" -lt "$nc" ] || fail "the collector's last root $r already covers the new primary's $nc"
echo "   the collector stays at root $r; the new primary is at $nc"
want_state sdata diverged
[ -z "$STATES" ] || echo "   ship-state: diverged"

echo "== the runbook step: counter check, then a fresh collector copy"
old=$(audit_check coll/audit/log | last_root)
[ "$nc" -ge "$old" ] || fail "the new primary ($nc) is behind the collector ($old): stop, don't reset"
echo "   new primary at $nc, at or past the collector's last root $old: go on"
stop_collector
$SUDO mv coll/audit coll-audit-before-takeover
start_collector
grep -q "vault-collect: 0 entries" collect.log || fail "the restarted collector isn't empty: $(tail -1 collect.log)"

echo "== the next retry ships the new primary's whole log (its backoff is at most 60 s)"
wait_root coll/audit/log "$nc" 2>/dev/null || { sleep 60; wait_root coll/audit/log "$nc"; } \
    || fail "the fresh collector didn't reach the new primary's counter $nc"
printf 'later' | "$B/vaultctl" put app/later >/dev/null
lc=$(counter)
wait_root coll/audit/log "$lc" || fail "a later write ($lc) didn't reach the collector"
audit_check coll/audit/log
echo "   the fresh copy verifies and follows the new primary (root $lc)"
want_state sdata current
[ -z "$STATES" ] || echo "   ship-state: current again"
audit_check coll-audit-before-takeover/log | grep -q "last root $old" \
    || fail "the old copy no longer reads as the old history"
echo "   the old copy still verifies, through root $old"

echo "takeover-collector: PASS"
