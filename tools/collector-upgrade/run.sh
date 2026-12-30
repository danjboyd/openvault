#!/bin/sh
# The audit collector across the upgrade from 0.0.2 to 0.0.3, in the order
# a deployment goes, with the vaults' unseals depending on it (-L without
# -N: the collector is the rollback witness).
#   1. Everything on OLD (0.0.2): a primary and a standby ship to an OLD
#      collector, which holds one chain.
#   2. The collector is upgraded first: NEW opens OLD's store as chain 0,
#      the OLD vaults keep shipping to it, and a restarted OLD primary
#      unseals past its witness.
#   3. The standby gets NEW: it ships its own log as a branch (audit/log.1)
#      and reports `current`.
#   4. The primary gets NEW: it goes on along chain 0, unseals past the
#      witness, reports `current`; audit/witness holds the newest root;
#      both chains verify.
#   5. The collector rolled back to OLD: it reads chain 0 (and ignores the
#      branch and audit/witness); the NEW primary falls back to the old
#      requests, keeps shipping, and unseals past it.
#   6. NEW again: both chains open, nothing was lost, and the standby goes
#      on along its branch.
#   sh tools/collector-upgrade/run.sh OLD NEW
# OLD and NEW are directories holding vaultd, vaultctl and vault-collect.
# Throwaway vaults, made-up secrets, loopback only. Needs doas or sudo.
# OV_TMP sets where the work folder goes (default /tmp).
set -eu
OLD=$(cd "${1:?OLD dir (0.0.2)}" && pwd)
NEW=$(cd "${2:?NEW dir (0.0.3)}" && pwd)
W=$(mktemp -d "${OV_TMP:-/tmp}/ov-collup.XXXXXX")
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17873
SPORT=$((PORT + 1))
CPORT=$((PORT + 2))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
stop_node() { # data dir
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in $(seq 1 20); do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.5
    done
}
stop_collector() {
    $SUDO pkill -TERM -f "vault-collect -d $W/coll " 2>/dev/null || true
    for _ in $(seq 1 20); do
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
        for f in primary standby collect; do echo "--- $f.log"; tail -30 $f.log; done
    fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

collector() { # BIN
    stop_collector
    $SUDO sh -c "nohup $1/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU $DEV >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
}
primary() { # BIN: the witness must answer (no -N)
    stop_node data
    $SUDO sh -c "nohup $1/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -R 127.0.0.1:$SPORT -L 127.0.0.1:$CPORT $DEV >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
standby() { # BIN
    stop_node sdata
    $SUDO sh -c "nohup $1/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -L 127.0.0.1:$CPORT $DEV >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
}
unseal() { # VAULTCTL [ADDR NAME]
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' |
            OPENVAULT_ADDR=${2:-$OPENVAULT_ADDR} OPENVAULT_NAME=${3:-$OPENVAULT_NAME} "$1" unseal >/dev/null || return 1
    done
}
counter() { "$NEW/vaultctl" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p'; }
check() { # chain file: vaultctl's line
    $SUDO cat "coll/audit/$1" > check.log
    "$NEW/vaultctl" audit check check.log
}
last_root() { sed -n 's/.*last root \([0-9]*\).*/\1/p'; }
wait_root() { # chain file, counter
    for _ in $(seq 1 60); do
        r=$(check "$1" 2>/dev/null | last_root)
        [ -n "$r" ] && [ "$r" -ge "$2" ] && return 0
        sleep 0.5
    done
    fail "the collector's $1 is at root '${r:-}', want $2"
}
state() { $SUDO cat "$W/$1/audit/ship-state" 2>/dev/null | cut -d' ' -f1; }
want_state() { # data dir, state
    for _ in $(seq 1 90); do [ "$(state "$1")" = "$2" ] && return 0; sleep 1; done
    fail "$1: ship-state is '$(state "$1")', want $2"
}
write() { # how many
    for i in $(seq 1 "$1"); do printf 'v%s' "$i" | "$NEW/vaultctl" put "app/k$i" >/dev/null; done
}
witnessed() { # log, since line: the last unseal passed the witness
    # The keeper's line can reach the log just after the unseal returns.
    for _ in $(seq 1 20); do
        tail -n "+$2" "$1" | grep -Eq "witness .*(ok|has seen no root)" && break
        sleep 0.5
    done
    tail -n "+$2" "$1" | grep -Eq "witness .*(ok|has seen no root)" \
        || fail "no witness check in $1 since line $2"
    if tail -n "+$2" "$1" | grep -Eq "rolled back|replaced"; then
        fail "a witness refusal in $1"
    fi
}
lines() { wc -l < "$1" | tr -d ' '; }

echo "== 1: everything on OLD"
"$OLD/vaultctl" keygen alice >/dev/null
"$OLD/vaultctl" keygen bob >/dev/null
$SUDO "$OLD/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki \
    -o "$W/out" -S 127.0.0.1 -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key OPENVAULT_KEEPER=$W/out/keeper.pub
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
$SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
touch primary.log standby.log collect.log
collector "$OLD"
standby "$OLD"
primary "$OLD"
unseal "$OLD/vaultctl"
write 5
c=$(counter)
wait_root log "$c"
ok "OLD collector, OLD vaults: chain 0 through root $c"

echo "== 2: the collector gets NEW first"
collector "$NEW"
grep -q "branch" collect.log && fail "NEW opened OLD's store with a branch: $(tail -1 collect.log)"
write 2
c=$(counter)
wait_root log "$c"
ok "NEW opens OLD's store as chain 0 ($(tail -1 collect.log | cut -c1-60)); OLD vaults ship on"
l=$(lines primary.log)
primary "$OLD"
unseal "$OLD/vaultctl"
witnessed primary.log "$l"
ok "a restarted OLD primary unseals past the NEW collector"

echo "== 3: the standby gets NEW"
standby "$NEW"
unseal "$NEW/vaultctl" 127.0.0.1:$SPORT 127.0.0.1
write 1
want_state sdata current
$SUDO test -f coll/audit/log.1 || fail "no branch for the NEW standby"
ok "the NEW standby ships its own log as a branch (log.1) and is current"

echo "== 4: the primary gets NEW"
l=$(lines primary.log)
primary "$NEW"
unseal "$NEW/vaultctl"
witnessed primary.log "$l"
write 3
c=$(counter)
wait_root log "$c"
want_state data current
$SUDO test -f coll/audit/witness || fail "no audit/witness"
ok "the NEW primary unseals past the witness, goes on along chain 0 (root $c), is current; audit/witness kept"
r0=$(check log) || fail "chain 0: $r0"
r1=$(check log.1) || fail "chain 1: $r1"
ok "both chains verify: chain 0 $(echo "$r0" | cut -c1-50); chain 1 $(echo "$r1" | cut -c1-50)"

echo "== 5: the collector rolled back to OLD"
l=$(lines primary.log)
collector "$OLD"
write 2
c=$(counter)
wait_root log "$c"
tail -n "+$l" primary.log | grep -q "one chain only (0.0.2)" \
    || fail "the NEW primary didn't say it fell back to the old requests"
l=$(lines primary.log)
primary "$NEW"
unseal "$NEW/vaultctl"
witnessed primary.log "$l"
ok "OLD collector again: it reads chain 0, the NEW primary falls back and ships on (root $c), unseals past it"

echo "== 6: NEW again"
collector "$NEW"
write 1
c=$(counter)
wait_root log "$c"
want_state data current
want_state sdata current
grep -q "and 1 branch" collect.log || fail "NEW didn't reopen the branch: $(tail -1 collect.log)"
check log.1 > /dev/null || fail "chain 1 after the rollback: $(check log.1)"
ok "NEW reopens both chains (root $c on chain 0); both nodes current; the branch still verifies"
echo "collector-upgrade: PASS ($n checks)"
