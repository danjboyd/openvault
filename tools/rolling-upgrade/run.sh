#!/bin/sh
# Rolling upgrade of a two-server vault, with no interruption for hosts,
# and back again. Throwaway vault, made-up secrets, loopback only.
#   sh tools/rolling-upgrade/run.sh OLD NEW
# OLD and NEW each hold vaultd, vaultctl, vault-agent and vault-collect
# (NEW is a target/release dir, with libvaultclient.a). Needs sudo or doas
# and a C compiler.
#
# The vault runs as live: a primary, a standby, the collector as the
# rollback witness (-L), and an enrolled agent. A host fetches its secret
# through the agent every 0.2 s for the whole drill, and an admin writes
# every second. The roll goes in the runbook's order (docs/runbooks/
# upgrade.md): collector, standby, primary, agent; then the vault goes
# back the same way (primary, standby, collector), hosts keeping the new
# agent.
# Pass means:
#   - no fetch fails, from the first step to the last (the agent's cache
#     carries hosts over the primary's restart);
#   - no acknowledged write is lost, and the standby is current after each
#     step;
#   - every unseal passes the witness, and the collector's chains verify.
# It prints how long writes paused at each primary restart (a live
# restart adds the time the shareholders take to unseal).
set -eu
OLD=$(cd "${1:?OLD dir}" && pwd)
NEW=$(cd "${2:?NEW dir}" && pwd)
R=$(cd "$(dirname "$0")/../m2-smoke" && pwd)
W=$(mktemp -d "${OV_TMP:-/tmp}/ov-roll.XXXXXX")
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17733
SPORT=$((PORT + 1))
CPORT=$((PORT + 2))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
AGENT=; FETCHER=; WRITER=
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
stop_node() { # DIR
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in $(seq 1 40); do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.25
    done
    fail "vaultd in $1 didn't stop"
}
stop_collector() {
    $SUDO pkill -TERM -f "vault-collect -d $W/coll " 2>/dev/null || true
    for _ in $(seq 1 40); do
        pgrep -f "vault-collect -d $W/coll " >/dev/null || return 0
        sleep 0.25
    done
    fail "vault-collect didn't stop"
}
stop_agent() { if [ -n "$AGENT" ]; then kill "$AGENT" 2>/dev/null || true; wait "$AGENT" 2>/dev/null || true; fi; AGENT=; }
stop_loops() {
    for p in $FETCHER $WRITER; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
    FETCHER=; WRITER=
}
cleanup() {
    rc=$?
    set +e
    stop_loops
    stop_agent
    stop_node data
    stop_node sdata
    stop_collector
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log collect.log agent.log fetches; do echo "--- $f"; tail -20 "$f" 2>/dev/null; done
    fi
    if [ -n "${ROLL_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

collector() { # BIN
    k=$(grep -c "^vault-collect: .* entries" collect.log 2>/dev/null || true)
    $SUDO sh -c "nohup $1/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU -D >> $W/collect.log 2>&1 < /dev/null &"
    for _ in $(seq 1 40); do
        [ "$(grep -c "^vault-collect: .* entries" collect.log 2>/dev/null || true)" -gt "${k:-0}" ] && return 0
        sleep 0.25
    done
    fail "vault-collect ($1) didn't start: $(tail -1 collect.log)"
}
primary() { # BIN
    $SUDO sh -c "nohup $1/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
}
standby() { # BIN
    $SUDO sh -c "nohup $1/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -L 127.0.0.1:$CPORT --standby -D >> $W/standby.log 2>&1 < /dev/null &"
}
wait_up() { # VAULTCTL ADDR NAME
    for _ in $(seq 1 80); do
        OPENVAULT_ADDR=$2 OPENVAULT_NAME=$3 "$1" status >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
unseal() { # VAULTCTL [ADDR NAME]
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' |
            OPENVAULT_ADDR=${2:-$OPENVAULT_ADDR} OPENVAULT_NAME=${3:-$OPENVAULT_NAME} "$1" unseal >/dev/null || return 1
    done
}
agent() { # BIN
    rm -f "$W/run/agent.sock"
    nohup "$1/vault-agent" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" -d "$W/agent" -s "$W/run/agent.sock" run -D >> agent.log 2>&1 < /dev/null &
    AGENT=$!
    for _ in $(seq 1 40); do [ -S "$W/run/agent.sock" ] && return 0; sleep 0.25; done
    fail "the agent ($1) didn't start"
}
current() { # VAULTCTL
    for _ in $(seq 1 40); do
        "$1" status 2>/dev/null | grep -q "standby=current" && return 0
        sleep 0.5
    done
    return 1
}
fetches() { awk '{t++} $2!="ok"{f++} END{printf "%d fetches, %d failed", t, f}' fetches; }
fetch_failures() { awk '$2!="ok"{f++} END{print f+0}' fetches; }
witness_ok() { # what
    bad="witness .*(rolled back|was replaced|doesn't verify)|no rollback witness"
    if grep -qE "$bad" primary.log; then fail "$1: $(grep -E "$bad" primary.log | tail -1)"; fi
    seen=$(grep -cE "witness .*(: ok|has seen no root)" primary.log || true)
    [ "$seen" -gt "${wseen:-0}" ] || fail "$1: no witness check at unseal"
    wseen=$seen
}
# A primary restart on BIN: stop, start, unseal; print how long writes paused.
restart_primary() { # BIN
    stop_node data
    primary "$1"
    wait_up "$1/vaultctl" "$OPENVAULT_ADDR" localhost || fail "the primary ($1) didn't start"
    unseal "$1/vaultctl" || fail "unseal on $1"
}
# The longest run of failed writes, in seconds.
write_gap() { tail -n +"${1:-1}" writes | awk '$2!="ok"{if(!s)s=$1; e=$1} $2=="ok"{if(s){g=e-s+1; if(g>m)m=g; s=0}} END{print m+0}' writes; }

echo "== the old release, as live: primary, standby, collector (-L), an enrolled agent"
"$OLD/vaultctl" keygen alice >/dev/null
"$OLD/vaultctl" keygen bob >/dev/null
$SUDO "$OLD/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki \
    -o "$W/out" -S 127.0.0.1 -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
$SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
# As live: the primary's log is the collector's first chain (audit/log),
# so it starts and ships before the standby does. (A 0.0.2 collector has
# one chain, and an empty one goes to whichever node ships first.)
collector "$OLD"
primary "$OLD"
wait_up "$OLD/vaultctl" "$OPENVAULT_ADDR" localhost || fail "the primary didn't start"
unseal "$OLD/vaultctl"
witness_ok "first unseal"
for _ in $(seq 1 40); do $SUDO test -s coll/audit/log && break; sleep 0.25; done
$SUDO test -s coll/audit/log || fail "the primary's log didn't reach the collector"
standby "$OLD"
wait_up "$OLD/vaultctl" 127.0.0.1:$SPORT 127.0.0.1 || fail "the standby didn't start"
case $(uname) in
OpenBSD) LIBS="-lc -lm -lutil -lexecinfo -lpthread -lc++abi" ;;
*) LIBS="-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc" ;;
esac
cc -O2 -I"$R/../../crates/client-ffi/include" -o fetch "$R/fetch.c" "$NEW/libvaultclient.a" $LIBS
ME=$(id -un)
APP=""; [ "$(uname)" = Linux ] && APP=" app \"$W/fetch\""
{
    printf 'secret "app/key" {\n    allow host web01 account "%s"%s tier T3\n}\n' "$ME" "$APP"
    printf 'secret "admin/counter" {\n}\n'
} > policy.conf
"$OLD/vaultctl" policy policy.conf > op.out
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$OLD/vaultctl" approve -y "$(awk '$1=="op"{print $2}' op.out)" >/dev/null
printf 'one' | "$OLD/vaultctl" put app/key >/dev/null
"$OLD/vaultctl" enroll web01 T3 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out)
awk '$1=="code"{print $2}' enroll.out | "$OLD/vault-agent" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" -d "$W/agent" enroll "$ID" > ae.out
"$OLD/vaultctl" enroll approve "$ID" "$(awk '/^key fingerprint:/{print $3}' ae.out)" web01 T3 >/dev/null
mkdir -p run
agent "$OLD"
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
for _ in $(seq 1 30); do ./fetch app/key 2>/dev/null | grep -q "len=3" && break; sleep 0.5; done
./fetch app/key | grep -q "len=3" || fail "the first fetch"
current "$OLD/vaultctl" || fail "old standby not current"
ok "old release: the agent fetches, the standby is current, the primary passed the witness"

# The host: a fetch every 0.2 s, for the whole drill.
(
    while :; do
        out=$(./fetch app/key 2>&1 | tr '\n' ' ')
        case "$out" in *len=3*) r=ok ;; *) r="FAIL $out" ;; esac
        echo "$(date +%s) $r"
        sleep 0.2
    done
) > fetches 2>/dev/null &
FETCHER=$!
# The admin: a write every second; acknowledged values are recorded.
VC=$OLD/vaultctl
echo "$VC" > vc
(
    i=0
    while :; do
        i=$((i + 1))
        if printf 'w%s' "$i" | "$(cat vc)" put admin/counter >/dev/null 2>&1; then
            echo "$(date +%s) ok $i"
        else
            echo "$(date +%s) FAIL $i"
        fi
        sleep 1
    done
) > writes 2>/dev/null &
WRITER=$!
sleep 3

echo "== step 1: the collector gets the new release"
stop_collector
collector "$NEW"
sleep 2
ok "new collector up ($(fetches))"

echo "== step 2: the standby gets the new release"
stop_node sdata
standby "$NEW"
wait_up "$NEW/vaultctl" 127.0.0.1:$SPORT 127.0.0.1 || fail "the new standby didn't start"
unseal "$NEW/vaultctl" 127.0.0.1:$SPORT 127.0.0.1
current "$OLD/vaultctl" || fail "a new standby doesn't follow the old primary"
ok "new standby is current behind the old primary ($(fetches))"

echo "== step 3: the primary gets the new release"
from=$(($(wc -l < writes) + 1))
restart_primary "$NEW"
echo "$NEW/vaultctl" > vc
witness_ok "the new primary's unseal"
current "$NEW/vaultctl" || fail "the new primary doesn't replicate to the new standby"
sleep 2; up_gap=$(write_gap "$from")
ok "new primary unsealed, passed the witness, standby current; writes paused at most ${up_gap}s ($(fetches))"

echo "== step 4: the host gets the new agent"
stop_agent
agent "$NEW"
sleep 3
ok "new agent serving ($(fetches))"
[ "$(fetch_failures)" = 0 ] || fail "fetches failed during the upgrade: $(fetches); first: $(awk '$2!="ok"{print; exit}' fetches)"
ok "upgrade done with no failed fetch: $(fetches)"

# The vault goes back; hosts keep the new agent, which serves an old vault
# (tools/compat-drill checks that too). An agent from before 0.0.3 refuses
# a fetch that arrives in the second it restarts, so rolling agents back
# is its own step, taken only if the new agent is the problem.
echo "== rollback: primary, standby, collector back to the old release (hosts keep the new agent)"
from=$(($(wc -l < writes) + 1))
restart_primary "$OLD"
echo "$OLD/vaultctl" > vc
witness_ok "the rolled-back primary's unseal"
current "$OLD/vaultctl" || fail "the old primary doesn't replicate to the new standby"
sleep 2; down_gap=$(write_gap "$from")
ok "old primary opens the new one's data, passes the witness; writes paused at most ${down_gap}s ($(fetches))"
stop_node sdata
standby "$OLD"
wait_up "$OLD/vaultctl" 127.0.0.1:$SPORT 127.0.0.1 || fail "the old standby didn't start"
unseal "$OLD/vaultctl" 127.0.0.1:$SPORT 127.0.0.1
current "$OLD/vaultctl" || fail "the old standby doesn't follow after the rollback"
ok "old standby current ($(fetches))"
stop_collector
collector "$OLD"
sleep 2
ok "old collector opens the new one's store ($(fetches))"

echo "== the end: every write kept, every chain verifies, no fetch failed"
sleep 3
stop_loops
[ "$(fetch_failures)" = 0 ] || fail "fetches failed: $(fetches); first: $(awk '$2!="ok"{print; exit}' fetches)"
acked=$(awk '$2=="ok"' writes | wc -l | tr -d ' ')
tried=$(wc -l < writes | tr -d ' ')
# Each acknowledged write is one version; a write whose answer was lost in
# a restart may have committed too, so the version is at least the
# acknowledged count and at most the attempts.
got=$("$OLD/vaultctl" list | awk -F'\t' '$1=="admin/counter"{print $2}')
[ -n "$got" ] || fail "admin/counter is gone"
[ "$got" -ge "$acked" ] && [ "$got" -le "$tried" ] || fail "admin/counter at version $got, $acked writes acknowledged of $tried"
c=$("$OLD/vaultctl" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p')
best=
for f in $($SUDO sh -c "ls $W/coll/audit/ | grep -E '^log(\\.[0-9]+)?\$'"); do
    $SUDO cat "coll/audit/$f" > check.log
    out=$("$OLD/vaultctl" audit check check.log 2>&1) || fail "collector chain $f: $out"
    k=$(echo "$out" | sed -n 's/.*last root \([0-9]*\).*/\1/p')
    [ -n "$k" ] && { [ -z "$best" ] || [ "$k" -gt "$best" ]; } && best=$k
done
[ -n "$best" ] && [ "$best" -ge "$c" ] || fail "the collector's newest root ${best:-none} is behind the primary's $c"
"$OLD/vaultctl" audit verify >/dev/null || fail "the primary's audit chain"
ok "every acknowledged write kept: version $got after $acked acknowledged of $tried tried; collector chains verify, newest root $best"
echo "== hosts: $(fetches). Writes paused at most ${up_gap}s on the upgrade, ${down_gap}s on the rollback (plus the shareholders' unseal, live)."
echo "rolling-upgrade: PASS ($n checks)"
