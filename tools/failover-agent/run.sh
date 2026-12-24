#!/bin/sh
# Failover, seen from a host: an enrolled agent reads a secret from the
# primary; the primary dies; two admins promote the standby. What does the
# host see?
#   1. Its cached copy keeps being served while the primary is gone (lease).
#   2. Pointed at the promoted standby's name, the same enrollment (same
#      client certificate) works: a new secret written after the takeover is
#      served, and a rotation reaches it.
#   3. Pointed at the standby's address but still naming the old primary,
#      TLS refuses: the server name must change too (docs/runbooks/standby.md).
#   4. Revoked, the host loses its cached copies and can't reconnect.
#   5. Given both nodes (-H primary,standby -N name1,name2), the running
#      agent moves to the promoted standby by itself: no repoint, no restart.
#   sh tools/failover-agent/run.sh target/release
# Needs sudo or doas (vaultd as root, for memory locking) and a C compiler.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
R=$(cd "$(dirname "$0")/../m2-smoke" && pwd)
W=$(mktemp -d /tmp/ov-failover.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17683
SPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
AGENT=
cd "$W"
fail() { echo "FAIL: $*"; exit 1; }
stop_node() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.5
    done
}
stop_agent() { [ -n "$AGENT" ] && kill "$AGENT" 2>/dev/null; AGENT=; sleep 0.5; }
cleanup() {
    rc=$?
    set +e
    stop_agent
    stop_node data
    stop_node sdata
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log agent.log; do echo "--- $f"; tail -30 "$f" 2>/dev/null; done
    fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -D >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal >/dev/null || return 1
    done
}
start_agent() { # ADDR NAME
    rm -f "$W/run/agent.sock"
    nohup "$B/vault-agent" -H "$1" -N "$2" -c "$W/out/ca.crt" -d "$W/agent" -s "$W/run/agent.sock" run -D >> agent.log 2>&1 < /dev/null &
    AGENT=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$W/run/agent.sock" ] && break; sleep 0.5; done
    sleep 1
}
as_bob() { OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$@"; }

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
# The primary is "localhost"; the standby has its own name, "127.0.0.1".
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
start_standby
start_primary
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
unseal

echo "== a host enrolled with the primary reads a secret"
case $(uname) in
OpenBSD) LIBS="-lc -lm -lutil -lexecinfo -lpthread -lc++abi" ;;
*) LIBS="-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc" ;;
esac
cc -O2 -I"$R/../../crates/client-ffi/include" -o fetch "$R/fetch.c" "$B/libvaultclient.a" $LIBS
ME=$(id -un)
APP=""; [ "$(uname)" = Linux ] && APP=" app \"$W/fetch\""
cat > policy.conf <<P
secret "app/key" {
    allow host web01 account "$ME"$APP tier T3
    lease soft 10m hard 1h
}
secret "app/new" {
    allow host web01 account "$ME"$APP tier T3
}
P
"$B/vaultctl" policy policy.conf > op.out
as_bob "$B/vaultctl" approve -y "$(awk '$1=="op"{print $2}' op.out)" >/dev/null
printf 'one' | "$B/vaultctl" put app/key >/dev/null
"$B/vaultctl" enroll web01 T3 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out)
awk '$1=="code"{print $2}' enroll.out | "$B/vault-agent" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" -d "$W/agent" enroll "$ID" > ae.out
"$B/vaultctl" enroll approve "$ID" "$(awk '/^key fingerprint:/{print $3}' ae.out)" web01 T3 >/dev/null
mkdir -p run
# Both nodes, primary first: the agent finds whichever serves (item 5).
start_agent 127.0.0.1:$PORT,127.0.0.1:$SPORT localhost,127.0.0.1
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
./fetch app/key | tee f1.out
grep -q "len=3" f1.out || fail "first fetch"
"$B/vaultctl" status | grep -q "standby=current" || fail "the standby isn't current"

echo "== the primary dies"
t0=$(date +%s)
$SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/data( |\$)" || true
stop_node data
sleep 1
if ./fetch app/key > f2.out 2>&1; then
    echo "1. cached copy still served with the primary gone: $(cat f2.out | tr '\n' ' ')"
else
    fail "the cached copy wasn't served with the primary gone: $(cat f2.out)"
fi
./fetch app/new > f3.out 2>&1 && fail "a secret never fetched was served with no vault"
echo "   a secret never fetched isn't: $(tail -1 f3.out)"

echo "== two admins promote the standby"
export OPENVAULT_ADDR=127.0.0.1:$SPORT OPENVAULT_NAME=127.0.0.1
unseal
"$B/vaultctl" promote 2>/dev/null && fail "one admin promoted"
as_bob "$B/vaultctl" promote >/dev/null
t1=$(date +%s)
echo "   promoted $((t1 - t0)) s after the kill (machine time; people take longer)"
printf 'two' | "$B/vaultctl" put app/new >/dev/null

echo "== 5. the same agent, never restarted, given both nodes"
t2=$(date +%s); ok=
for _ in $(seq 1 90); do
    if ./fetch app/new > f9.out 2>&1; then ok=1; break; fi
    sleep 1
done
[ -n "$ok" ] || fail "the agent didn't move to the promoted standby by itself: $(tail -1 f9.out)"
grep -q "len=3" f9.out || fail "wrong value from the promoted standby"
echo "   served by the promoted standby $(( $(date +%s) - t2 )) s after promotion, with no repoint or restart"

echo "== 3. the agent at the standby's address, still naming the old primary"
stop_agent
start_agent 127.0.0.1:$SPORT localhost
if ./fetch app/new > f4.out 2>&1; then fail "served through a certificate for another name"; fi
echo "   refused, as it must be: $(tail -1 f4.out)"
grep -q "certificate\|name\|TLS\|tls" agent.log && echo "   agent log: $(grep -i 'certificate\|name\|tls' agent.log | tail -1 | cut -c1-120)"

echo "== 2. the agent pointed at the standby by its own name: same enrollment"
stop_agent
start_agent 127.0.0.1:$SPORT 127.0.0.1
./fetch app/new | tee f5.out
grep -q "len=3" f5.out || fail "the promoted standby didn't serve the enrolled host"
printf 'three!' | "$B/vaultctl" rotate app/key >/dev/null
sleep 0.5
./fetch app/key | tee f6.out
grep -q "len=6" f6.out || fail "the rotation didn't reach the agent through the new primary"
echo "   the same enrollment works against the promoted standby; a rotation reaches it"

echo "== 4. revoke the host: it loses even its cached copies"
"$B/vaultctl" revoke "$ID" >/dev/null
sleep 1
if ./fetch app/key > f7.out 2>&1; then fail "a revoked host was still served: $(cat f7.out)"; fi
echo "   cached copy gone after revoke: $(tail -1 f7.out)"
stop_agent
start_agent 127.0.0.1:$SPORT 127.0.0.1
if ./fetch app/new > f8.out 2>&1; then fail "a revoked host reconnected and was served"; fi
echo "   reconnecting doesn't help: $(tail -1 f8.out)"
echo "failover-agent: PASS"
