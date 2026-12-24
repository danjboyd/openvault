#!/bin/sh
# One service name for both vault nodes, the alternative to naming each node
# (docs/runbooks/standby.md). Made at init: -s localhost,openvault on the
# primary and -S 127.0.0.1,openvault for the standby, so both certificates
# also carry "openvault".
#   1. Admins and agents name the service ("openvault") whichever node they
#      reach.
#   2. An agent given both addresses under the one name moves to the
#      promoted standby by itself.
#   3. A single-address agent (as 0.0.1 is) needs only its address changed
#      after a takeover, not its name: what moving a DNS alias does.
#   4. A node's own name still works, and a name on neither certificate is
#      refused.
#   sh tools/shared-name/run.sh target/release
# Needs sudo or doas and a C compiler.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
R=$(cd "$(dirname "$0")/../m2-smoke" && pwd)
W=$(mktemp -d /tmp/ov-shared.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17703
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
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,openvault -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1,openvault > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
start_standby
start_primary
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=openvault OPENVAULT_CA=$W/out/ca.crt \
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
awk '$1=="code"{print $2}' enroll.out | "$B/vault-agent" -H 127.0.0.1:$PORT -N openvault -c "$W/out/ca.crt" -d "$W/agent" enroll "$ID" > ae.out
"$B/vaultctl" enroll approve "$ID" "$(awk '/^key fingerprint:/{print $3}' ae.out)" web01 T3 >/dev/null
mkdir -p run
echo "== 1. admins and the agent use the service name"
"$B/vaultctl" status | grep -q "standby=current" || fail "the standby isn't current"
OPENVAULT_ADDR=127.0.0.1:$SPORT "$B/vaultctl" status | grep -q "^sealed" || fail "the standby by the service name"
echo "   vaultctl reaches both nodes as \"openvault\""
start_agent 127.0.0.1:$PORT,127.0.0.1:$SPORT openvault,openvault
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
./fetch app/key | grep -q "len=3" || fail "first fetch"
echo "   the agent, enrolled as \"openvault\", fetches"

echo "== the primary dies; two admins promote the standby"
$SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/data( |\$)" || true
stop_node data
export OPENVAULT_ADDR=127.0.0.1:$SPORT
unseal
as_bob "$B/vaultctl" promote >/dev/null 2>&1 || true
"$B/vaultctl" promote >/dev/null 2>&1 || true
"$B/vaultctl" status | grep -q "^unsealed" || fail "the standby isn't serving: $("$B/vaultctl" status 2>&1)"
printf 'two' | "$B/vaultctl" put app/new >/dev/null
echo "   the promoted standby serves as \"openvault\""

echo "== 2. the running agent with both addresses moves by itself"
ok=
for _ in $(seq 1 90); do
    if ./fetch app/new > f2.out 2>&1; then ok=1; break; fi
    sleep 1
done
[ -n "$ok" ] && grep -q "len=3" f2.out || fail "the agent didn't move: $(tail -1 f2.out)"
echo "   served by the promoted standby, same name, no restart"

echo "== 3. a single-address agent: only the address changes"
stop_agent
start_agent 127.0.0.1:$SPORT openvault
./fetch app/new | grep -q "len=3" || fail "single address, shared name"
echo "   -H standby -N openvault: served (a DNS alias moved to the standby does the same)"

echo "== 4. node names still work; other names don't"
stop_agent
start_agent 127.0.0.1:$SPORT 127.0.0.1
./fetch app/new | grep -q "len=3" || fail "the standby's own name"
stop_agent
start_agent 127.0.0.1:$SPORT vault3
if ./fetch app/new > f4.out 2>&1; then fail "served under a name on neither certificate"; fi
echo "   the standby's own name works; \"vault3\" is refused: $(tail -1 f4.out)"
echo "shared-name: PASS"
