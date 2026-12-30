#!/bin/sh
# Mixed versions, in the order a deploy goes: a vault made and run by the
# old release (primary, standby, an enrolled agent, the old vaultctl); the
# standby upgraded first, then the primary; old tools against the new
# vault; new tools against it; then the primary rolled back to the old
# release on the data the new one wrote. Throwaway vaults, made-up
# secrets, loopback only.
#   sh tools/compat-drill/run.sh OLD NEW
# A restarted primary reports its standby "behind" until its first write
# sends something; the drill writes once before each check.
# COMPAT_COLLECT=1: the primary ships to NEW's vault-collect from the
# start (-L, not -N), as the live vault does with its collector upgraded
# first: every unseal of the primary then passes the witness, and the
# collector's copy must verify at the end.
# OLD and NEW each hold vaultd, vaultctl and vault-agent (NEW is a
# target/release dir, with libvaultclient.a). Needs sudo or doas and a C
# compiler.
set -eu
OLD=$(cd "${1:?OLD dir}" && pwd)
NEW=$(cd "${2:?NEW dir}" && pwd)
R=$(cd "$(dirname "$0")/../m2-smoke" && pwd)
W=$(mktemp -d /tmp/ov-compat.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17693
SPORT=$((PORT + 1))
CPORT=$((PORT + 2))
WIT=-N; CINIT=
if [ "${COMPAT_COLLECT:-0}" = 1 ]; then WIT="-L 127.0.0.1:$CPORT"; CINIT="-C 127.0.0.1"; fi
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
AGENT=
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
stop_node() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/$1 " 2>/dev/null || true
    for _ in $(seq 1 20); do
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
    $SUDO pkill -TERM -f "vault-collect -d $W/coll " 2>/dev/null
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log agent.log collect.log; do echo "--- $f"; tail -25 "$f" 2>/dev/null; done
    fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
primary() { # BIN
    $SUDO sh -c "nohup $1/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU $WIT -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
    sleep 2
}
standby() { # BIN
    $SUDO sh -c "nohup $1/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -D >> $W/standby.log 2>&1 < /dev/null &"
    sleep 2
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
    for _ in $(seq 1 20); do [ -S "$W/run/agent.sock" ] && break; sleep 0.5; done
    sleep 1
}
fetch_ok() { # NAME LEN WHAT
    for _ in $(seq 1 30); do
        if ./fetch "$1" > f.out 2>&1 && grep -q "len=$2" f.out; then return 0; fi
        sleep 1
    done
    fail "$3: $(tail -1 f.out)"
}
bob() { OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$@"; }
current() { # VAULTCTL
    for _ in $(seq 1 20); do
        "$1" status 2>/dev/null | grep -q "standby=current" && return 0
        sleep 1
    done
    return 1
}

echo "== the old release, as live: primary, standby, an enrolled agent"
"$OLD/vaultctl" keygen alice >/dev/null
"$OLD/vaultctl" keygen bob >/dev/null
$SUDO "$OLD/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 $CINIT > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
if [ -n "$CINIT" ]; then
    mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
    $SUDO sh -c "nohup $NEW/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU -D >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
fi
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
standby "$OLD"
primary "$OLD"
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
unseal "$OLD/vaultctl"
case $(uname) in
OpenBSD) LIBS="-lc -lm -lutil -lexecinfo -lpthread -lc++abi" ;;
*) LIBS="-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc" ;;
esac
cc -O2 -I"$R/../../crates/client-ffi/include" -o fetch "$R/fetch.c" "$NEW/libvaultclient.a" $LIBS
ME=$(id -un)
APP=""; [ "$(uname)" = Linux ] && APP=" app \"$W/fetch\""
{
    for s in key k2 k3; do
        printf 'secret "app/%s" {\n    allow host web01 account "%s"%s tier T3\n}\n' "$s" "$ME" "$APP"
    done
    for i in 0 1 2 3 4 5 6 7 8; do printf 'secret "junk/%s" {\n}\n' "$i"; done
} > policy.conf
"$OLD/vaultctl" policy policy.conf > op.out
bob "$OLD/vaultctl" approve -y "$(awk '$1=="op"{print $2}' op.out)" >/dev/null
printf 'one' | "$OLD/vaultctl" put app/key >/dev/null
for i in 0 1 2 3 4 5 6 7 8; do printf x | "$OLD/vaultctl" put "junk/$i" >/dev/null; done
"$OLD/vaultctl" enroll web01 T3 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out)
awk '$1=="code"{print $2}' enroll.out | "$OLD/vault-agent" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" -d "$W/agent" enroll "$ID" > ae.out
"$OLD/vaultctl" enroll approve "$ID" "$(awk '/^key fingerprint:/{print $3}' ae.out)" web01 T3 >/dev/null
mkdir -p run
agent "$OLD"
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
fetch_ok app/key 3 "old agent, old vault"
current "$OLD/vaultctl" || fail "old standby not current"
ok "old release: the agent fetches, the standby is current"

echo "== step 1: the standby gets the new release"
stop_node sdata
standby "$NEW"
unseal "$NEW/vaultctl" 127.0.0.1:$SPORT 127.0.0.1
printf 'two' | "$OLD/vaultctl" put app/k2 >/dev/null
current "$OLD/vaultctl" || fail "a new standby doesn't follow the old primary"
ok "an old primary replicates to a new standby (standby=current after a write)"

echo "== step 2: the primary gets the new release"
stop_agent
stop_node data
primary "$NEW"
unseal "$NEW/vaultctl"
agent "$OLD"
fetch_ok app/k2 3 "old agent against the new vault"
ok "the old agent re-enrolls nothing: it renews and fetches from the new vault"
printf 'three' | "$OLD/vaultctl" put app/k3 >/dev/null
current "$OLD/vaultctl" || fail "the new primary doesn't replicate to the new standby"
fetch_ok app/k3 5 "a write from the old vaultctl"
ok "old vaultctl: status, put; the new primary replicates to the new standby"
$SUDO test -f "$W/data/pending" || fail "the new vault wrote no pending file"
for i in 0 1 2 3 4 5 6 7; do "$OLD/vaultctl" delete "junk/$i" > /dev/null 2>&1; done
if "$OLD/vaultctl" delete junk/8 > d9.out 2>&1; then fail "a ninth op accepted"; fi
grep -q "vault error 12" d9.out || fail "old vaultctl on the 9th op: $(cat d9.out)"
ok "old vaultctl at the limit: 'vault error 12' ($(head -1 d9.out | cut -c1-60))"
"$NEW/vaultctl" ops > ops.out 2> ops.err
grep -q "alice: 8 of 8 pending" ops.err || fail "new vaultctl ops summary: $(cat ops.err)"
c1=$(awk '/by alice/{print $1}' ops.out | head -1)
"$NEW/vaultctl" cancel "$c1" | grep -q '^ok' || fail "new vaultctl cancel"
printf x | "$OLD/vaultctl" delete junk/8 >/dev/null 2>&1 || fail "the freed slot"
ok "new vaultctl: ops shows 8 of 8, cancel frees a slot, the old vaultctl then gets one"

echo "== step 3: the hosts get the new agent"
stop_agent
agent "$NEW"
fetch_ok app/key 3 "new agent, new vault"
ok "the new agent on the old agent's enrollment fetches"

echo "== rollback: the primary back to the old release on the new one's data"
stop_agent
stop_node data
primary "$OLD"
unseal "$OLD/vaultctl"
agent "$OLD"
fetch_ok app/k3 5 "old vault on data the new one wrote"
# A restarted primary reports the standby only after it has sent it
# something: write once, as in the steps above.
printf 'four' | "$OLD/vaultctl" put app/k2 >/dev/null
current "$OLD/vaultctl" || fail "old primary with the new standby after rollback: $("$OLD/vaultctl" status 2>&1 | tr '\n' ' ')"
ok "rolled back: the old vault opens the new one's data (pending file and all) and serves; the standby follows"
"$NEW/vaultctl" cancel 00000000000000000000000000000000 > c.out 2>&1 && fail "the old vault accepted cancel"
"$OLD/vaultctl" status >/dev/null || fail "the old vault stopped answering after an unknown message"
ok "new vaultctl cancel against the old vault is refused ($(head -1 c.out | cut -c1-70)); the vault keeps serving"
stop_agent
agent "$NEW"
fetch_ok app/key 3 "new agent, old vault"
ok "the new agent works against the old vault"
if [ -n "$CINIT" ]; then
    sleep 3
    $SUDO cat coll/audit/log > coll.copy
    "$NEW/vaultctl" audit check coll.copy > cc.out 2>&1 || fail "the collector's copy: $(cat cc.out)"
    # Without -N an unseal the witness refuses, or that reaches none,
    # fails: three unseals of the primary passed it. Each logs a line.
    grep -c "witness " primary.log > wit.n || true
    [ "$(cat wit.n)" -ge 3 ] || fail "the primary logged $(cat wit.n) witness checks, want 3"
    grep -q "rolled back\|replaced" primary.log && fail "a witness refusal: $(grep 'rolled back\|replaced' primary.log | head -1)"
    ok "the collector (new) took the old and new primary's log: $(head -1 cc.out); $(cat wit.n) unseals passed its witness"
fi
echo "compat-drill: PASS ($n checks)"
