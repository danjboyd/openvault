#!/bin/sh
# Crash drill on the real binaries: vaultd (with its privilege-separated
# children and a standby) is killed with SIGKILL in the middle of a stream
# of writes, ROUNDS times, at random moments. After each kill it is
# restarted and unsealed, and:
#   1. every write vaultctl saw acknowledged is still there: the secret's
#      latest version is the last acknowledged one, or one more (a write
#      that committed before its answer was lost); never fewer;
#   2. the vault opens at all (a torn or mixed state would fail its
#      signed-root and log checks, and vaultd would refuse to serve);
#   3. the audit chain verifies;
#   4. the next write takes the next version, and the standby is current
#      after it.
# Some rounds kill the standby too, at the same moment.
# The in-process crash test (crates/vaultd/src/crashtest.rs) aborts at each
# named step of the write path; this drill adds the whole binary, its
# children and the replication link.
#   sh tools/crash-drill/run.sh target/release [ROUNDS]
# Needs sudo or doas. OV_TMP picks the work folder's parent (default /tmp).
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
ROUNDS=${2:-30}
W=$(mktemp -d "${OV_TMP:-/tmp}/ov-crash.XXXXXX")
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17713
SPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
WRITER=
cd "$W"
fail() { echo "FAIL: $*"; exit 1; }
kill_node() { # DIR
    $SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" 2>/dev/null || true
    for _ in $(seq 1 20); do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/$1( |\$)" >/dev/null || return 0
        sleep 0.25
    done
    fail "vaultd in $1 didn't die"
}
stop_writer() { if [ -n "$WRITER" ]; then kill "$WRITER" 2>/dev/null || true; wait "$WRITER" 2>/dev/null || true; fi; WRITER=; }
cleanup() {
    rc=$?
    set +e
    stop_writer
    kill_node data
    kill_node sdata
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log; do echo "--- $f"; tail -30 "$f" 2>/dev/null; done
    fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -D >> $W/standby.log 2>&1 < /dev/null &"
}
wait_up() { # ADDR
    for _ in $(seq 1 40); do
        OPENVAULT_ADDR=$1 "$B/vaultctl" status >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal >/dev/null || return 1
    done
}
version() { "$B/vaultctl" list | awk -F'\t' '$1=="crash/k"{print $2}'; }

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
start_standby
OPENVAULT_NAME=127.0.0.1 wait_up 127.0.0.1:$SPORT || fail "standby didn't start"
start_primary
wait_up "$OPENVAULT_ADDR" || fail "primary didn't start"
unseal
printf 'v0' | "$B/vaultctl" put crash/k >/dev/null
: > acked
echo 1 > acked

r=0
both=0
while [ "$r" -lt "$ROUNDS" ]; do
    r=$((r + 1))
    # A writer that records each acknowledged write's version.
    (
        while :; do
            v=$("$B/vaultctl" list 2>/dev/null | awk -F'\t' '$1=="crash/k"{print $2}') || exit 0
            [ -n "$v" ] || exit 0
            printf 'value-%s-%s' "$r" "$v" | "$B/vaultctl" put crash/k >/dev/null 2>&1 || exit 0
            echo $((v + 1)) >> acked
        done
    ) &
    WRITER=$!
    # Kill after 0.2 to 2.0 s of writing.
    sleep "$(awk -v s="$r$$" 'BEGIN{srand(s); printf "%.2f", 0.2 + rand() * 1.8}')"
    killboth=$((r % 4 == 0))
    if [ "$killboth" = 1 ]; then
        kill_node sdata &
        both=$((both + 1))
    fi
    kill_node data
    wait 2>/dev/null || true
    stop_writer
    last=$(tail -1 acked)

    [ "$killboth" = 1 ] && { start_standby; OPENVAULT_NAME=127.0.0.1 wait_up 127.0.0.1:$SPORT || fail "round $r: standby didn't restart"; }
    start_primary
    wait_up "$OPENVAULT_ADDR" || fail "round $r: primary didn't restart (vault didn't open)"
    unseal || fail "round $r: unseal after the crash"
    got=$(version)
    [ -n "$got" ] || fail "round $r: crash/k is gone"
    if [ "$got" -ne "$last" ] && [ "$got" -ne $((last + 1)) ]; then
        fail "round $r: latest version $got, last acknowledged $last"
    fi
    "$B/vaultctl" audit verify >/dev/null 2>&1 || fail "round $r: audit chain: $("$B/vaultctl" audit verify 2>&1 | tail -1)"
    printf 'after-%s' "$r" | "$B/vaultctl" put crash/k >/dev/null || fail "round $r: write after restart"
    [ "$(version)" -eq $((got + 1)) ] || fail "round $r: write after restart took version $(version), want $((got + 1))"
    echo $((got + 1)) >> acked
    ok=
    for _ in $(seq 1 20); do
        "$B/vaultctl" status | grep -q "standby=current" && { ok=1; break; }
        sleep 0.25
    done
    [ -n "$ok" ] || fail "round $r: standby not current: $("$B/vaultctl" status 2>&1)"
    extra=""; [ "$got" -gt "$last" ] && extra=" (one write committed before its answer)"
    [ "$killboth" = 1 ] && extra="$extra, standby killed too"
    echo "   round $r: killed at version $last, reopened at $got$extra"
done
caught=$(grep -c "committed but not logged" primary.log || true)
echo "== $ROUNDS kills ($both with the standby), every acknowledged write kept, audit chain intact"
echo "== $caught kill(s) landed between a commit and its audit entry; the next keeper logged the root (N79)"
echo "crash-drill: PASS"
