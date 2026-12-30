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
#
# CRASH_COLLECT=1 adds the audit collector as the rollback witness: both
# nodes ship to it (-L in place of -N), every fifth round kills it too,
# and every unseal must pass its witness check (a collector root newer
# than the reopened vault, or a different one, would refuse). At the end
# the collector's copy must verify and reach the primary's counter.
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
CPORT=$((PORT + 2))
COLL=${CRASH_COLLECT:-}
WIT=-N; [ -n "$COLL" ] && WIT="-L 127.0.0.1:$CPORT"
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
kill_collector() {
    $SUDO pkill -KILL -f "vault-collect -d $W/coll " 2>/dev/null || true
    for _ in $(seq 1 20); do
        pgrep -f "vault-collect -d $W/coll " >/dev/null || return 0
        sleep 0.25
    done
    fail "vault-collect didn't die"
}
start_collector() {
    n=$(grep -c "^vault-collect: .* entries" collect.log 2>/dev/null || true)
    $SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU -D >> $W/collect.log 2>&1 < /dev/null &"
    for _ in $(seq 1 40); do
        [ "$(grep -c "^vault-collect: .* entries" collect.log 2>/dev/null || true)" -gt "${n:-0}" ] && return 0
        sleep 0.25
    done
    fail "vault-collect didn't start: $(tail -1 collect.log 2>/dev/null)"
}
witness_ok() { # round: the newest unseal's witness line, and no refusal
    # (The shipper's own "this log was rolled back or replaced" before the
    # first entry branches is not a refusal: refusals name the witness.)
    bad="witness .*(rolled back|was replaced|doesn't verify)|no rollback witness"
    if grep -qE "$bad" primary.log; then
        fail "round $1: witness: $(grep -E "$bad" primary.log | tail -1)"
    fi
    seen=$(grep -cE "witness .*(: ok|has seen no root)" primary.log || true)
    [ "$seen" -gt "${wseen:-0}" ] || fail "round $1: no witness check at unseal: $(grep witness primary.log | tail -1)"
    wseen=$seen
}
stop_writer() { if [ -n "$WRITER" ]; then kill "$WRITER" 2>/dev/null || true; wait "$WRITER" 2>/dev/null || true; fi; WRITER=; }
cleanup() {
    rc=$?
    set +e
    stop_writer
    kill_node data
    kill_node sdata
    [ -z "$COLL" ] || kill_collector
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log collect.log; do echo "--- $f"; tail -30 "$f" 2>/dev/null; done
    fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
start_primary() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU $WIT -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
}
start_standby() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU $WIT --standby -D >> $W/standby.log 2>&1 < /dev/null &"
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
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 ${COLL:+-C 127.0.0.1} > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
if [ -n "$COLL" ]; then
    mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
    $SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
fi
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
[ -z "$COLL" ] || start_collector
start_standby
OPENVAULT_NAME=127.0.0.1 wait_up 127.0.0.1:$SPORT || fail "standby didn't start"
start_primary
wait_up "$OPENVAULT_ADDR" || fail "primary didn't start"
unseal
[ -z "$COLL" ] || witness_ok 0
printf 'v0' | "$B/vaultctl" put crash/k >/dev/null
: > acked
echo 1 > acked

r=0
both=0
coll=0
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
    killcoll=0
    if [ -n "$COLL" ] && [ $((r % 5)) = 0 ]; then
        kill_collector &
        killcoll=1
        coll=$((coll + 1))
    fi
    kill_node data
    wait 2>/dev/null || true
    stop_writer
    last=$(tail -1 acked)

    [ "$killcoll" = 1 ] && start_collector
    [ "$killboth" = 1 ] && { start_standby; OPENVAULT_NAME=127.0.0.1 wait_up 127.0.0.1:$SPORT || fail "round $r: standby didn't restart"; }
    start_primary
    wait_up "$OPENVAULT_ADDR" || fail "round $r: primary didn't restart (vault didn't open)"
    unseal || fail "round $r: unseal after the crash: $(grep -E "witness|refus" primary.log | tail -1)"
    [ -z "$COLL" ] || witness_ok "$r"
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
    [ "$killcoll" = 1 ] && extra="$extra, collector killed too"
    echo "   round $r: killed at version $last, reopened at $got$extra"
done
if [ -n "$COLL" ]; then
    c=$("$B/vaultctl" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p')
    # The collector keeps one chain per node (N83): whichever node shipped
    # first holds audit/log. Every chain must verify; the newest root
    # across them must reach the primary's counter.
    newest() {
        best=
        for f in $($SUDO sh -c "ls $W/coll/audit/ | grep -E '^log(\.[0-9]+)?\$'"); do
            $SUDO cat "coll/audit/$f" > check.log
            out=$("$B/vaultctl" audit check check.log 2>&1) || fail "collector chain $f: $out"
            n=$(echo "$out" | sed -n 's/.*last root \([0-9]*\).*/\1/p')
            [ -n "$n" ] && { [ -z "$best" ] || [ "$n" -gt "$best" ]; } && best=$n
        done
        echo "$best"
    }
    lr=
    for _ in $(seq 1 120); do
        lr=$(newest)
        [ -n "$lr" ] && [ "$lr" -ge "$c" ] && break
        sleep 0.5
    done
    [ -n "$lr" ] && [ "$lr" -ge "$c" ] || fail "the collector's newest root is ${lr:-none}, the primary is at $c"
    echo "== collector killed $coll times; $wseen unseals passed its witness check; every chain it holds verifies, newest root $lr"
fi
caught=$(grep -c "committed but not logged" primary.log || true)
echo "== $ROUNDS kills ($both with the standby), every acknowledged write kept, audit chain intact"
echo "== $caught kill(s) landed between a commit and its audit entry; the next keeper logged the root (N79)"
echo "crash-drill: PASS"
