#!/bin/sh
# Steady load for a long time, watching for leaks. A primary, its standby
# and an enrolled agent run for SECS seconds (default 6 hours) under:
#   - a write about every second (200 names, rotated in turn);
#   - the agent's secret rotated every 30 s, so the agent fetches anew;
#   - an application fetching through the agent about 5 times a second;
#   - a list every 10 s.
# Every minute it records each process's resident memory and open files
# (vaultd's children by role, on both nodes, and the agent), and the size
# of each node's store and audit log. At the end analyze.py compares the
# first and the last stretch of the run and flags memory or open files
# that keep growing; storage is expected to grow with each write, and is
# reported per write. Every operation's failures are counted; the run
# fails if any process died or more than 0.1% of operations failed.
# With SOAK_COLLECT=1 both nodes also ship their audit logs to a
# vault-collect (-L), as a deployment does: its memory and open files are
# sampled with the rest, each node's ship-state and the collector's
# chains every minute (collect.tsv), and at the end both nodes must be
# `current` and every chain must check.
#   sh tools/soak-drill/run.sh target/release [SECS] [OUTDIR]
# Throwaway vaults, made-up secrets, loopback only. OV_TMP picks the work
# folder's parent (default /tmp; the logs grow to ~500 MB). Needs sudo or doas, a
# C compiler and python3.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
SECS=${2:-21600}
OUT=${3:-$PWD/soak-out}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
R=$(cd "$HERE/../m2-smoke" && pwd)
W=$(mktemp -d "${OV_TMP:-/tmp}/ov-soak.XXXXXX")
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17753
SPORT=$((PORT + 1))
CPORT=$((PORT + 2))
COLL=${SOAK_COLLECT:-0}
L=; CINIT=
if [ "$COLL" = 1 ]; then L="-L 127.0.0.1:$CPORT"; CINIT="-C 127.0.0.1"; fi
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
PIDS=
AGENT=
cd "$W"
fail() { echo "FAIL: $*"; exit 1; }
pat() { echo "vaultd (serve|role [a-z]+) -d $W/$1( |\$)"; }
kill_node() {
    $SUDO pkill -TERM -f "$(pat "$1")" 2>/dev/null || true
    for _ in $(seq 1 40); do pgrep -f "$(pat "$1")" >/dev/null || return 0; sleep 0.25; done
    $SUDO pkill -KILL -f "$(pat "$1")" 2>/dev/null || true
}
cleanup() {
    rc=$?
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    [ -n "$AGENT" ] && kill "$AGENT" 2>/dev/null
    kill_node data
    kill_node sdata
    $SUDO pkill -TERM -f "vault-collect -d $W/coll " 2>/dev/null
    cp primary.log standby.log agent.log collect.log "$OUT/" 2>/dev/null
    if [ -n "${DRILL_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 $CINIT > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
if [ "$COLL" = 1 ]; then
    mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
    $SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
    $SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU -D >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
fi
$SUDO sh -c "nohup $B/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby $L -D >> $W/standby.log 2>&1 < /dev/null &"
$SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -R 127.0.0.1:$SPORT $L -D >> $W/primary.log 2>&1 < /dev/null &"
for _ in $(seq 1 60); do "$B/vaultctl" status >/dev/null 2>&1 && break; sleep 0.25; done
for i in 1 2; do
    grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal >/dev/null
done

echo "--- the agent and its application"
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
    lease soft 1m hard 5m
}
P
"$B/vaultctl" policy policy.conf > op.out
OP=$(awk '$1=="op"{print $2}' op.out)
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$OP" >/dev/null
printf 'key-0' | "$B/vaultctl" put app/key >/dev/null
"$B/vaultctl" enroll web01 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out); CODE=$(awk '$1=="code"{print $2}' enroll.out)
echo "$CODE" | "$B/vault-agent" -d "$W/agent" enroll "$ID" > agent-enroll.out
FP=$(awk '/^key fingerprint:/{print $3}' agent-enroll.out)
"$B/vaultctl" enroll approve "$ID" "$FP" web01 T3 >/dev/null
mkdir -p "$W/run"
nohup "$B/vault-agent" -d "$W/agent" -s "$W/run/agent.sock" run -D > agent.log 2>&1 < /dev/null &
AGENT=$!
for _ in $(seq 1 20); do [ -S "$W/run/agent.sock" ] && break; sleep 0.5; done
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
./fetch app/key | grep -q '^len=' || fail "the application can't fetch through the agent"

END=$(( $(date +%s) + SECS ))
: > "$OUT/ops.tsv"
loop() { # NAME SLEEP CMD...: run CMD until END, logging ok/fail counts every minute
    name=$1 pause=$2; shift 2
    (
        okc=0 bad=0 mark=$(date +%s)
        while [ "$(date +%s)" -lt "$END" ]; do
            if "$@" >/dev/null 2>&1; then okc=$((okc + 1)); else bad=$((bad + 1)); fi
            now=$(date +%s)
            if [ $((now - mark)) -ge 60 ]; then
                printf '%s\t%s\t%s\t%s\n' "$now" "$name" "$okc" "$bad" >> "$OUT/ops.tsv"
                okc=0 bad=0 mark=$now
            fi
            sleep "$pause"
        done
        printf '%s\t%s\t%s\t%s\n' "$(date +%s)" "$name" "$okc" "$bad" >> "$OUT/ops.tsv"
    ) &
    PIDS="$PIDS $!"
}
write_one() { i=$(( $(date +%s%N) / 1000000 % 200 )); printf 'v-%s' "$(date +%s%N)" | "$B/vaultctl" put "load/k$i"; }
rotate_key() { printf 'key-%s' "$(date +%s)" | "$B/vaultctl" rotate app/key; }
fetch_one() { ./fetch app/key | grep -q '^len='; }
loop write 1 write_one
loop rotate 30 rotate_key
loop fetch 0.2 fetch_one
loop list 10 "$B/vaultctl" list

echo "--- sampling every minute for $SECS s (into $OUT)"
printf 'time\tproc\trss_kb\tfds\n' > "$OUT/procs.tsv"
printf 'time\tnode\tstore_bytes\taudit_bytes\n' > "$OUT/disk.tsv"
[ "$COLL" = 1 ] && printf 'time\tprimary_state\tstandby_state\tchains\n' > "$OUT/collect.tsv"
state_of() { $SUDO cat "$W/$1/audit/ship-state" 2>/dev/null | cut -d' ' -f1; }
dead=0
while [ "$(date +%s)" -lt "$END" ]; do
    now=$(date +%s)
    for node in data sdata; do
        parent=$(pgrep -f "vaultd serve -d $W/$node " | head -1)
        kids=$(pgrep -P "${parent:-0}" | tr '\n' ' ')
        want=6; [ "$node" = data ] && want=7
        [ -n "$parent" ] && [ "$(echo $kids | wc -w)" -eq "$want" ] || { dead=1; echo "$node: parent '${parent}', children '$kids'"; }
        for p in $parent $kids; do
            args=$(tr '\0' ' ' < /proc/"$p"/cmdline 2>/dev/null) || continue
            role=$(echo "$args" | sed -n 's/.*vaultd role \([a-z]*\).*/\1/p'); [ -n "$role" ] || role=parent
            rss=$(awk '/^VmRSS/{print $2}' /proc/"$p"/status 2>/dev/null || echo 0)
            fds=$($SUDO ls /proc/"$p"/fd 2>/dev/null | wc -l)
            printf '%s\t%s:%s\t%s\t%s\n' "$now" "$node" "$role" "$rss" "$fds" >> "$OUT/procs.tsv"
        done
        sb=$($SUDO du -sb "$W/$node" --exclude=audit 2>/dev/null | cut -f1)
        ab=$($SUDO du -sb "$W/$node/audit" 2>/dev/null | cut -f1)
        printf '%s\t%s\t%s\t%s\n' "$now" "$node" "${sb:-0}" "${ab:-0}" >> "$OUT/disk.tsv"
    done
    if [ "$COLL" = 1 ]; then
        cp=$(pgrep -f "vault-collect -d $W/coll " | head -1)
        if [ -n "$cp" ]; then
            for p in $cp $(pgrep -P "$cp"); do
                rss=$(awk '/^VmRSS/{print $2}' /proc/"$p"/status 2>/dev/null || echo 0)
                fds=$($SUDO ls /proc/"$p"/fd 2>/dev/null | wc -l)
                printf '%s\tcoll:collect\t%s\t%s\n' "$now" "$rss" "$fds" >> "$OUT/procs.tsv"
            done
        else
            dead=1; echo "the collector died"
        fi
        ab=$($SUDO du -sb "$W/coll/audit" 2>/dev/null | cut -f1)
        printf '%s\tcoll\t0\t%s\n' "$now" "${ab:-0}" >> "$OUT/disk.tsv"
        nch=$($SUDO sh -c "ls $W/coll/audit" 2>/dev/null | grep -cE '^log(\.[0-9]+)?$')
        printf '%s\t%s\t%s\t%s\n' "$now" "$(state_of data)" "$(state_of sdata)" "$nch" >> "$OUT/collect.tsv"
    fi
    if kill -0 "$AGENT" 2>/dev/null; then
        printf '%s\tagent\t%s\t%s\n' "$now" "$(awk '/^VmRSS/{print $2}' /proc/"$AGENT"/status)" "$($SUDO ls /proc/"$AGENT"/fd | wc -l)" >> "$OUT/procs.tsv"
    else
        dead=1; echo "the agent died"
    fi
    [ "$dead" = 0 ] || { echo "a process died at $(date)"; break; }
    sleep 60
done
for p in $PIDS; do wait "$p" 2>/dev/null || true; done
PIDS=
"$B/vaultctl" audit verify > "$OUT/verify.txt" 2>&1 || dead=1
"$B/vaultctl" status >> "$OUT/verify.txt" 2>&1 || true
if [ "$COLL" = 1 ]; then
    # Give the shippers a moment to send the last entries, then check
    # every chain the collector holds and both nodes' state.
    sleep 5
    for f in $($SUDO sh -c "ls $W/coll/audit" | grep -E '^log(\.[0-9]+)?$'); do
        $SUDO cat "$W/coll/audit/$f" > "chain-$f"
        "$B/vaultctl" audit check "chain-$f" >> "$OUT/verify.txt" 2>&1 || { dead=1; echo "collector chain $f doesn't check"; }
        rm -f "chain-$f"
    done
    for node in data sdata; do
        st=$(state_of $node)
        echo "ship-state $node: $st" >> "$OUT/verify.txt"
        [ "$st" = current ] || { dead=1; echo "$node's ship-state is '$st' at the end"; }
    done
fi
python3 -I "$HERE/analyze.py" "$OUT" | tee "$OUT/report.txt"
rc=$(tail -1 "$OUT/report.txt" | grep -c "^soak-drill: PASS" || true)
[ "$dead" = 0 ] || fail "a process died or the audit chain failed: $(cat "$OUT/verify.txt")"
[ "$rc" = 1 ] || fail "see $OUT/report.txt"
