#!/bin/sh
# Upgrade and downgrade on a vault with data, interrupted on purpose.
# The vault (primary and standby) is made and filled by the OLD release:
# 300 secrets, 50 of them rotated. Then:
#   A. the standby moves to NEW;
#   B. the primary moves to NEW, its old binary killed (SIGKILL) in the
#      middle of a stream of writes;
#   C. the NEW primary killed again and again while it restarts and
#      unseals;
#   D. the standby put back to a copy from early in the fill, and the
#      primary killed during the catch-up that follows;
#   E. both back to OLD (primary first), on the data NEW wrote;
#   F. both to NEW again.
# After each step: every name and version is as written, sampled values
# read back (break-glass, two admins), every acknowledged write to the
# stream's key is kept (its latest version is the last acknowledged one,
# or one more), the audit chain verifies (with that step's vaultctl), and
# the standby is current. At the end both nodes hold the same signed
# root, byte for byte. Throwaway vaults, made-up secrets, loopback only.
#   sh tools/upgrade-drill/run.sh OLD NEW
# OLD and NEW each hold vaultd and vaultctl. Needs sudo or doas.
set -eu
OLD=$(cd "${1:?OLD dir}" && pwd)
NEW=$(cd "${2:?NEW dir}" && pwd)
W=$(mktemp -d /tmp/ov-upgrade.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17743
SPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
WRITER=
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
pat() { echo "vaultd (serve|role [a-z]+) -d $W/$1( |\$)"; }
kill_node() { # DIR [SIGNAL]
    $SUDO pkill -"${2:-TERM}" -f "$(pat "$1")" 2>/dev/null || true
    for _ in $(seq 1 40); do
        pgrep -f "$(pat "$1")" >/dev/null || return 0
        sleep 0.25
    done
    $SUDO pkill -KILL -f "$(pat "$1")" 2>/dev/null || true
    sleep 0.5
    pgrep -f "$(pat "$1")" >/dev/null && fail "vaultd in $1 didn't stop"
    return 0
}
stop_writer() { if [ -n "$WRITER" ]; then kill "$WRITER" 2>/dev/null || true; wait "$WRITER" 2>/dev/null || true; fi; WRITER=; }
cleanup() {
    rc=$?
    set +e
    stop_writer
    kill_node data KILL
    kill_node sdata KILL
    if [ "$rc" != 0 ]; then
        for f in primary.log standby.log; do echo "--- $f"; tail -30 "$f" 2>/dev/null; done
    fi
    if [ -n "${DRILL_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT
start_primary() { # BINDIR
    $SUDO sh -c "nohup $1/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -g -R 127.0.0.1:$SPORT -D >> $W/primary.log 2>&1 < /dev/null &"
}
start_standby() { # BINDIR
    $SUDO sh -c "nohup $1/vaultd serve -d $W/sdata -l 127.0.0.1:$SPORT -u $VU -N --standby -D >> $W/standby.log 2>&1 < /dev/null &"
}
wait_up() { # CTLDIR ADDR
    for _ in $(seq 1 60); do
        OPENVAULT_ADDR=$2 "$1/vaultctl" status >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
unseal() { # CTLDIR
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$1/vaultctl" unseal >/dev/null || return 1
    done
}
version() { "$1/vaultctl" list | awk -F'\t' '$1=="up/k"{print $2}'; }
counter() { # CTLDIR ADDR NAME
    OPENVAULT_ADDR=$2 OPENVAULT_NAME=$3 "$1/vaultctl" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p'
}
names() { "$1/vaultctl" list data/ | awk -F'\t' '{print $1 "\t" $2}' | sort; }
put_retry() { # CTLDIR VALUE
    for _ in $(seq 1 120); do
        printf '%s' "$2" | "$1/vaultctl" put up/k >/dev/null 2>&1 && { version "$1" > acked; return 0; }
        sleep 0.25
    done
    return 1
}
writer() { # CTLDIR TAG
    (
        while :; do
            v=$(version "$1" 2>/dev/null) || { sleep 0.1; continue; }
            [ -n "$v" ] || { sleep 0.1; continue; }
            printf 'stream-%s-%s' "$2" "$v" | "$1/vaultctl" put up/k >/dev/null 2>&1 && echo $((v + 1)) >> acked
        done
    ) &
    WRITER=$!
}
read_value() { # CTLDIR NAME: break-glass, alice asks and bob approves
    "$1/vaultctl" get "$2" > get.out || return 1
    op=$(awk '$1=="op"{print $2}' get.out)
    [ -n "$op" ] || return 1
    OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$1/vaultctl" approve -y "$op" >/dev/null || return 1
    "$1/vaultctl" get --op "$op" "$2"
}
check() { # STEP CTLDIR
    put_retry "$2" "check-$1" || fail "$1: no write accepted"
    last=$(tail -1 acked)
    for _ in $(seq 1 40); do
        "$2/vaultctl" status 2>/dev/null | grep -q "standby=current" && break
        sleep 0.25
    done
    "$2/vaultctl" status | grep -q "standby=current" || fail "$1: standby not current: $("$2/vaultctl" status 2>&1)"
    names "$2" > got.list
    cmp -s want.list got.list || { diff want.list got.list | head; fail "$1: names or versions differ"; }
    # The same request in the same second is a replay (an op's id is the
    # admin, the second and the request), and each check reads the same
    # names: wait out the second the last check ended in.
    sleep 1
    for s in 0 7 42 150 299; do
        got=$(read_value "$2" "data/k$s") || fail "$1: break-glass read of data/k$s"
        [ "$got" = "$(cat "want.k$s")" ] || fail "$1: data/k$s reads '$got', want '$(cat "want.k$s")'"
    done
    "$2/vaultctl" audit verify > verify.out 2>&1 || fail "$1: audit chain: $(tail -1 verify.out)"
    [ "$(counter "$2" 127.0.0.1:$PORT localhost)" = "$(counter "$2" 127.0.0.1:$SPORT 127.0.0.1)" ] \
        || fail "$1: primary and standby at different counters"
    ok "$1: 300 secrets as written, 5 values read back, up/k at version $last, audit chain intact, standby current"
}
stream_check() { # STEP CTLDIR: the stream's key kept every acknowledged write
    last=$(tail -1 acked)
    got=$(version "$2")
    [ -n "$got" ] || fail "$1: up/k is gone"
    if [ "$got" -ne "$last" ] && [ "$got" -ne $((last + 1)) ]; then
        fail "$1: up/k at version $got, last acknowledged $last"
    fi
}

"$OLD/vaultctl" keygen alice >/dev/null
"$OLD/vaultctl" keygen bob >/dev/null
$SUDO "$OLD/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp -a data sdata
$SUDO rm -f sdata/node.crt sdata/node.key
$SUDO cp out/standby.crt sdata/tls.crt
$SUDO cp out/standby.key sdata/tls.key
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
start_standby "$OLD"
OPENVAULT_NAME=127.0.0.1 wait_up "$OLD" 127.0.0.1:$SPORT || fail "standby didn't start"
start_primary "$OLD"
wait_up "$OLD" "$OPENVAULT_ADDR" || fail "primary didn't start"
unseal "$OLD"

echo "--- the OLD release fills the vault"
i=0
while [ "$i" -lt 300 ]; do
    printf 'seed-%s' "$i" | "$OLD/vaultctl" put "data/k$i" >/dev/null || fail "seed write $i"
    if [ "$i" = 49 ]; then
        # A copy of the standby from early on, for step D.
        kill_node sdata
        $SUDO cp -a sdata sdata.early
        start_standby "$OLD"
        OPENVAULT_NAME=127.0.0.1 wait_up "$OLD" 127.0.0.1:$SPORT || fail "standby didn't restart"
    fi
    i=$((i + 1))
done
i=0
while [ "$i" -lt 300 ]; do
    printf 'rotated-%s' "$i" | "$OLD/vaultctl" rotate "data/k$i" >/dev/null || fail "rotate $i"
    i=$((i + 6))
done
for s in 0 7 42 150 299; do
    if [ $((s % 6)) = 0 ]; then printf 'rotated-%s' "$s"; else printf 'seed-%s' "$s"; fi > "want.k$s"
done
names "$OLD" > want.list
[ "$(wc -l < want.list)" -eq 300 ] || fail "want 300 names, have $(wc -l < want.list)"
printf 'v0' | "$OLD/vaultctl" put up/k >/dev/null
version "$OLD" > acked
check "made by OLD" "$OLD"

echo "--- A. the standby moves to NEW"
kill_node sdata
start_standby "$NEW"
OPENVAULT_NAME=127.0.0.1 wait_up "$NEW" 127.0.0.1:$SPORT || fail "A: the NEW standby didn't start"
check "A. OLD primary, NEW standby" "$OLD"

echo "--- B. the primary moves to NEW, the old one killed mid-write"
writer "$OLD" B
sleep 1.5
kill_node data KILL
stop_writer
start_primary "$NEW"
wait_up "$NEW" "$OPENVAULT_ADDR" || fail "B: the NEW primary didn't start"
unseal "$NEW" || fail "B: unseal"
stream_check "B" "$NEW"
check "B. NEW primary after a kill mid-write" "$NEW"
check "B. the same, read with OLD vaultctl" "$OLD"

echo "--- C. the NEW primary killed again and again while it restarts and unseals"
r=0
while [ "$r" -lt 8 ]; do
    r=$((r + 1))
    kill_node data KILL
    start_primary "$NEW"
    if [ $((r % 2)) = 0 ]; then
        wait_up "$NEW" "$OPENVAULT_ADDR" || fail "C: round $r: didn't start"
        ( unseal "$NEW" >/dev/null 2>&1 || true ) &
    fi
    sleep "$(awk -v s="$r$$" 'BEGIN{srand(s); printf "%.2f", 0.05 + rand() * 0.8}')"
    kill_node data KILL
    wait 2>/dev/null || true
done
start_primary "$NEW"
wait_up "$NEW" "$OPENVAULT_ADDR" || fail "C: didn't start after the kills"
unseal "$NEW" || fail "C: unseal after the kills"
stream_check "C" "$NEW"
check "C. after 8 kills during restart and unseal" "$NEW"

echo "--- D. a standby far behind, the primary killed during its catch-up"
kill_node sdata
$SUDO rm -rf sdata
$SUDO cp -a sdata.early sdata
start_standby "$NEW"
OPENVAULT_NAME=127.0.0.1 wait_up "$NEW" 127.0.0.1:$SPORT || fail "D: the early standby copy didn't start"
behind=$(counter "$NEW" 127.0.0.1:$SPORT 127.0.0.1)
rm -f catchup.rc
( if printf 'catchup' | "$NEW/vaultctl" put up/k >/dev/null 2>&1; then echo answered; else echo cut; fi > catchup.rc ) &
sleep "$(awk -v s="d$$" 'BEGIN{srand(s); printf "%.2f", 0.02 + rand() * 0.2}')"
kill_node data KILL
wait 2>/dev/null || true
if [ "$(cat catchup.rc)" = cut ]; then
    echo "   the primary died before answering the write that started the catch-up"
else
    echo "   the catch-up finished before the kill (no interruption this run)"
fi
start_primary "$NEW"
wait_up "$NEW" "$OPENVAULT_ADDR" || fail "D: didn't restart"
unseal "$NEW" || fail "D: unseal"
stream_check "D" "$NEW"
check "D. standby from counter $behind caught up after a kill mid-catch-up" "$NEW"

echo "--- E. both back to OLD, on the data NEW wrote (primary first)"
kill_node data
start_primary "$OLD"
wait_up "$OLD" "$OPENVAULT_ADDR" || fail "E: the OLD primary didn't start on NEW's data"
unseal "$OLD" || fail "E: unseal on OLD"
check "E. OLD primary, NEW standby" "$OLD"
kill_node sdata
start_standby "$OLD"
OPENVAULT_NAME=127.0.0.1 wait_up "$OLD" 127.0.0.1:$SPORT || fail "E: the OLD standby didn't start on NEW's data"
check "E. both OLD again" "$OLD"

echo "--- F. both to NEW again"
kill_node sdata
start_standby "$NEW"
OPENVAULT_NAME=127.0.0.1 wait_up "$NEW" 127.0.0.1:$SPORT || fail "F: the NEW standby didn't start"
kill_node data
start_primary "$NEW"
wait_up "$NEW" "$OPENVAULT_ADDR" || fail "F: the NEW primary didn't start"
unseal "$NEW" || fail "F: unseal"
check "F. both NEW again" "$NEW"

kill_node data
kill_node sdata
$SUDO cmp data/root sdata/root || fail "the standby's root differs from the primary's"
ok "both nodes on the same signed root, byte for byte"
echo "upgrade-drill: PASS ($n checks)"
