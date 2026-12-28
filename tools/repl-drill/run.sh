#!/bin/sh
# Replication under trouble, on the real binaries. The primary reaches its
# standby through a relay (cutproxy.py) that the drill cuts at will.
#   1. Cuts mid-write: a writer keeps writing while the link is cut CUTS
#      times, sometimes held down for a moment. Writes made while the link
#      is down are refused; every acknowledged write is kept; once the link
#      is back the next write succeeds and the standby is current.
#   2. A standby far behind: the standby is put back to a copy taken FAR
#      writes ago, and the link is cut several times during the catch-up
#      that follows. The catch-up still finishes, and both nodes end on the
#      same signed root, byte for byte.
#   3. Takeovers mid-write, TAKEOVERS times: the primary is killed (SIGKILL)
#      in the middle of writes, two admins promote the standby, every write
#      the old primary acknowledged is on the new one and its audit chain
#      verifies; the old primary is re-seeded as the new one's standby
#      (docs/runbooks/standby.md) and the roles swap for the next round.
#   sh tools/repl-drill/run.sh target/release [CUTS] [FAR] [TAKEOVERS]
# Needs sudo or doas, and python3 for the relay.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
CUTS=${2:-40}
FAR=${3:-2000}
TAKEOVERS=${4:-6}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d /tmp/ov-repl.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PA=17733          # node A (starts as primary)
PB=$((PA + 1))    # node B (starts as standby)
PX=$((PA + 2))    # the relay the primary replicates through
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
WRITER=
PROXY=
cd "$W"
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
    kill_node a KILL
    kill_node b KILL
    [ -n "$PROXY" ] && kill "$PROXY" 2>/dev/null
    if [ "$rc" != 0 ]; then
        for f in a.log b.log proxy.log; do echo "--- $f"; tail -30 "$f" 2>/dev/null; done
    fi
    if [ -n "${DRILL_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

port_of() { if [ "$1" = a ]; then echo $PA; else echo $PB; fi; }
start_primary() { # DIR
    $SUDO sh -c "nohup $B/vaultd serve -d $W/$1 -l 127.0.0.1:$(port_of "$1") -u $VU -N -R 127.0.0.1:$PX -D >> $W/$1.log 2>&1 < /dev/null &"
}
start_standby() { # DIR
    echo "$(port_of "$1")" > proxy.target
    $SUDO sh -c "nohup $B/vaultd serve -d $W/$1 -l 127.0.0.1:$(port_of "$1") -u $VU -N --standby -D >> $W/$1.log 2>&1 < /dev/null &"
}
ctl() { # DIR ARGS...: vaultctl against that node
    d=$1; shift
    OPENVAULT_ADDR=127.0.0.1:$(port_of "$d") "$B/vaultctl" "$@"
}
wait_up() { # DIR
    for _ in $(seq 1 60); do
        ctl "$1" status >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
unseal() { # DIR
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | ctl "$1" unseal >/dev/null || return 1
    done
}
version() { ctl "$1" list | awk -F'\t' '$1=="repl/k"{print $2}'; }
counter() { ctl "$1" status | sed -n 's/.*counter=\([0-9]*\).*/\1/p'; }
current() { # PRIMARY: wait for standby=current
    for _ in $(seq 1 40); do
        ctl "$1" status 2>/dev/null | grep -q "standby=current" && return 0
        sleep 0.25
    done
    return 1
}
put_retry() { # DIR NAME VALUE: retry until accepted (30 s)
    for _ in $(seq 1 120); do
        printf '%s' "$3" | ctl "$1" put "$2" >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
cut() { kill -USR1 "$PROXY"; }
writer() { # PRIMARY TAG: write repl/k forever, logging each acknowledged version
    (
        while :; do
            v=$(version "$1" 2>/dev/null) || { sleep 0.1; continue; }
            [ -n "$v" ] || { sleep 0.1; continue; }
            if printf 'value-%s-%s' "$2" "$v" | ctl "$1" put repl/k >/dev/null 2>&1; then
                echo $((v + 1)) >> acked
            else
                echo x >> refused
            fi
        done
    ) &
    WRITER=$!
}
check_acked() { # DIR ROUND: the latest version is the last acknowledged one, or one more
    last=$(grep -v x acked | tail -1)
    got=$(version "$1")
    [ -n "$got" ] || fail "$2: repl/k is gone"
    if [ "$got" -ne "$last" ] && [ "$got" -ne $((last + 1)) ]; then
        fail "$2: latest version $got, last acknowledged $last"
    fi
}

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/a" -k 2 -n 3 -s localhost,127.0.0.1 -a alice=alice.spki -a bob=bob.spki -o "$W/out" -S 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
$SUDO cp a/node.crt nodeA.crt
$SUDO cp a/node.key nodeA.key
$SUDO cp -a a b
$SUDO rm -f b/node.crt b/node.key
$SUDO cp out/standby.crt b/tls.crt
$SUDO cp out/standby.key b/tls.key
export OPENVAULT_NAME=127.0.0.1 OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
echo $PB > proxy.target
python3 -I "$HERE/cutproxy.py" $PX "$W/proxy.target" "$W/proxy.down" >> proxy.log 2>&1 &
PROXY=$!
start_standby b
wait_up b || fail "standby didn't start"
start_primary a
wait_up a || fail "primary didn't start"
unseal a
printf 'v0' | ctl a put repl/k >/dev/null
echo 1 > acked
: > refused

echo "--- 1. the link cut $CUTS times in the middle of writes"
writer a cuts
i=0
while [ "$i" -lt "$CUTS" ]; do
    i=$((i + 1))
    sleep "$(awk -v s="$i$$" 'BEGIN{srand(s); printf "%.2f", 0.1 + rand() * 1.4}')"
    if [ $((i % 2)) = 0 ]; then
        # Held down: new connections are refused for a moment too.
        touch proxy.down
        cut
        sleep "$(awk -v s="d$i$$" 'BEGIN{srand(s); printf "%.2f", 0.2 + rand() * 1.0}')"
        rm -f proxy.down
    else
        cut
    fi
done
sleep 1
stop_writer
check_acked a "cuts"
put_retry a repl/k after-cuts || fail "no write accepted after the cuts"
echo $(($(version a))) >> acked
current a || fail "standby not current after the cuts: $(ctl a status 2>&1)"
[ "$(counter a)" = "$(counter b)" ] || fail "after the cuts: primary at counter $(counter a), standby at $(counter b)"
echo "   $(grep -vc x acked) writes acknowledged, $(wc -l < refused | tr -d ' ') refused while cut; latest version $(version a); standby current at counter $(counter b)"

echo "--- 2. a standby $FAR writes behind, cut during its catch-up"
kill_node b
$SUDO cp -a b b.snap
start_standby b
wait_up b || fail "standby didn't restart"
put_retry a repl/k before-far || fail "write after the standby restart"
j=0
while [ "$j" -lt "$FAR" ]; do
    j=$((j + 1))
    printf 'far-%s' "$j" | ctl a put "far/k$((j % 50))" >/dev/null || fail "far write $j refused"
done
fc=$(counter a)
kill_node b
$SUDO rm -rf b
$SUDO mv b.snap b
start_standby b
wait_up b || fail "the old standby copy didn't start"
echo "   standby back at counter $(counter b), primary at $fc"
k=0
cuts_in=0
while [ "$k" -lt 6 ]; do
    k=$((k + 1))
    rm -f put.rc
    ( if printf 'catchup-%s' "$k" | ctl a put repl/k >/dev/null 2>&1; then echo 0; else echo 1; fi > put.rc ) &
    CP=$!
    sleep "$(awk -v s="c$k$$" 'BEGIN{srand(s); printf "%.2f", 0.02 + rand() * 0.3}')"
    if kill -0 "$CP" 2>/dev/null; then cut; cuts_in=$((cuts_in + 1)); fi
    wait "$CP" || true
    [ "$(cat put.rc)" = 0 ] && break
done
put_retry a repl/k after-far || fail "no write accepted after the catch-up cuts"
current a || fail "standby not current after catching up $FAR writes: $(ctl a status 2>&1)"
[ "$(counter a)" = "$(counter b)" ] || fail "after the catch-up: primary at counter $(counter a), standby at $(counter b)"
echo "   caught up to counter $(counter b) with $cuts_in cut(s) during the catch-up"
kill_node a
kill_node b
$SUDO cmp a/root b/root || fail "the standby's root differs from the primary's"
start_standby b
wait_up b || fail "standby didn't restart"
start_primary a
wait_up a || fail "primary didn't restart"
unseal a
printf 'reopened' | ctl a put repl/k >/dev/null || fail "write after reopening"
current a || fail "standby not current after reopening"
echo "   both on the same signed root, byte for byte"

echo "--- 3. $TAKEOVERS takeovers in the middle of writes"
P=a S=b
version a > acked
t=0
while [ "$t" -lt "$TAKEOVERS" ]; do
    t=$((t + 1))
    writer $P "t$t"
    sleep "$(awk -v s="t$t$$" 'BEGIN{srand(s); printf "%.2f", 0.5 + rand() * 1.5}')"
    kill_node $P KILL
    stop_writer
    unseal $S || fail "takeover $t: unseal the standby"
    if ctl $S promote 2> promote.err; then fail "takeover $t: one admin promoted"; fi
    grep -q "second admin" promote.err || fail "takeover $t: not asked for a second admin: $(cat promote.err)"
    OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key ctl $S promote >/dev/null || fail "takeover $t: promote"
    check_acked $S "takeover $t"
    ctl $S audit verify > verify.out 2>&1 || fail "takeover $t: audit chain: $(tail -1 verify.out)"
    grep -q '^ok' verify.out || fail "takeover $t: audit verify: $(cat verify.out)"
    killed_at=$last promoted_at=$got
    elsewhere=$(sed -n 's/.*; \([0-9]*\) root(s) committed while a standby.*/\1/p' verify.out)
    # The new primary writes on its own first, so the copy it is re-seeded
    # from holds roots in its audit log, as a real standby's does: the
    # next takeover then promotes a log that is behind its store (N80).
    printf 'alone-t%s' "$t" | ctl $S put repl/k >/dev/null || fail "takeover $t: write on the new primary alone"
    if [ "$t" -ge 2 ] && [ "${elsewhere:-0}" -eq 0 ]; then
        fail "takeover $t: the promoted log noted no roots from its standby time"
    fi
    # Re-seed the old primary as the new one's standby (docs/runbooks/standby.md).
    kill_node $S
    if [ "$S" = b ]; then
        $SUDO cp out/standby-node.crt b/node.crt
        $SUDO cp out/standby-node.key b/node.key
    else
        $SUDO cp nodeA.crt a/node.crt
        $SUDO cp nodeA.key a/node.key
    fi
    $SUDO mv $P $P.old
    $SUDO cp -a $S $P
    $SUDO rm -f $P/node.crt $P/node.key $P/promoted
    $SUDO cp $P.old/tls.crt $P.old/tls.key $P/
    $SUDO rm -rf $P.old
    start_standby $P
    wait_up $P || fail "takeover $t: the re-seeded standby didn't start"
    start_primary $S
    wait_up $S || fail "takeover $t: the new primary didn't restart"
    unseal $S || fail "takeover $t: unseal the new primary"
    printf 'after-t%s' "$t" | ctl $S put repl/k >/dev/null || fail "takeover $t: write on the new primary"
    current $S || fail "takeover $t: re-seeded standby not current: $(ctl $S status 2>&1)"
    version $S > acked
    echo "   takeover $t: $P killed at version $killed_at, $S promoted at $promoted_at (its audit log notes ${elsewhere:-0} roots, from all takeovers so far, as logged on the other node); $P re-seeded, standby current"
    tmp=$P; P=$S; S=$tmp
done
ctl $P audit verify >/dev/null || fail "final audit chain"
echo "== $CUTS cuts, a $FAR-write catch-up cut $cuts_in time(s), $TAKEOVERS takeovers: no acknowledged write lost"
echo "repl-drill: PASS"
