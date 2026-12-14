#!/bin/sh
# M9 drill (DECISIONS N65; runbooks/compromise.md): master key rotation.
# A vault with a collector holds two versions of a secret and a deleted
# one. While it runs, rotate-master is refused (serve.lock). Stopped,
# k shares at the console rotate the master key: every version reads back
# with the same shares and admin certificates, the audit chain verifies
# and the collector takes it, a backup under the new key verifies, and it
# all survives a restart.
#   sh tools/m9-rotate/run.sh target/release
# Needs root (doas or sudo) for memory locking. SMOKE_DEV=1 adds -D.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m9rt.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17673
CPORT=$((PORT + 1))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
cd "$W"

stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/data" >/dev/null || return 0
        sleep 0.5
    done
}
stop_collector() {
    $SUDO pkill -TERM -f "vault-collect -d $W/coll" 2>/dev/null || true
    sleep 0.5
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    stop_collector
    if [ "$rc" != 0 ]; then echo "--- serve.log"; cat serve.log; echo "--- collect.log"; cat collect.log; fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }

start_vault() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT $DEV >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
start_collector() {
    $SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU $DEV >> $W/collect.log 2>&1 < /dev/null &"
    sleep 1
}
share() { grep '^share' init.out | sed -n "${1}p" | sed 's/^share [0-9]*: //'; }
unseal() { for i in 1 2; do share $i | "$B/vaultctl" unseal || return 1; done; }

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -C 127.0.0.1 $DEV > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
mkdir coll
cp out/ca.crt out/collect.crt out/collect.key coll/
start_collector
start_vault
unseal
printf 'one' | "$B/vaultctl" put app/a
printf 'two' | "$B/vaultctl" rotate app/a
printf 'bee' | "$B/vaultctl" put app/b
printf 'gone' | "$B/vaultctl" put app/c
"$B/vaultctl" delete app/c > op.out
OP=$(awk '$1=="op"{print $2}' op.out)
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$OP"
before=$("$B/vaultctl" status | sed 's/.*counter=\([0-9]*\).*/\1/')
sleep 2   # shipped

echo "--- while it runs: refused"
if printf '%s\n%s\n' "$(share 1)" "$(share 2)" | $SUDO "$B/vaultd" rotate-master -d "$W/data" $DEV 2> busy.err; then
    fail "rotated a running vault"
fi
cat busy.err; grep -q "in use" busy.err || fail "not refused for the lock"
stop_vault
$SUDO cp data/mk.blob mk.before

echo "--- stopped: k shares rotate the master key"
printf '%s\n%s\n' "$(share 2)" "$(share 3)" | $SUDO "$B/vaultd" rotate-master -d "$W/data" $DEV | tee rotate.out
grep -q "values sealed again" rotate.out || fail "no rotation summary"
grep -q "root $((before + 1))\." rotate.out || fail "root not one on"
if $SUDO cmp -s data/mk.blob mk.before; then fail "mk.blob unchanged"; fi
cmp -s data/keeper.pub out/keeper.pub 2>/dev/null || $SUDO cmp -s data/keeper.pub out/keeper.pub || fail "keeper.pub changed"

echo "--- same shares, same admins: every version reads back"
start_vault
unseal
"$B/vaultctl" status
"$B/vaultctl" list app/ | tee list.out
grep -q "^app/a.2$" list.out || fail "app/a"
grep -q "^app/b.1$" list.out || fail "app/b"
if grep -q "^app/c" list.out; then fail "app/c is back"; fi
printf 'three' | "$B/vaultctl" rotate app/a
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" list app/ > /dev/null || fail "bob"
"$B/vaultctl" backup verify
sleep 2   # shipped
"$B/vaultctl" audit verify | tee verify.out
grep -q "^ok:" verify.out || fail "audit verify"
if grep -q "refused" collect.log; then fail "the collector refused the chain"; fi
$SUDO cp coll/audit/log coll.log; $SUDO chown "$(id -u)" coll.log
"$B/vaultctl" audit check coll.log
stop_vault
start_vault
unseal
"$B/vaultctl" list app/ | grep -q "^app/a.3$" || fail "lost after restart"
echo "m9-rotate: PASS"
