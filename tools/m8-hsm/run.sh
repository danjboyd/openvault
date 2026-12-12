#!/bin/sh
# M8 drill (docs/m8-plan.md): a vault with an HSM, against the simulated
# device (-D -H FILE; development only). Unseal by PIN, write and read,
# restart, a wrong PIN refused, the right one unseals; then the shares
# (recovery, a standby) unseal the same records in software.
#   sh tools/m8-hsm/run.sh target/release
# Needs root (doas or sudo) for memory locking.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
W=$(mktemp -d /tmp/ov-m8hsm.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17653
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
cd "$W"

stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/data" >/dev/null || return 0
        sleep 0.5
    done
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    if [ "$rc" != 0 ]; then echo "--- serve.log"; cat serve.log; fi
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

start_vault() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N -D -H $W/hsm.sim ${EXTRA:-} >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
unseal_shares() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal || return 1
    done
}

"$B/vaultctl" keygen alice >/dev/null
$SUDO env OPENVAULT_HSM_PIN=0001-drill-pin "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost \
    -a alice=alice.spki -o "$W/out" -D -H "$W/hsm.sim" > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
[ -f data/keys.hsm ] || $SUDO test -f data/keys.hsm || { echo "FAIL: no keys.hsm"; exit 1; }
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key

echo "--- unseal by PIN"
start_vault
echo 0001-drill-pin | "$B/vaultctl" unseal --pin
printf 'one' | "$B/vaultctl" put app/a
"$B/vaultctl" list app/
stop_vault

echo "--- restart: a wrong PIN is refused, the right one unseals"
start_vault
if echo 9999 | "$B/vaultctl" unseal --pin 2> pin.err; then echo "FAIL: a wrong PIN unsealed"; exit 1; fi
cat pin.err
"$B/vaultctl" status | grep -q '^sealed' || { echo "FAIL: not sealed after a wrong PIN"; exit 1; }
echo 0001-drill-pin | "$B/vaultctl" unseal --pin
printf 'two' | "$B/vaultctl" rotate app/a
"$B/vaultctl" list app/ | tee list.out
grep -q "^app/a.2$" list.out || { echo "FAIL: rotate under PIN unseal"; exit 1; }
stop_vault

echo "--- the shares unseal the same records (recovery, a standby)"
start_vault
unseal_shares
"$B/vaultctl" list app/ | tee list.out
grep -q "^app/a.2$" list.out || { echo "FAIL: quorum unseal lost a version"; exit 1; }
printf 'three' | "$B/vaultctl" rotate app/a
"$B/vaultctl" status
stop_vault

echo "--- the daily restart (shortened to 6 s with -T): sealed again, the PIN unseals"
EXTRA="-T 6" start_vault
echo 0001-drill-pin | "$B/vaultctl" unseal --pin
sealed=
i=0
while [ $i -lt 30 ]; do
    i=$((i + 1))
    sleep 1
    if "$B/vaultctl" status 2>/dev/null | grep -q '^sealed'; then sealed=1; break; fi
done
[ -n "$sealed" ] || { echo "FAIL: no restart after -T 6"; exit 1; }
grep -q "restarting all children" serve.log || { echo "FAIL: the parent did not restart the set"; exit 1; }
echo 0001-drill-pin | "$B/vaultctl" unseal --pin
"$B/vaultctl" list app/ | tee list.out
grep -q "^app/a.3$" list.out || { echo "FAIL: lost a version across the restart"; exit 1; }
"$B/vaultctl" audit tail 50 | grep -q "daily-restart" || { echo "FAIL: no daily-restart in the audit log"; exit 1; }
"$B/vaultctl" audit verify
echo "m8-hsm: PASS"
