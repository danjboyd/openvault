#!/bin/sh
# Upgrade and keep running on a bad disk. A vault made and written by an
# earlier release (OLD), its data directory on a small filesystem of its
# own; then this release (NEW) takes it over:
#   1. a full disk: NEW starts and unseals on the full filesystem, a
#      write is refused (not half-made), the vault keeps serving or
#      restarts sealed, and nothing written before is lost;
#   2. space comes back: the next write works, with the next version;
#   3. a read-only disk: NEW refuses to serve or refuses writes, cleanly,
#      and the data directory is unchanged byte for byte;
#   4. writable again: everything is there, the audit chain verifies, the
#      store's checks pass (status shows no fault) and a write works.
# Throwaway vault, made-up secrets, loopback only.
#   sh tools/disk-drill/run.sh OLD NEW
# OLD and NEW each hold vaultd and vaultctl. Linux only (a tmpfs mount);
# needs sudo.
set -eu
OLD=$(cd "${1:?OLD dir}" && pwd)
NEW=$(cd "${2:?NEW dir}" && pwd)
W=$(mktemp -d /tmp/ov-disk.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17723
SUDO=sudo
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/disk/data " 2>/dev/null || true
    for _ in $(seq 1 20); do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/disk/data( |\$)" >/dev/null || return 0
        sleep 0.5
    done
    $SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $W/disk/data( |\$)" 2>/dev/null || true
    sleep 0.5
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    if [ "$rc" != 0 ]; then echo "--- serve.log"; tail -40 serve.log 2>/dev/null; fi
    mountpoint -q "$W/disk" && $SUDO umount "$W/disk"
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
start() { # BIN
    $SUDO sh -c "nohup $1/vaultd serve -d $W/disk/data -l 127.0.0.1:$PORT -u $VU -N -D >> $W/serve.log 2>&1 < /dev/null &"
    for _ in $(seq 1 40); do
        "$1/vaultctl" status >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    return 1
}
unseal() { # BIN
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$1/vaultctl" unseal >/dev/null || return 1
    done
}
ver() { "$NEW/vaultctl" list | awk -F'\t' -v k="$1" '$1==k{print $2}'; }
# Every file but the audit log (which may only grow: checked by prefix)
# and the pending-ops summary (rewritten at start).
snapshot() {
    $SUDO sh -c "cd $W/disk/data && find . -type f ! -name '*.lock' ! -path ./audit/log ! -name pending -print0 | sort -z | xargs -0 sha256sum" > "$1"
    $SUDO cat "$W/disk/data/audit/log" > "$1.log"
}
same() { # BEFORE AFTER
    cmp -s "$1" "$2" || { diff "$1" "$2"; return 1; }
    sz=$(wc -c < "$1.log")
    head_bytes=$(dd if="$2.log" bs="$sz" count=1 2>/dev/null | wc -c)
    [ "$head_bytes" = "$sz" ] && dd if="$2.log" bs="$sz" count=1 2>/dev/null | cmp -s - "$1.log" || { echo "the audit log was rewritten, not appended to"; return 1; }
}

mkdir disk
$SUDO mount -t tmpfs -o size=48m,mode=0755 ovdisk "$W/disk"
"$OLD/vaultctl" keygen alice >/dev/null
"$OLD/vaultctl" keygen bob >/dev/null
$SUDO "$OLD/vaultd" init -d "$W/disk/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key

echo "== the earlier release makes and writes the vault"
start "$OLD" || fail "old vaultd didn't start"
unseal "$OLD"
for i in 1 2 3; do printf 'old-%s' "$i" | "$OLD/vaultctl" put app/a >/dev/null; done
printf 'b' | "$OLD/vaultctl" put app/b >/dev/null
stop_vault

echo "== 1. full disk: this release takes over"
snapshot before.sum
$SUDO sh -c "dd if=/dev/zero of=$W/disk/filler bs=1M 2>/dev/null; dd if=/dev/zero of=$W/disk/filler2 bs=4k 2>/dev/null; true"
[ "$(df --output=avail "$W/disk" | tail -1 | tr -d ' ')" -lt 8 ] || fail "the disk isn't full"
if start "$NEW"; then
    if unseal "$NEW" 2>/dev/null; then
        [ "$(ver app/a)" = 3 ] || fail "versions on a full disk: $("$NEW/vaultctl" list)"
        if printf 'full' | "$NEW/vaultctl" put app/a > put.out 2>&1; then
            fail "a write succeeded on a full disk"
        fi
        ok "on a full disk the vault unseals but refuses the write: $(tail -1 put.out)"
    else
        "$NEW/vaultctl" status 2>/dev/null | grep -q '^sealed' || fail "not sealed after the refused unseal"
        grep -q "No space left" serve.log || fail "the log doesn't say the disk is full"
        ok "on a full disk the vault won't unseal (it can't write its audit log) and says why: $(grep -m1 'No space left' serve.log)"
    fi
else
    ok "on a full disk the new release refuses to start: $(tail -1 serve.log)"
fi
stop_vault
$SUDO rm -f "$W/disk/filler2"
snapshot after.sum
same before.sum after.sum || fail "files changed on the full disk"
ok "nothing the old release wrote changed (the audit log only grew: $(wc -c < before.sum.log) -> $(wc -c < after.sum.log) bytes)"

echo "== 1b. nearly full: room for the audit log, not for the write"
$SUDO rm -f "$W/disk/filler"
avail=$(df --output=avail -B1 "$W/disk" | tail -1 | tr -d ' ')
$SUDO sh -c "dd if=/dev/zero of=$W/disk/filler bs=4096 count=$(( (avail - 24576) / 4096 )) 2>/dev/null"
start "$NEW" || fail "didn't start nearly full"
unseal "$NEW" || fail "unseal nearly full"
big=$(dd if=/dev/zero bs=1024 count=48 2>/dev/null | tr '\0' x)
if printf '%s' "$big" | "$NEW/vaultctl" put app/a > put.out 2>&1; then
    fail "a 48 KiB write succeeded with 24 KiB free"
fi
ok "a write that doesn't fit is refused: $(tail -1 put.out)"
grep -q "disk is full: free space on it" serve.log || fail "the log doesn't say to free space"
ok "the log says what to do: $(grep -m1 -o 'The data directory.s disk is full[^(]*' serve.log)"
echo "   the vault's log: $(grep -v 'backup \|listening' serve.log | tail -12 | tr '\n' '|')"
for _ in $(seq 1 20); do "$NEW/vaultctl" status >/dev/null 2>&1 && break; sleep 0.5; done
st=$("$NEW/vaultctl" status 2>&1 || true)
case $st in
sealed*) unseal "$NEW" 2>/dev/null || true ;;
esac
stop_vault

echo "== 2. space comes back"
$SUDO rm -f "$W/disk/filler"
start "$NEW" || fail "didn't start after space came back"
unseal "$NEW" || fail "unseal after space came back"
[ "$(ver app/a)" = 3 ] || fail "app/a is at version $(ver app/a), want 3 (the refused write must not exist)"
printf 'new-4' | "$NEW/vaultctl" put app/a >/dev/null || fail "write after space came back"
[ "$(ver app/a)" = 4 ] || fail "the write took version $(ver app/a), want 4"
"$NEW/vaultctl" audit verify | grep -q '^ok' || fail "audit chain after the full disk: $("$NEW/vaultctl" audit verify 2>&1)"
ok "the refused write left nothing; the next one takes version 4; the audit chain verifies"
stop_vault

echo "== 3. read-only disk"
snapshot before.sum
$SUDO mount -o remount,ro "$W/disk"
if start "$NEW"; then
    if unseal "$NEW" 2>/dev/null; then
        if printf 'ro' | "$NEW/vaultctl" put app/a > put.out 2>&1; then
            fail "a write succeeded on a read-only disk"
        fi
        ok "on a read-only disk the vault unseals but refuses writes: $(tail -1 put.out)"
    else
        ok "on a read-only disk the vault refuses to unseal"
    fi
else
    ok "on a read-only disk the new release refuses to start: $(tail -1 serve.log)"
fi
stop_vault
snapshot after.sum
same before.sum after.sum || fail "the read-only disk's files changed"
cmp -s before.sum.log after.sum.log || fail "the audit log changed on a read-only disk"
ok "nothing on the read-only disk changed"
grep -q "disk is read-only: make it writable" serve.log || fail "the log doesn't say to make the disk writable"
ok "the log says what to do: $(grep -m1 -o 'The data directory.s disk is read-only[^(]*' serve.log)"

echo "== 4. writable again"
$SUDO mount -o remount,rw "$W/disk"
start "$NEW" || fail "didn't start on the writable disk"
unseal "$NEW" || fail "unseal on the writable disk"
[ "$(ver app/a)" = 4 ] && [ "$(ver app/b)" = 1 ] || fail "versions: $("$NEW/vaultctl" list)"
printf 'new-5' | "$NEW/vaultctl" put app/a >/dev/null || fail "write on the writable disk"
[ "$(ver app/a)" = 5 ] || fail "version $(ver app/a), want 5"
"$NEW/vaultctl" audit verify | grep -q '^ok' || fail "audit chain: $("$NEW/vaultctl" audit verify 2>&1)"
"$NEW/vaultctl" backup now >/dev/null && "$NEW/vaultctl" backup verify >/dev/null || fail "backup on the writable disk"
ok "everything is there, a write takes version 5, the audit chain and a fresh backup verify"
echo "disk-drill: PASS ($n checks)"
