#!/bin/sh
# Damage drill: what the vault does with a data directory that was cut
# short or altered on disk while it was stopped. A throwaway vault takes
# acknowledged writes and is stopped; then, each case on a fresh copy:
#   1. torn tail: half a record's worth of bytes appended to the store's
#      log (a crash mid-append) -> the vault opens, drops the tail, and
#      every acknowledged write is there;
#   2. a torn tail on the audit log (the start of an entry, cut off) ->
#      it opens, drops the tail, nothing acknowledged is lost, and the
#      audit chain verifies;
#   2b. arbitrary bytes after the audit log's last entry (not a torn
#      entry: damage) -> refused, and the message says what to do;
#   3. the store's last record cut short (an acknowledged write damaged)
#      -> the vault refuses to serve rather than silently forget it, and
#      says what to do;
#   4. a flipped byte in the store's log, in its root, and in the audit
#      log -> refused or reported, and the message says what to do.
# Prints each message the operator would see. Loopback only, made-up
# secrets.
#   sh tools/damage-drill/run.sh target/release
# Needs sudo or doas.
set -eu
B=$(cd "${1:?target/release dir}" && pwd)
W=$(mktemp -d /tmp/ov-damage.XXXXXX)
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17763
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
D=$W/data
cd "$W"
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $D " 2>/dev/null || true
    for _ in $(seq 1 20); do
        pgrep -f "vaultd (serve|role [a-z]+) -d $D( |\$)" >/dev/null || return 0
        sleep 0.5
    done
    $SUDO pkill -KILL -f "vaultd (serve|role [a-z]+) -d $D( |\$)" 2>/dev/null || true
    sleep 0.5
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    if [ "$rc" != 0 ]; then echo "--- serve.log"; tail -30 serve.log 2>/dev/null; fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
start() {
    : > serve.log
    $SUDO sh -c "nohup $B/vaultd serve -d $D -l 127.0.0.1:$PORT -u $VU -N -D >> $W/serve.log 2>&1 < /dev/null &"
    for _ in $(seq 1 40); do
        "$B/vaultctl" status >/dev/null 2>&1 && return 0
        pgrep -f "vaultd serve -d $D " >/dev/null || return 1
        sleep 0.25
    done
    return 1
}
unseal() {
    for i in 1 2; do
        grep '^share' init.out | sed -n "${i}p" | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal > unseal.out 2>&1 || return 1
    done
}
ver() { "$B/vaultctl" list | awk -F'\t' -v k="$1" '$1==k{print $2}'; }
# What the operator sees: the last lines vaultd logged, and vaultctl's.
said() {
    m=$(grep -m1 'damaged\|corrupt' serve.log || true)
    [ -n "$m" ] || m=$(grep -v 'listening\|backup ' serve.log | tail -3 | tr '\n' '|')
    printf '%s' "$m"; cat unseal.out 2>/dev/null | tr '\n' '|'
}
fresh() { stop_vault; $SUDO rm -rf "$D"; $SUDO cp -a "$W/pristine" "$D"; : > unseal.out; }
size() { $SUDO stat -c %s "$1"; }
flip() { # FILE OFFSET
    b=$($SUDO dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
    printf "$(printf '\\%03o' $(( b ^ 0x5a )))" | $SUDO dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
# Every acknowledged write is there, with its version, and a write works.
intact() {
    [ "$(ver app/a)" = 6 ] && [ "$(ver app/b)" = 2 ] && [ "$(ver app/c)" = 1 ] || fail "$1: versions: $("$B/vaultctl" list 2>&1)"
    printf 'after' | "$B/vaultctl" put app/a >/dev/null || fail "$1: no write after"
    [ "$(ver app/a)" = 7 ] || fail "$1: the next write took version $(ver app/a)"
}
# The vault won't serve damaged data: it doesn't start, or won't unseal,
# or (unsealed) refuses. Never the damaged data as if it were whole.
refused() { # CASE
    if start; then
        if unseal; then
            if [ "$(ver app/a)" = 6 ] && [ "$(ver app/b)" = 2 ]; then
                fail "$1: the vault served the damaged data as whole"
            fi
            fail "$1: the vault unsealed with $("$B/vaultctl" list 2>&1 | tr '\n' ' ')"
        fi
    fi
    echo "   $1: $(said)"
}

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$D" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key

echo "== a vault with acknowledged writes"
start || fail "vaultd didn't start"
unseal || fail "unseal: $(said)"
for i in 1 2 3 4 5 6; do printf 'a-%s' "$i" | "$B/vaultctl" put app/a >/dev/null; done
printf 'b1' | "$B/vaultctl" put app/b >/dev/null
printf 'b2' | "$B/vaultctl" put app/b >/dev/null
printf 'c1' | "$B/vaultctl" put app/c >/dev/null
stop_vault
$SUDO cp -a "$D" "$W/pristine"
SL=$D/log; AL=$D/audit/log; RT=$D/root
ss=$(size "$W/pristine/log"); as=$(size "$W/pristine/audit/log")
echo "   store log $ss bytes, audit log $as bytes"

echo "== 1. a torn tail on the store's log (a crash mid-append)"
fresh
$SUDO sh -c "dd if=$W/pristine/log bs=1 skip=$((ss - 200)) count=120 2>/dev/null >> $SL"
start || fail "1: didn't start: $(said)"
unseal || fail "1: didn't unseal: $(said)"
intact 1
ok "the torn tail is dropped; every acknowledged write is there and the next write works"

echo "== 2. a torn tail on the audit log (an entry's first bytes, the rest never written)"
fresh
# The file's 10-byte header, then entries: the first 40 bytes of the
# first entry (format, seq, part of prev) stand for a later entry cut short.
$SUDO sh -c "dd if=$W/pristine/audit/log bs=1 skip=10 count=40 2>/dev/null >> $AL"
start || fail "2: didn't start: $(said)"
unseal || fail "2: didn't unseal: $(said)"
intact 2
v=$("$B/vaultctl" audit verify 2>&1 || true)
case $v in
ok*) ok "the audit log's torn tail is dropped; writes intact; audit verify: $v" ;;
*) fail "2: the vault serves but the audit chain fails: $v" ;;
esac

echo "== 2b. arbitrary bytes after the audit log's last entry"
fresh
$SUDO sh -c "dd if=$W/pristine/audit/log bs=1 skip=$((as - 3000)) count=1500 2>/dev/null >> $AL"
refused 2b
grep -q "restore.md" serve.log || fail "2b: the message doesn't say what to do"
ok "bytes that aren't a torn entry are refused, with what to do"

echo "== 3. the store's last record cut short (an acknowledged write damaged)"
fresh
$SUDO truncate -s $((ss - 40)) "$SL"
refused 3
grep -q "restore.md" serve.log || fail "3: the message doesn't say what to do"
ok "a damaged acknowledged record is refused, not forgotten"

echo "== 4a. a flipped byte in the middle of the store's log"
fresh
flip "$SL" $((ss / 2))
refused 4a
grep -q "restore.md" serve.log || fail "4a: the message doesn't say what to do"
ok "a flipped byte in the store's log is refused"

echo "== 4b. a flipped byte in the store's root"
fresh
flip "$RT" $(( $(size "$RT") / 2 ))
refused 4b
grep -q "restore.md" serve.log || fail "4b: the message doesn't say what to do"
ok "a flipped byte in the signed root is refused"

echo "== 4c. a flipped byte in the middle of the audit log"
fresh
flip "$AL" $((as / 2))
if start && unseal; then
    v=$("$B/vaultctl" audit verify 2>&1 || true)
    case $v in
    ok*) fail "4c: audit verify passes a flipped byte: $v" ;;
    esac
    echo "   4c: the vault serves; audit verify says: $v"
    ok "a flipped byte in the audit log is reported by audit verify"
else
    echo "   4c: $(said)"
    grep -q "restore.md" serve.log || fail "4c: the message doesn't say what to do"
    ok "a flipped byte in the audit log stops the vault, with what to do"
fi

echo "damage-drill: PASS ($n checks)"
