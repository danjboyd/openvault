#!/bin/sh
# M2 end-to-end smoke with the real binaries (OpenBSD build VM or Linux):
# vaultd serve (privsep), vaultctl enroll/approve/policy/rotate/delete/revoke,
# vault-agent enroll + run, and a C program linked against libvaultclient.
# Usage: tools/m2-smoke/run.sh TARGETDIR   (after cargo build --release --workspace)
# vaultd runs sandboxed (pledge/unveil on OpenBSD, seccomp/Landlock on
# Linux). SMOKE_DEV=1 serves with -D (development mode, loopback only). SMOKE_TCTI (for example
# swtpm:port=2321) enrolls the agent with its keys in that TPM.
# SMOKE_AGENT_HOST (for example "$(hostname).local") makes the agent reach the
# vault by a name that nsswitch.conf resolves through a module (vaultd then
# listens on all addresses): the hardened agent must survive loading it.
# SMOKE_WRAP (for example "strace -f -ff -o /some/dir/t") prefixes the
# vaultd serve and vault-agent run commands, to trace their syscalls.
set -eu
B=${1:?target/release dir}
R=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d /tmp/ov-m2.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17543
LISTEN=127.0.0.1; [ -z "${SMOKE_AGENT_HOST:-}" ] || LISTEN=0.0.0.0
cd "$W"
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
AGENT=
cleanup() {
    rc=$?
    set +e
    if [ -s "$W/agent.log" ]; then echo "--- agent.log"; cat "$W/agent.log"; fi
    if [ -n "$AGENT" ]; then kill "$AGENT" 2>/dev/null; fi
    $SUDO pkill -TERM -f "vault-agent .*-d $W/agent" 2>/dev/null
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null
    $SUDO pkill -TERM -f "vault-collect -d $W/coll" 2>/dev/null
    sleep 1
    # SMOKE_KEEP=1 keeps the work directory for inspection.
    if [ -n "${SMOKE_KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT

"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
DEV=; [ "${SMOKE_DEV:-0}" = 1 ] && DEV=-D
WRAP=${SMOKE_WRAP:-}
# The off-box collector (M6 piece 1), on loopback here.
CPORT=$((PORT + 1))
mkdir "$W/coll"
cp "$W/out/ca.crt" "$W/out/collect.crt" "$W/out/collect.key" "$W/coll/"
$SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU $DEV > $W/collect.log 2>&1 < /dev/null &"
$SUDO sh -c "nohup $WRAP $B/vaultd serve -d $W/data -l $LISTEN:$PORT -u $VU -L 127.0.0.1:$CPORT -g $DEV > $W/serve.log 2>&1 < /dev/null &"
sleep 2
grep '^share' init.out | sed -n 1p | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal
grep '^share' init.out | sed -n 2p | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal

echo "--- the children run as $VU, not root (N64)"
if [ -z "$WRAP" ]; then
    PP=$(pgrep -f "vaultd serve -d $W/data" | head -n 1)
    [ -n "$PP" ] || { echo "FAIL: no vaultd parent"; exit 1; }
    users=$(ps -o user= -p "$(pgrep -P "$PP" | tr '\n' ',' | sed 's/,$//')" | sort -u)
    echo "children: $users"
    [ "$users" = "$VU" ] || { echo "FAIL: children run as: $users"; exit 1; }
    CP=$(pgrep -f "vault-collect -d $W/coll" | head -n 1)
    [ -n "$CP" ] || { echo "FAIL: no vault-collect"; exit 1; }
    cu=$(ps -o user= -p "$CP")
    echo "vault-collect: $cu (N68)"
    [ "$cu" = "$VU" ] || { echo "FAIL: vault-collect runs as: $cu"; exit 1; }
fi

echo "--- policy, secret, enrollment"
# Native libraries Rust's std needs (from rustc --print native-static-libs).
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
    lease soft 5m hard 1h
}
P
"$B/vaultctl" policy policy.conf > op.out
# Two-person (M3 step 6): alice can't approve her own push; bob can.
OP=$(awk '$1=="op"{print $2}' op.out)
if "$B/vaultctl" approve -y "$OP"; then echo "FAIL: requester approved own op"; exit 1; fi
# Without -y, approve asks on the terminal; with none, it signs nothing.
if OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve "$OP" < /dev/null; then
    echo "FAIL: approved without confirmation"; exit 1
fi
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$OP"
printf 'hunter2' | "$B/vaultctl" put app/key
"$B/vaultctl" enroll web01 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out); CODE=$(awk '$1=="code"{print $2}' enroll.out)
TPMOPT=; [ -n "${SMOKE_TCTI:-}" ] && TPMOPT="-t $SMOKE_TCTI"
echo "$CODE" | "$B/vault-agent" -d "$W/agent" $TPMOPT enroll "$ID" | tee agent-enroll.out
[ -n "$TPMOPT" ] && { [ -f "$W/agent/tpm.blobs" ] && [ ! -f "$W/agent/identity.key" ] || {
    echo "FAIL: TPM enrollment left a software key"; exit 1; }; echo "agent keys are in the TPM"; }
FP=$(awk '/^key fingerprint:/{print $3}' agent-enroll.out)
"$B/vaultctl" pending
echo "--- approving the wrong fingerprint must fail"
if "$B/vaultctl" enroll approve "$ID" 00000000:00000000:00000000:00000000 web01; then echo "FAIL: wrong fingerprint approved"; exit 1; fi
echo "--- approving under another hostname must fail"
if "$B/vaultctl" enroll approve "$ID" "$FP" db-prod; then echo "FAIL: relabelled approval accepted"; exit 1; fi
"$B/vaultctl" enroll approve "$ID" "$FP" web01

echo "--- agent"
mkdir -p "$W/run"
if [ "${AGENT_ROOT:-0}" = 1 ]; then
    # As root: hardened, and on OpenBSD pledged/unveiled. The socket takes
    # the directory's group (BSD semantics; on Linux set it with setgid).
    chmod 2770 "$W/run"
    $SUDO sh -c "nohup $WRAP $B/vault-agent -H ${SMOKE_AGENT_HOST:-127.0.0.1}:$PORT -N $OPENVAULT_NAME -c $OPENVAULT_CA -d $W/agent -s $W/run/agent.sock run > $W/agent.log 2>&1 < /dev/null &"
    AGENT=
else
    nohup $WRAP "$B/vault-agent" -d "$W/agent" -s "$W/run/agent.sock" run -D > agent.log 2>&1 < /dev/null &
    AGENT=$!
fi
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S "$W/run/agent.sock" ] && break; sleep 0.5; done
sleep 1
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
./fetch app/key
./fetch app/nope || true
echo "--- rotate (agent must drop its cached copy)"
printf 'hunter3' | "$B/vaultctl" rotate app/key
sleep 0.5
./fetch app/key
echo "--- break-glass get (-g; two-person; the value is sealed to vaultctl)"
"$B/vaultctl" get app/key > get.out
GOP=$(awk '$1=="op"{print $2}' get.out)
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$GOP"
if OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" get --op "$GOP" app/key; then
    echo "FAIL: another admin collected the read"; exit 1
fi
[ "$("$B/vaultctl" get --op "$GOP" app/key)" = hunter3 ] || { echo "FAIL: break-glass value"; exit 1; }
if "$B/vaultctl" get --op "$GOP" app/key; then echo "FAIL: collected twice"; exit 1; fi
echo "--- delete (two-person; agents drop the name once approved)"
"$B/vaultctl" delete app/key > del.out
DOP=$(awk '$1=="op"{print $2}' del.out)
./fetch app/key
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$DOP"
if OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$DOP"; then
    echo "FAIL: an operation ran twice"; exit 1
fi
sleep 0.5
if ./fetch app/key; then echo "FAIL: deleted secret still served"; exit 1; fi
[ -z "$("$B/vaultctl" ops)" ] || { echo "FAIL: operations left pending"; exit 1; }
# M6: every request above was logged. The header alone is 10 bytes; a
# full run writes hundreds of entries (exact checks are audit verify's).
AUDIT_BYTES=$($SUDO wc -c "$W/data/audit/log" 2>/dev/null | awk '{print $1}')
AUDIT_BYTES=${AUDIT_BYTES:-0}
[ "$AUDIT_BYTES" -gt 10000 ] || { echo "FAIL: audit log has $AUDIT_BYTES bytes"; exit 1; }
echo "audit log: $AUDIT_BYTES bytes"
"$B/vaultctl" audit tail 5
"$B/vaultctl" audit tail 5 | grep -q "audit-tail" || { echo "FAIL: audit tail shows no audit-tail entry"; exit 1; }
"$B/vaultctl" audit verify | tee verify.out
grep -q "^ok:" verify.out || { echo "FAIL: audit verify"; exit 1; }
# Offline: a copy of the log, checked with only keeper.pub and audit.pub.
$SUDO cat "$W/data/audit/log" > audit.copy
"$B/vaultctl" audit check audit.copy | tee check.out
grep -q "^ok:" check.out || { echo "FAIL: audit check"; exit 1; }
cp audit.copy audit.bad
for c in X Y; do
    printf "$c" | dd of=audit.bad bs=1 seek=5000 conv=notrunc 2>/dev/null
    cmp -s audit.copy audit.bad || break
done
if "$B/vaultctl" audit check audit.bad; then echo "FAIL: a changed byte passed audit check"; exit 1; fi
echo "audit check refused a changed byte"
# The collector's copy: a prefix of the vault's log (the vault keeps
# writing), at least as long as the copy above, and sound offline.
sleep 1
$SUDO cat "$W/coll/audit/log" > coll.copy
$SUDO cat "$W/data/audit/log" > audit.now
CB=$(wc -c < coll.copy)
[ "$CB" -ge "$(wc -c < audit.copy)" ] || { echo "FAIL: collector has $CB bytes"; cat collect.log serve.log; exit 1; }
# (No cmp -n on OpenBSD: compare the log's first CB bytes.)
dd if=audit.now of=audit.prefix bs="$((CB + 0))" count=1 2>/dev/null
cmp coll.copy audit.prefix || { echo "FAIL: collector's copy differs from the log"; exit 1; }
"$B/vaultctl" audit check coll.copy | tee coll.out
grep -q "^ok:" coll.out || { echo "FAIL: audit check of the collector's copy"; exit 1; }
echo "collector holds $CB bytes, the same entries"
echo "--- revoke"
"$B/vaultctl" revoke "$ID"
sleep 0.5
./fetch app/key || true
echo "--- admins (two-person add and remove; a removed admin is refused at once)"
BOB="env OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key"
"$B/vaultctl" keygen carol >/dev/null
"$B/vaultctl" admin add carol carol.spki > add.out
$BOB "$B/vaultctl" approve -y "$(awk '$1=="op"{print $2}' add.out)"
"$B/vaultctl" admin cert carol > carol.crt
CAROL="env OPENVAULT_CERT=$W/carol.crt OPENVAULT_KEY=$W/carol.key"
$CAROL "$B/vaultctl" status
"$B/vaultctl" admin list
"$B/vaultctl" admin remove carol > rm.out
$BOB "$B/vaultctl" approve -y "$(awk '$1=="op"{print $2}' rm.out)"
if $CAROL "$B/vaultctl" status; then echo "FAIL: removed admin still served"; exit 1; fi
if "$B/vaultctl" admin remove bob; then echo "FAIL: removal below two admins accepted"; exit 1; fi
[ -z "$("$B/vaultctl" ops)" ] || { echo "FAIL: operations left pending"; exit 1; }
if [ -z "$WRAP" ]; then
    echo "--- SIGTERM (rcctl stop): the children are gone when the parent is, and a restart binds at once"
    PP=$(pgrep -f "vaultd serve -d $W/data" | head -n 1)
    KIDS=$(pgrep -P "$PP" | tr '\n' ' ')
    $SUDO kill -TERM "$PP"
    n=0; while kill -0 "$PP" 2>/dev/null || $SUDO kill -0 "$PP" 2>/dev/null; do sleep 0.1; n=$((n + 1)); [ $n -lt 100 ] || { echo "FAIL: parent still running"; exit 1; }; done
    for k in $KIDS; do
        if $SUDO kill -0 "$k" 2>/dev/null; then echo "FAIL: child $k outlived the parent"; exit 1; fi
    done
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT -g $DEV >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
    "$B/vaultctl" status | grep -q "^sealed" || { echo "FAIL: no restart after SIGTERM"; exit 1; }
    echo "children stopped with the parent; restarted sealed"
fi
echo "--- logs"; cat agent.log; cat serve.log; cat collect.log
echo "--- pledge/unveil violations in the kernel log (expect none):"
$SUDO grep -iE "vault-agent.*(pledge|unveil)" /var/log/messages 2>/dev/null | tail -3 || true
