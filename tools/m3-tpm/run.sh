#!/bin/sh
# M3 acceptance on Linux with swtpm (docs/m3-plan.md): a swtpm host whose
# EK certificate chains to a pushed EK CA enrolls at T1 (TPM evidence,
# credential activation) and can fetch a T1-only secret; after a PCR is
# extended, its next renewal suspends it (tier none: no certificate, no
# secrets) until an admin re-approves the new measurements.
# Usage: tools/m3-tpm/run.sh TARGETDIR   (after cargo build --release)
# Needs swtpm, swtpm_setup, swtpm_localca and tpm2-tools. vaultd runs as
# root, sandboxed (seccomp and Landlock, DECISIONS N25), loopback only.
# AGENT_ROOT=1 runs vault-agent as root too: hardened and sandboxed.
set -eu
B=$(cd "${1:?target/release dir}" && pwd)
R=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d /tmp/ov-m3.XXXXXX)
# The children drop to this user (N64); it must reach the data dirs.
VU=${OV_USER:-nobody}
chmod 0711 "$W"
PORT=17643
TPORT=${TPM_PORT:-23511}
cd "$W"
SUDO=sudo
AGENT=
cleanup() {
    rc=$?
    set +e
    if [ -s "$W/agent.log" ]; then echo "--- agent.log"; cat "$W/agent.log"; fi
    if [ -n "$AGENT" ]; then $SUDO kill "$AGENT" 2>/dev/null; fi
    $SUDO pkill -TERM -f "vaultd serve -d $W/data" 2>/dev/null
    if [ -f "$W/tpm.pid" ]; then kill "$(cat "$W/tpm.pid")" 2>/dev/null; fi
    if [ -f "$W/tpm2.pid" ]; then kill "$(cat "$W/tpm2.pid")" 2>/dev/null; fi
    sleep 1
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }

echo "--- swtpm with an EK certificate from a private local CA"
mkdir ca state
cat > localca.conf <<C
statedir = $W/ca
signingkey = $W/ca/signkey.pem
issuercert = $W/ca/issuercert.pem
certserial = $W/ca/certserial
C
: > localca.options
cat > setup.conf <<C
create_certs_tool = $(command -v swtpm_localca)
create_certs_tool_config = $W/localca.conf
create_certs_tool_options = $W/localca.options
active_pcr_banks = sha256
C
swtpm_setup --tpm2 --tpmstate "$W/state" --config "$W/setup.conf" \
    --create-ek-cert --overwrite > setup.log 2>&1 || { cat setup.log; fail "swtpm_setup"; }
cat ca/swtpm-localca-rootca-cert.pem ca/issuercert.pem > ekca.pem
start_tpm() {
    swtpm socket --tpm2 --tpmstate dir="$W/state" --server type=tcp,port=$TPORT \
        --ctrl type=tcp,port=$((TPORT + 1)) --flags startup-clear --daemon --pid file="$W/tpm.pid"
}
start_tpm
TCTI=swtpm:port=$TPORT

echo "--- vault"
"$B/vaultctl" keygen alice >/dev/null
"$B/vaultctl" keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" > init.out
$SUDO chown -R "$(id -u)" "$W/out" init.out
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
$SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -N > $W/serve.log 2>&1 < /dev/null &"
sleep 2
for n in 1 2; do grep '^share' init.out | sed -n ${n}p | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal; done
cc -O2 -I"$R/../../crates/client-ffi/include" -o fetch "$R/../m2-smoke/fetch.c" "$B/libvaultclient.a" \
    -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
cat > policy.conf <<P
secret "app/t1" {
    allow host web01 account "$(id -un)" app "$W/fetch" tier T1
    lease soft 5m hard 1h
}
P
"$B/vaultctl" policy policy.conf > op.out
# Two-person (M3 step 6): alice can't approve her own push; bob can.
OP=$(awk '$1=="op"{print $2}' op.out)
if "$B/vaultctl" approve -y "$OP"; then echo "FAIL: requester approved own op"; exit 1; fi
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$OP"
printf 'hunter2' | "$B/vaultctl" put app/t1
"$B/vaultctl" ekca ekca.pem

echo "--- enroll at T1 with the agent's keys in the TPM"
"$B/vaultctl" enroll web01 T1 > enroll.out
ID=$(awk '$1=="id"{print $2}' enroll.out); CODE=$(awk '$1=="code"{print $2}' enroll.out)
echo "$CODE" | "$B/vault-agent" -d "$W/agent" -t "$TCTI" enroll "$ID" | tee agent-enroll.out
FP=$(awk '/^key fingerprint:/{print $3}' agent-enroll.out)
"$B/vaultctl" pending | tee pending.out
grep -q "evidence T1" pending.out || fail "TPM host with a trusted EK certificate is not T1"
"$B/vaultctl" enroll approve "$ID" "$FP" web01 T1

mkdir -p "$W/run"
export OPENVAULT_AGENT_SOCKET=$W/run/agent.sock
start_agent() {
    $SUDO rm -f "$W/run/agent.sock"
    if [ "${AGENT_ROOT:-0}" = 1 ]; then
        # The socket takes the directory's group (setgid), as in m2-smoke.
        chmod 2770 "$W/run"
        $SUDO sh -c "nohup $B/vault-agent -H $OPENVAULT_ADDR -N $OPENVAULT_NAME -c $OPENVAULT_CA -d $W/agent -s $W/run/agent.sock run >> $W/agent.log 2>&1 < /dev/null & echo \$! > $W/agent.pid"
        AGENT=$(cat "$W/agent.pid")
    else
        nohup "$B/vault-agent" -d "$W/agent" -s "$W/run/agent.sock" run -D >> agent.log 2>&1 < /dev/null &
        AGENT=$!
    fi
    for i in $(seq 1 20); do [ -S "$W/run/agent.sock" ] && break; sleep 0.5; done
    sleep 2
}
stop_agent() {
    $SUDO kill "$AGENT"
    while $SUDO kill -0 "$AGENT" 2>/dev/null; do sleep 0.2; done
    AGENT=
}

echo "--- T1 host fetches a T1-only secret"
start_agent
./fetch app/t1 > got.out || fail "T1 fetch refused"
grep -q "len=7" got.out || fail "wrong value"

echo "--- a copy of the host's state on another TPM is useless (clone)"
mkdir state2
swtpm_setup --tpm2 --tpmstate "$W/state2" --config "$W/setup.conf" \
    --create-ek-cert --overwrite > setup2.log 2>&1 || { cat setup2.log; fail "swtpm_setup 2"; }
swtpm socket --tpm2 --tpmstate dir="$W/state2" --server type=tcp,port=$((TPORT + 2)) \
    --ctrl type=tcp,port=$((TPORT + 3)) --flags startup-clear --daemon --pid file="$W/tpm2.pid"
cp -R "$W/agent" "$W/clone"
echo "swtpm:port=$((TPORT + 2))" > "$W/clone/tcti"
if "$B/vault-agent" -d "$W/clone" -s "$W/run/clone.sock" run -D > clone.log 2>&1 & then
    CLONE=$!
    sleep 3
    if kill -0 "$CLONE" 2>/dev/null; then kill "$CLONE"; fail "cloned state started on another TPM"; fi
fi
cat clone.log
kill "$(cat "$W/tpm2.pid")"; rm -f "$W/tpm2.pid"
./fetch app/t1 > got1b.out || fail "the real host lost access after the clone attempt"

echo "--- extend PCR 7 (a changed boot) and restart the agent"
stop_agent
TPM2TOOLS_TCTI=$TCTI tpm2_pcrextend \
    7:sha256=0000000000000000000000000000000000000000000000000000000000000001
start_agent
if ./fetch app/t1 > got2.out 2>&1; then fail "altered PCR still fetched"; fi
grep -q "refused (code 9)" agent.log || fail "agent did not see the attestation failure"
"$B/vaultctl" pending | tee pending2.out
grep -q SUSPENDED pending2.out || fail "host not listed as suspended"
echo "--- re-approval (signed over the new record) adopts the new PCRs"
"$B/vaultctl" enroll approve "$ID" "$FP" web01 T1
stop_agent; start_agent
./fetch app/t1 > got3.out || fail "re-approved host refused"
grep -q "len=7" got3.out || fail "wrong value after re-approval"

echo "--- logs"; cat serve.log
echo "PASS: T1 enrollment, a cloned state is useless on another TPM, PCR change suspends, re-approval restores"
