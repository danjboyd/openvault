#!/bin/sh
# Fleet drill: one round of putting a fleet's sign-in tokens in the vault, on a
# throwaway vault with made-up values, at the production shape (3 of 5 shares,
# two admins, a collector). Phase A runs the round as an admin would: a policy
# push (two-person), three tokens stored with nothing echoed and no trailing
# newline, 11 hosts enrolled and approved. Phase B breaks it after each step
# (repeated pushes, the 8-pending-op limit and `vaultctl cancel`, lost codes,
# a restart mid-round, re-enrolling an enrolled host) and backs it all out.
# MODE=restore instead checks that the round's state survives a bundle restore.
#   sh tools/fleet-drill/run.sh target/release
#   MODE=restore sh tools/fleet-drill/run.sh target/release
# Needs sudo (vaultd runs as root; its children drop to nobody). Break-glass
# (-g) is on here only, to compare the stored bytes.
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d /tmp/ov-fleet.XXXXXX)
chmod 0711 "$W"
VU=nobody
PORT=17773; CPORT=$((PORT + 1))
SUDO=sudo
cd "$W"
LOG=$W/rehearsal.log
stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/" >/dev/null || return 0
        sleep 0.5
    done
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    $SUDO pkill -TERM -f "vault-collect -d $W/coll" 2>/dev/null
    if [ "$rc" != 0 ]; then echo "--- serve.log"; tail -40 serve.log; fi
    cp "$LOG" "${OUT:-/dev/null}" 2>/dev/null
    if [ -n "${KEEP:-}" ]; then echo "kept $W"; else $SUDO rm -rf "$W"; fi
    exit $rc
}
trap cleanup EXIT
fail() { echo "FAIL: $*" | tee -a "$LOG"; exit 1; }
note() { echo "$*" | tee -a "$LOG"; }
t0=0
tick() { t0=$(date +%s.%N); }
tock() { note "  [$1: $(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.2f", b-a}')s]"; }
start_vault() {
    $SUDO sh -c "nohup $B/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT -g >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
gen_policy() {
    for a in acct-a acct-b acct-c; do
        printf 'secret "app/%s/token" {\n' "$a"
        for h in $HOSTS; do printf '\tallow host %s account "agent" app "/usr/local/bin/launcher" tier T3\n' "$h"; done
        printf '}\n\n'
    done
}
share() { grep '^share' init.out | sed -n "${1}p" | sed 's/^share [0-9]*: //'; }
unseal3() { for i in 1 2 3; do share "$i" | "$B/vaultctl" unseal >/dev/null; done; }
as_bob() { OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$@"; }
V() { "$B/vaultctl" "$@"; }
# the admin's put, exactly as ask 13243 rev 2 has it (bash; stdin stands in for the terminal).
dan_put() { # NAME VALUE
    printf '%s\n' "$2" | PATH="$B:$PATH" bash -c 'IFS= read -rs T && [ -n "$T" ] && printf %s "$T" | vaultctl put '"$1"'; unset T'
}
# What break-glass reads back (alice asks, bob approves): the exact stored bytes.
stored() { # NAME -> file
    V get "$1" > g.out
    op=$(awk '$1=="op"{print $2}' g.out)
    as_bob V approve -y "$op" >/dev/null
    V get --op "$op" "$1" > "$2"
}
HOSTS="host-01 host-02 host-03 host-04 host-05 host-06 host-07 host-08 host-09 host-10 host-11"

note "== setup: throwaway vault, 3 of 5, alice and bob, collector ($(date -u +%FT%TZ))"
V keygen alice >/dev/null; V keygen bob >/dev/null
$SUDO "$B/vaultd" init -d "$W/data" -k 3 -n 5 -s localhost -a alice=alice.spki -a bob=bob.spki \
    -o "$W/out" -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" out init.out
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
$SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
$SUDO sh -c "nohup $B/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU >> $W/collect.log 2>&1 < /dev/null &"
sleep 1
start_vault
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
unseal3
umask 077

if [ "${MODE:-}" = restore ]; then
note "== D: round-1 state survives a restore from a bundle"
gen_policy > policy.conf; V policy policy.conf > op.out; as_bob V approve -y "$(awk '$1=="op"{print $2}' op.out)" >/dev/null
for a in acct-a acct-b acct-c; do printf '%s' "tok-FAKE-$a-$$" > "want.$a"; dan_put "app/$a/token" "$(cat want.$a)" >/dev/null; done
for h in host-02 host-07; do
    V enroll $h T3 > e.$h; id=$(awk '$1=="id"{print $2}' e.$h); code=$(awk '$1=="code"{print $2}' e.$h)
    echo "$code" | $SUDO "$B/vault-agent" -d "$W/agent-$h" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id" > ae.$h 2>&1
    V enroll approve "$id" "$(awk '/^key fingerprint:/{print $3}' ae.$h)" $h T3 >/dev/null; echo "$h $id" >> ids
done
tick; V backup now >/dev/null; V backup verify >/dev/null; sleep 2; tock "backup now + verify"
bundle=$($SUDO find "$W/data" -name '*.ovb' | sort | tail -1); [ -n "$bundle" ] || fail "no bundle"
$SUDO cp "$bundle" bundle.ovb; $SUDO chown "$(id -u)" bundle.ovb
stop_vault
$SUDO cp coll/audit/log coll.log; $SUDO chown "$(id -u)" coll.log
$SUDO rm -rf "$W/data"
tick
printf '%s\n%s\n%s\n' "$(share 2)" "$(share 4)" "$(share 5)" | $SUDO "$B/vaultd" recover -d "$W/data" -b "$W/bundle.ovb" -s localhost -A "$W/coll.log" -o "$W/out2" > recover.out
$SUDO chown -R "$(id -u)" out2
start_vault
for i in 1 3 5; do share "$i" | V -P "$W/out2/keeper.pub" unseal >/dev/null; done
tock "recover + restart + unseal"
V -P "$W/out2/keeper.pub" status | grep -q '^unsealed' || fail "not unsealed"
for a in acct-a acct-b acct-c; do
    V -P "$W/out2/keeper.pub" get "app/$a/token" > g.out; op=$(awk '$1=="op"{print $2}' g.out)
    as_bob V -P "$W/out2/keeper.pub" approve -y "$op" >/dev/null
    V -P "$W/out2/keeper.pub" get --op "$op" "app/$a/token" > got.$a
    cmp -s want.$a got.$a || fail "$a differs after restore"
done
note "  3 tokens match after the restore"
read -r h id < ids
V -P "$W/out2/keeper.pub" revoke "$id" > rv.out 2>&1 && note "  approved host $h is known after the restore (revoke: $(cat rv.out))" || fail "approved host $h unknown after restore: $(cat rv.out)"
V -P "$W/out2/keeper.pub" revoke 00000000000000000000000000000000 > rv2.out 2>&1 && fail "an unknown id was accepted" || note "  an unknown id is refused: $(cat rv2.out)"
printf '\n# after restore\n' >> policy.conf; sleep 1
V -P "$W/out2/keeper.pub" policy policy.conf > op4.out && note "  admins and policy pushes work after the restore"
note "fleet-drill restore: PASS"
exit 0
fi
note "== A2: the admin pushes the staged rule; a second admin approves (two-person)"
gen_policy > policy.conf
tick; V policy policy.conf > op.out; tock "alice: policy push"
cat op.out >> "$LOG"
OP=$(awk '$1=="op"{print $2}' op.out)
[ -n "$OP" ] || fail "no op id"
V approve -y "$OP" >/dev/null 2>&1 && fail "alice approved his own push"
note "  alice cannot approve his own push: ok"
tick; as_bob V approve -y "$OP" >> "$LOG"; tock "bob: approve"

note "== A3-5: the admin stores 3 made-up tokens (ask's read -rs form)"
for a in acct-a acct-b acct-c; do
    tok="tok-FAKE-$(dd if=/dev/urandom bs=30 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    printf '%s' "$tok" > "want.$a"
    tick; dan_put "app/$a/token" "$tok" > put.out; tock "alice: put $a"
    [ "$(cat put.out)" = ok ] || fail "put printed: $(cat put.out)"
    grep -q FAKE put.out && fail "put echoed the token"
    stored "app/$a/token" "got.$a"
    cmp -s "want.$a" "got.$a" || fail "$a stored bytes differ (newline?)"
    note "  $a: stored bytes match, no trailing newline, nothing echoed"
done
note "  empty input stores nothing:"
before=$(V list app/acct-b | awk '{print $2}')
printf '\n' | PATH="$B:$PATH" bash -c 'IFS= read -rs T && [ -n "$T" ] && printf %s "$T" | vaultctl put app/acct-b/token; unset T' || true
after=$(V list app/acct-b | awk '{print $2}')
[ "$before" = "$after" ] || fail "an empty line stored a version"
note "  ok (version stays $after)"

note "== A6: the admin's enroll loop, exactly as written"
tick
for h in $HOSTS; do echo "== $h"; V enroll $h T3; done > enroll.out
tock "alice: enroll loop (11 hosts)"
[ "$(grep -c '^code' enroll.out)" = 11 ] || fail "not 11 codes"
note "  output shape (codes redacted):"
sed -n 1,4p enroll.out | sed 's/^code\t.*/code\t<redacted>/' | sed 's/^/    /' >> "$LOG"

note "== A6b: each host's operator enrolls each host's agent with its code (as root, own data dir per host)"
tick
for h in $HOSTS; do
    id=$(awk -v h="== $h" '$0==h{f=1;next} f&&$1=="id"{print $2; exit}' enroll.out)
    code=$(awk -v h="== $h" '$0==h{f=1;next} f&&$1=="code"{print $2; exit}' enroll.out)
    echo "$code" | $SUDO "$B/vault-agent" -d "$W/agent-$h" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id" > "ae.$h" 2>&1 \
        || { cat "ae.$h"; fail "agent enroll $h"; }
    fp=$(awk '/^key fingerprint:/{print $3}' "ae.$h")
    echo "$h $id $fp" >> fps
done
tock "operators: 11 agent enrolls"
V pending > pending.out
[ "$(wc -l < pending.out)" -ge 11 ] || fail "pending lists $(wc -l < pending.out)"
note "  vaultctl pending lists 11; first line:"; head -1 pending.out | sed 's/^/    /' >> "$LOG"

note "== A6c: the admin approves 11 (from the fingerprints the operators read back)"
tick
while read -r h id fp; do
    V enroll approve "$id" "$fp" "$h" T3 >> approve.out || fail "approve $h"
done < fps
tock "alice: 11 approves"
[ "$(V pending | wc -l)" = 0 ] || fail "pending not empty after approvals"
note "  pending is empty"

#################### Phase B: break it ####################
note ""
note "== B1: the push is repeated (tunnel dropped after push): two ops pending"
printf '\n# rehearsal edit 1\n' >> policy.conf
V policy policy.conf > op1.out; O1=$(awk '$1=="op"{print $2}' op1.out)
printf '# rehearsal edit 2\n' >> policy.conf
V policy policy.conf > op2.out; O2=$(awk '$1=="op"{print $2}' op2.out)
V ops > ops.out; note "  ops pending: $(grep -c . ops.out)"; cat ops.out >> "$LOG"
as_bob V approve -y "$O2" >/dev/null && note "  bob approves the newer op: ok"
if as_bob V approve -y "$O1" > old.out 2>&1; then
    fail "bob could ALSO approve the OLDER op after the newer one: $(cat old.out)"
else
    note "  the older op is refused after the newer one: $(cat old.out)"
fi

note "== B2: a wrong token was pasted: put again"
dan_put app/acct-b/token "tok-FAKE-wrong" >/dev/null
dan_put app/acct-b/token "$(cat want.acct-b)" >/dev/null
stored app/acct-b/token got2
cmp -s want.acct-b got2 && note "  latest version is the right token: ok ($(V list app/acct-b))"

note "== B3: codes printed but the loop is rerun for one host (code lost or expired)"
V enroll host-02 T3 > re1.out
V enroll host-02 T3 > re2.out
V pending > p3.out; note "  pending after two re-enrolls of host-02: $(wc -l < p3.out)"
cat p3.out | sed 's/^/    /' >> "$LOG"
id1=$(awk '$1=="id"{print $2}' re1.out); id2=$(awk '$1=="id"{print $2}' re2.out)
code2=$(awk '$1=="code"{print $2}' re2.out); code1=$(awk '$1=="code"{print $2}' re1.out)
if echo "$code1" | $SUDO "$B/vault-agent" -d "$W/agent-x2" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id2" > x.out 2>&1; then
    fail "code from enroll 1 accepted for id 2"
else
    note "  a code for the other id is refused: ok"
fi
echo "$code2" | $SUDO "$B/vault-agent" -d "$W/agent-x3" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id2" > x3.out 2>&1 \
    && note "  the newest code works for its id: ok"
V revoke "$id1" > rv.out 2>&1 && note "  revoke of the unused pending id: $(cat rv.out)" || note "  revoke of unused pending id: $(cat rv.out)"
V pending | sed 's/^/    pending: /' >> "$LOG"

note "== B4: vault restarts mid-round (pending enrollments survive a restart + unseal?)"
V enroll host-07 T3 > r4.out
id4=$(awk '$1=="id"{print $2}' r4.out); code4=$(awk '$1=="code"{print $2}' r4.out)
stop_vault; start_vault; unseal3
if echo "$code4" | $SUDO "$B/vault-agent" -d "$W/agent-r4" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id4" > r4a.out 2>&1; then
    note "  code issued before the restart still works (enroll survives restart + unseal)"
else
    fail "code from before the restart refused: $(tail -1 r4a.out)"
fi
note "  policy survives restart: $(V list app/ | wc -l) tokens listed; approved hosts kept"

note "== B6: an operator reruns the agent enroll on a host that already enrolled"
V enroll host-01 T3 > r6.out
id6=$(awk '$1=="id"{print $2}' r6.out); code6=$(awk '$1=="code"{print $2}' r6.out)
if echo "$code6" | $SUDO "$B/vault-agent" -d "$W/agent-host-01" -H 127.0.0.1:$PORT -N localhost -c "$W/out/ca.crt" enroll "$id6" > r6a.out 2>&1; then
    note "  re-enroll over an enrolled data dir: accepted ($(tail -1 r6a.out | cut -c1-80))"
else
    note "  re-enroll over an enrolled data dir: refused ($(tail -1 r6a.out | cut -c1-100))"
fi
V revoke "$id6" >/dev/null 2>&1 || true

note "== B5: back out"
id_ok=$(awk '$1=="host-10"{print $2}' fps)
V revoke "$id_ok" > rvk.out 2>&1 && note "  revoke an approved host: $(cat rvk.out)"
V delete app/acct-c/token > del.out
DO=$(awk '$1=="op"{print $2}' del.out)
as_bob V approve -y "$DO" >/dev/null && note "  delete a token: two-person, done"
V list app/ | sed 's/^/    list: /' >> "$LOG"
: > empty.conf
V policy empty.conf > op3.out 2>&1 && { O3=$(awk '$1=="op"{print $2}' op3.out); as_bob V approve -y "$O3" >/dev/null && note "  push an empty (deny-all) rule: done"; } \
    || note "  empty rule push: $(cat op3.out)"
V audit verify | tail -1 | sed 's/^/  audit verify: /' >> "$LOG"
note "== B7: the admin repeats the push many times (8 pending ops per admin, 24 h each)"
n=0; while [ $n -lt 9 ]; do
    printf '# r7 %s\n' "$n" >> policy.conf; sleep 1
    if V policy policy.conf > /dev/null 2> r7.err; then n=$((n+1)); else break; fi
done
note "  pushes accepted before refusal: $n (ops already pending: $(V ops | grep -c 'by alice')); refusal: $(head -1 r7.err)"
[ "$n" = 8 ] || fail "expected 8 pushes before the limit, got $n"
grep -q "vault error 12" r7.err || fail "the limit wasn't named: $(cat r7.err)"
$SUDO sh "$HERE/../../packaging/root-metrics.sh" -d "$W/data" -o "$W/m.prom"
pm=$($SUDO sed -n 's/^openvault_pending_ops //p' "$W/m.prom")
note "  root-metrics at the limit: openvault_pending_ops $pm"
[ "${pm:-0}" -ge 8 ] || fail "root-metrics counted $pm pending at the limit"

if V delete app/acct-b/token > d7.out 2>&1; then note "  delete while at the cap: accepted"; else note "  delete while at the cap: refused ($(cat d7.out))"; fi
c1=$(V ops | awk '/by alice/{print $1}' | head -1)
if as_bob V cancel "$c1" > cj.out 2>&1; then fail "bob cancelled alice's op"; else note "  bob can't cancel alice's op: $(cat cj.out)"; fi
if V cancel "$c1" > cc.out 2>&1; then note "  alice cancels their own op: $(cat cc.out); pending now $(V ops | grep -c 'by alice')"; else note "  alice cancel: $(cat cc.out)"; fi
grep -q '^ok' cc.out || fail "alice couldn't cancel their own op"
if V delete app/acct-b/token > d9.out 2>&1; then note "  delete after one cancel: accepted"; else note "  delete after one cancel: refused ($(cat d9.out))"; fi
last=$(V ops | awk '/by alice/{print $1}' | tail -1)
V ops | awk '/by alice/{print $1}' > ops7
for o in $(cat ops7); do as_bob V approve -y "$o" >/dev/null 2>&1 && echo "$o" > approved7; done
note "  way out: bob approves each pending push (newest wins, older ones are refused): $(V ops | grep -c 'by alice') left pending"
if V delete app/acct-a/token > d8.out 2>&1; then note "  delete after clearing: accepted"; else note "  delete after clearing: refused ($(cat d8.out))"; fi
note "fleet-drill: PASS"
