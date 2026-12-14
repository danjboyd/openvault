#!/bin/sh
# Part 1, as user openvault on the test Mac: a throwaway test vault on
# loopback (-D: development mode, unprivileged), made-up secret, an
# enrollment code for the agent. W = ~/m7/drill.
set -eu
B=$HOME/m7/src/target/release
W=$HOME/m7/drill
rm -rf "$W"; mkdir -p "$W"; cd "$W"
PORT=17543; CPORT=17544
"$B/vaultctl" keygen alice >/dev/null; "$B/vaultctl" keygen bob >/dev/null
"$B/vaultd" init -D -d "$W/data" -k 2 -n 3 -s localhost -a alice=alice.spki -a bob=bob.spki -o "$W/out" -C 127.0.0.1 > init.out
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
nohup "$B/vault-collect" -d "$W/coll" -l 127.0.0.1:$CPORT -D > collect.log 2>&1 < /dev/null &
echo $! > collect.pid
nohup "$B/vaultd" serve -d "$W/data" -l 127.0.0.1:$PORT -L 127.0.0.1:$CPORT -g -D > serve.log 2>&1 < /dev/null &
echo $! > serve.pid
sleep 2
. "$W/../drill-env.sh"
grep '^share' init.out | sed -n 1p | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal
grep '^share' init.out | sed -n 2p | sed 's/^share [0-9]*: //' | "$B/vaultctl" unseal
cat > policy.conf <<P
secret "app/key" {
    allow host mac-test account "openvault" app "$W/fetch" tier T3
    lease soft 5m hard 1h
}
P
"$B/vaultctl" policy policy.conf > op.out
OPENVAULT_CERT=$W/out/bob.crt OPENVAULT_KEY=$W/bob.key "$B/vaultctl" approve -y "$(awk '$1=="op"{print $2}' op.out)"
printf 'made-up-test-value' | "$B/vaultctl" put app/key
"$B/vaultctl" enroll mac-test > enroll.out
awk '$1=="id"{print $2}' enroll.out > id; awk '$1=="code"{print $2}' enroll.out > code
cc -O2 -I"$HOME/m7/src/crates/client-ffi/include" -o fetch "$HOME/m7/src/tools/m2-smoke/fetch.c" "$B/libvaultclient.a" -framework Security -framework CoreFoundation -lc -lm
"$B/vaultctl" status
echo "vault up; enrollment $(cat id)"
