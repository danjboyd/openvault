#!/bin/sh
set -eu
. ~/m7/drill-env.sh
B=$HOME/m7/src/target/release
S="sudo -n"
ID=$(cat ~/m7/drill/id)
"$B/vaultctl" pending
"$B/vaultctl" enroll approve "$ID" "${1:?fingerprint from the enroll log}" mac-test
$S /bin/rm -f /tmp/ov-agent.log
$S /usr/bin/install -o root -g wheel -m 644 ~/m7/run.plist /Library/LaunchDaemons/org.openvault.vault-agent.plist
$S /bin/launchctl bootstrap system /Library/LaunchDaemons/org.openvault.vault-agent.plist
sleep 5
cat /tmp/ov-agent.log
ps -axo user,pid,ppid,command | grep -E "vault-(agent|se-helper)" | grep -v grep
