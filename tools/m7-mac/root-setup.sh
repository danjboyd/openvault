#!/bin/sh
# As openvault, with the approved sudo commands only.
set -eu
S="sudo -n"
$S /usr/sbin/dseditgroup -o create -r "OpenVault clients (M7 test)" vault-clients
$S /usr/bin/install -d -o root -g wheel -m 755 /usr/local/libexec/openvault
$S /usr/bin/install -o root -g wheel -m 755 ~/m7/src/target/release/vault-agent /usr/local/libexec/openvault/
$S /usr/bin/install -o root -g wheel -m 755 ~/m7/vault-se-helper /usr/local/libexec/openvault/
$S /usr/bin/install -d -o root -g wheel -m 700 /var/db/openvault-agent
$S /usr/bin/install -o root -g wheel -m 644 ~/m7/drill/out/ca.crt /var/db/openvault-agent/ca.crt
$S /usr/bin/install -o root -g wheel -m 600 ~/m7/drill/code /var/db/openvault-agent/code
$S /usr/bin/install -d -o root -g vault-clients -m 750 /var/run/vault-agent
$S /usr/bin/install -o root -g wheel -m 644 ~/m7/enroll.plist /Library/LaunchDaemons/org.openvault.vault-agent.plist
$S /bin/launchctl bootstrap system /Library/LaunchDaemons/org.openvault.vault-agent.plist
sleep 6
cat /tmp/ov-agent.log
$S /bin/launchctl bootout system/org.openvault.vault-agent || true
$S /bin/rm -f /var/db/openvault-agent/code
dscl . -read /Groups/vault-clients PrimaryGroupID
