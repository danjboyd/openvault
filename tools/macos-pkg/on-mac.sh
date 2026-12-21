#!/bin/sh
# Install, update and remove packaging/macos for real, on a Mac that may
# be changed (a CI runner): needs sudo, and an OUTDIR made by build.sh.
# It can't enroll (no vault, and a VM has no Secure Enclave), so what runs
# after enrollment is only started, not used.
#   sh tools/macos-pkg/on-mac.sh OUTDIR
set -eu
[ $# -eq 1 ] || { echo "usage: on-mac.sh OUTDIR" >&2; exit 2; }
b=$1
p=$(cd "$(dirname "$0")/../../packaging/macos" && pwd)
J=org.openvault.vault-agent
S=/var/db/openvault-agent
fail() { echo "FAIL: $*"; exit 1; }
! dscl . -read /Users/_vaultagent >/dev/null 2>&1 || fail "already installed here; not touching it"
t=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test \
    -keyout "$t/key" -out "$t/ca.crt" 2>/dev/null

sudo sh "$p/install.sh" -H vault.example:7443 -N vault.example -c "$t/ca.crt" "$b" | tee "$t/out"
grep -q -e "-H vault.example:7443 -N vault.example" "$t/out" || fail "enroll command"
id _vaultagent
uid=$(id -u _vaultagent)
[ "$uid" -gt 300 ] && [ "$uid" -le 450 ] || fail "UID $uid"
[ "$(id -g _vaultagent)" = "$uid" ] || fail "primary group"
[ "$(dscl . -list /Users UniqueID | awk -v u="$uid" '$2 == u' | wc -l)" -eq 1 ] || fail "UID $uid is shared"
dseditgroup -o read vault-clients >/dev/null || fail "no vault-clients"
sudo launchctl print-disabled system | grep "$J" | grep -Eq 'disabled|true' || fail "job not disabled"
! sudo launchctl print "system/$J" >/dev/null 2>&1 || fail "started before enrollment"
plutil -lint "/Library/LaunchDaemons/$J.plist"
[ "$(stat -f '%Su:%Sg %Lp' /usr/local/libexec/openvault/vault-agent)" = "root:wheel 755" ] || fail "agent's mode"
[ "$(sudo stat -f '%Su:%Sg %Lp' $S)" = "root:wheel 700" ] || fail "state directory's mode"
codesign -dv /usr/local/libexec/openvault/vault-agent 2>&1 | grep -q runtime || fail "no hardened runtime"
r=0; /usr/local/libexec/openvault/vault-agent > "$t/usage" 2>&1 || r=$?
[ "$r" = 2 ] && grep -q usage: "$t/usage" || fail "the agent doesn't run"
echo "ok: first install"

# Stand in for an enrollment: enough for the installer to start the job.
sudo install -d -m 0700 $S/state
echo /usr/local/libexec/openvault/vault-se-helper | sudo tee $S/state/se-helper >/dev/null
for i in 1 2; do
	sudo sh "$p/install.sh" "$b"
	sudo launchctl print "system/$J" >/dev/null || fail "job not loaded (update $i)"
done
sleep 3
sudo grep -q vault-agent: /var/log/vault-agent.log || fail "launchd never ran the agent"
sudo cat /var/log/vault-agent.log
echo "ok: two updates, the second over a loaded job"

sudo sh "$p/uninstall.sh"
sudo test -f $S/state/se-helper || fail "uninstall took the enrollment"
! sudo launchctl print "system/$J" >/dev/null 2>&1 || fail "still loaded"
sudo sh "$p/uninstall.sh" --purge
! sudo test -e $S || fail "$S left"
for r in /Users/_vaultagent /Groups/_vaultagent /Groups/vault-clients; do
	! dscl . -read $r >/dev/null 2>&1 || fail "$r left"
done
[ ! -e /usr/local/libexec/openvault ] && [ ! -e "/Library/LaunchDaemons/$J.plist" ] || fail "files left"
rm -rf "$t"
echo "macos-pkg on a Mac: PASS"
