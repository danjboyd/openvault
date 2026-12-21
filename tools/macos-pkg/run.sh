#!/bin/sh
# Test packaging/macos/{install,uninstall}.sh on Linux: they run as "root"
# in a throwaway root directory (a user namespace, no privileges needed),
# with stand-ins for the macOS tools. This checks the scripts' logic, not
# macOS itself: the real tools are checked on a Mac by hand.
# Needs unshare(1) and python3.
#   sh tools/macos-pkg/run.sh
set -eu
if [ "${1:-}" != inside ]; then
	repo=$(cd "$(dirname "$0")/../.." && pwd)
	R=$(mktemp -d)
	trap 'rmdir "$R"' EXIT
	unshare -rm sh -eu -c '
		R=$1
		mount -t tmpfs none "$R"
		mkdir -p "$R/usr" "$R/etc" "$R/dev" "$R/tmp" "$R/repo" "$R/var/db" "$R/var/log" \
		    "$R/var/run" "$R/Library/LaunchDaemons" "$R/stub" "$R/db"
		for l in bin sbin lib lib64; do ln -s "usr/$l" "$R/$l"; done
		mount --rbind /usr "$R/usr"
		mount --rbind /etc "$R/etc"   # awk is a link through /etc/alternatives
		mount -t tmpfs -o mode=0755 none "$R/usr/local"
		mount --rbind /dev "$R/dev"
		mount --rbind "$2" "$R/repo"
		PATH=$PATH:/usr/sbin exec chroot "$R" /bin/sh /repo/tools/macos-pkg/run.sh inside
	' sh "$R" "$repo"
	exit
fi

# --- inside the throwaway root ---
umask 022
cd /
P=/repo/packaging/macos
L=/Library/LaunchDaemons/org.openvault.vault-agent.plist
S=/var/db/openvault-agent
J=org.openvault.vault-agent

stub() { cat > "/stub/$1"; chmod 0755 "/stub/$1"; }
stub uname <<'E'
#!/bin/sh
case ${1:-} in -m) echo arm64 ;; *) echo Darwin ;; esac
E
stub sw_vers <<'E'
#!/bin/sh
cat /db/macos
E
# "Signed" means the file says so.
stub codesign <<'E'
#!/bin/sh
for f; do :; done
grep -q signed "$f"
E
# Records are directories, attributes files in them.
stub dscl <<'E'
#!/bin/sh
echo "dscl $*" >> /db/log
r=/db/ds$3
case $2 in
-read) [ -e "$r${4:+/$4}" ] ;;
-list) for d in "$r"/*/; do [ -f "$d/$4" ] && echo "$(basename "$d")  $(cat "$d/$4")"; done; true ;;
-create) mkdir -p "$r"; [ $# -lt 5 ] || printf '%s\n' "$5" > "$r/$4" ;;
-delete) rm -r "$r" ;;
*) exit 64 ;;
esac
E
stub dseditgroup <<'E'
#!/bin/sh
for g; do :; done
case $2 in
read) [ -d "/db/ds/Groups/$g" ] ;;
create) mkdir "/db/ds/Groups/$g" && echo 501 > "/db/ds/Groups/$g/PrimaryGroupID" ;;
*) exit 64 ;;
esac
E
# A job takes one more "print" to go away after bootout, as on macOS.
stub launchctl <<'E'
#!/bin/sh
echo "launchctl $*" >> /db/log
case $1 in
print)
	[ -e /db/loaded ] || exit 113
	if [ -e /db/leaving ]; then rm /db/leaving /db/loaded; fi ;;
bootout) [ -e /db/loaded ] && : > /db/leaving ;;
enable) rm -f /db/disabled ;;
disable) : > /db/disabled ;;
bootstrap)
	[ ! -e /db/loaded ] && [ ! -e /db/disabled ] && [ -f "$3" ] || exit 5
	: > /db/loaded ;;
*) exit 64 ;;
esac
E
stub plutil <<'E'
#!/usr/bin/python3 -I
import plistlib, sys
a = sys.argv[1:]
with open(a[-1], "rb") as f:
    p = plistlib.load(f)
if a[0] == "-extract":
    k, i = a[1].split(".")
    print(p[k][int(i)])
E
stub sleep <<'E'
#!/bin/sh
E
PATH=/stub:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
mkdir -p /db/ds/Users/other /db/ds/Groups/other
echo 14.5 > /db/macos
echo 450 > /db/ds/Users/other/UniqueID          # taken by a user
echo 449 > /db/ds/Groups/other/PrimaryGroupID   # taken by a group
mkdir /b
for f in vault-agent vault-se-helper libvaultclient.dylib libvaultclient.a vaultclient.h; do
	echo "signed v1" > "/b/$f"
done
echo ca1 > /ca.crt

n=0
ok() { n=$((n + 1)); echo "ok $n: $1"; }
fail() { echo "FAIL: $*"; cat /out; exit 1; }
inst() { sh $P/install.sh "$@" > /out 2>&1; }
snapshot() { find /usr/local /Library /var /db/ds -exec ls -ldn {} + | cksum; }
# refuse WHAT TEXT ARGS...: exits non-zero, says TEXT, changes nothing.
refuse() {
	what=$1 text=$2; shift 2
	before=$(snapshot)
	if inst "$@"; then fail "$what: accepted"; fi
	if grep -q "not found" /out; then fail "$what: a tool is missing"; fi
	grep -q -e "$text" /out || fail "$what: wrong message"
	[ "$(snapshot)" = "$before" ] || fail "$what: something changed"
	ok "refused: $what"
}
mode() { [ "$(stat -c %a "$1")" = "$2" ] || fail "$1: mode $(stat -c %a "$1"), want $2"; }

A="-H vault.example:7443 -N vault.example"
refuse "no arguments" "sh install.sh BINDIR"
refuse "no address" "both needed" -c /ca.crt /b
refuse "an address without its port" "ADDR:PORT" -H vault.example -N v -c /ca.crt /b
refuse "XML in the name" "letters, digits" -H v:1 -N 'a</string>' -c /ca.crt /b
refuse "sed syntax in the address" "letters, digits" -H 'v/e:1' -N v -c /ca.crt /b
refuse "no CA on a first install" "-c is needed" $A /b
refuse "a missing CA file" "missing" $A -c /nope /b
echo 13.6 > /db/macos
refuse "macOS 13" "macOS 14" $A -c /ca.crt /b
echo 26.4 > /db/macos
echo tampered > /b/vault-agent
refuse "an unsigned binary" "not signed" $A -c /ca.crt /b
echo "signed v1" > /b/vault-agent
chmod 0775 /usr/local
refuse "a group-writable /usr/local" "writable by root only" $A -c /ca.crt /b
chmod 0755 /usr/local
ln -s /tmp /usr/local/lib
refuse "a symbolic link for a directory" "symbolic link" $A -c /ca.crt /b
rm /usr/local/lib

inst $A -c /ca.crt /b || fail "first install"
[ "$(cat /db/ds/Users/_vaultagent/UniqueID)" = 448 ] || fail "account ID"
[ "$(cat /db/ds/Users/_vaultagent/PrimaryGroupID)" = 448 ] || fail "account's group"
[ "$(cat /db/ds/Groups/_vaultagent/PrimaryGroupID)" = 448 ] || fail "group ID"
[ -d /db/ds/Groups/vault-clients ] || fail "no vault-clients"
ok "accounts, on an ID no user or group had"
mode /usr/local/libexec/openvault/vault-agent 755
mode /usr/local/libexec/openvault/vault-se-helper 755
mode /usr/local/lib/libvaultclient.dylib 755
mode /usr/local/include/vaultclient.h 644
mode $S 700
mode $L 644
[ "$(ls $S)" = ca.crt ] || fail "left over in $S: $(ls $S)"
python3 -I - $L <<'E' || fail "launchd job"
import plistlib, sys
p = plistlib.load(open(sys.argv[1], "rb"))
a = p["ProgramArguments"]
o = dict(zip(a[1:-1:2], a[2:-1:2]))
assert a[-1] == "run" and p["KeepAlive"] and p["RunAtLoad"]
assert o["-H"] == "vault.example:7443" and o["-N"] == "vault.example"
assert o["-u"] == "_vaultagent" and o["-g"] == "vault-clients"
E
ok "files, modes and launchd job"
[ -e /db/disabled ] && [ ! -e /db/loaded ] || fail "started before enrollment"
grep -q -e "-H vault.example:7443 -N vault.example -c $S/ca.crt -d $S/state" /out || fail "enroll command"
ok "not started before enrollment; prints the enroll command"

# Enrolled and started, as the printed steps do.
mkdir -m 0700 $S/state && echo /usr/local/libexec/openvault/vault-se-helper > $S/state/se-helper
launchctl enable system/$J && launchctl bootstrap system $L
for f in vault-agent vault-se-helper; do echo "signed v2" > /b/$f; done
job=$(cksum < $L)
inst /b || fail "update"
grep -q v2 /usr/local/libexec/openvault/vault-agent || fail "binary not updated"
[ -e /db/loaded ] || fail "not running after the update"
[ "$(cksum < $L)" = "$job" ] && grep -q ca1 $S/ca.crt && [ -f $S/state/se-helper ] ||
    fail "an update changed the settings or enrollment"
[ "$(grep -c 'create /Users/_vaultagent UniqueID' /db/log)" = 1 ] || fail "account made twice"
ok "update: new binaries, settings and enrollment kept, restarted"
inst -H other.example:7443 -N other.example /b || fail "new address"
grep -q other.example:7443 $L && [ -e /db/loaded ] || fail "address not changed"
ok "update with a new address"

sh $P/uninstall.sh --bogus > /out 2>&1 && fail "uninstall --bogus accepted"
sh $P/uninstall.sh > /out 2>&1 || fail "uninstall"
[ ! -e /db/loaded ] && [ ! -e $L ] && [ ! -e /usr/local/libexec/openvault ] &&
    [ -z "$(find /usr/local -type f)" ] || fail "uninstall left something"
[ -f $S/state/se-helper ] && [ -d /db/ds/Users/_vaultagent ] || fail "uninstall took the enrollment"
ok "uninstall keeps the enrollment"
inst $A /b || fail "install again"
[ -e /db/loaded ] || fail "not running after installing again"
ok "installing again picks the enrollment up"
sh $P/uninstall.sh --purge > /out 2>&1 || fail "purge"
[ ! -e $S ] && [ ! -e /db/loaded ] && [ ! -d /db/ds/Users/_vaultagent ] &&
    [ ! -d /db/ds/Groups/_vaultagent ] && [ ! -d /db/ds/Groups/vault-clients ] &&
    [ -d /db/ds/Users/other ] || fail "purge"
ok "uninstall --purge removes everything, and nothing else"
sh $P/uninstall.sh --purge > /out 2>&1 || fail "purge twice"
ok "uninstalling twice is harmless"
echo "macos-pkg: PASS"
