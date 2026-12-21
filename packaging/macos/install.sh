#!/bin/sh
# Install the OpenVault agent on a Mac (macOS 14+, Apple silicon), from
# the files build.sh made in BINDIR. Run as root.
#
#   sh install.sh -H ADDR:PORT -N NAME -c CA.crt BINDIR    first install
#   sh install.sh BINDIR                                   update
#
#   -H ADDR:PORT  the vault's address
#   -N NAME       the server name in the vault's certificate
#   -c CA.crt     the vault's CA certificate
#
# It creates the vault-clients group and the hidden _vaultagent account,
# and installs the binaries, client library and launchd job. It does not
# enroll the Mac: until that's done the job stays disabled, and the steps
# are printed. On an enrolled Mac it restarts the agent. Safe to run
# again: it never touches the enrollment, and an update keeps the
# address, name and CA unless they are given.
set -eu
umask 022

die() { echo "install: $*" >&2; exit 1; }
usage() { sed -n '2,17p' "$0" >&2; exit 2; }

label=org.openvault.vault-agent
libexec=/usr/local/libexec/openvault
plist=/Library/LaunchDaemons/$label.plist
state=/var/db/openvault-agent

addr= name= ca=
while getopts H:N:c: o; do
	case $o in
	H) addr=$OPTARG ;;
	N) name=$OPTARG ;;
	c) ca=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
bindir=$1
here=$(cd "$(dirname "$0")" && pwd)

# Every check comes before the first change.
[ "$(uname -s)" = Darwin ] || die "this is the macOS installer"
[ "$(uname -m)" = arm64 ] || die "Apple silicon only"
[ "$(id -u)" = 0 ] || die "run as root"
major=$(sw_vers -productVersion | cut -d. -f1)
[ "$major" -ge 14 ] || die "macOS 14 or later is needed"
for f in vault-agent vault-se-helper libvaultclient.dylib libvaultclient.a vaultclient.h; do
	[ -f "$bindir/$f" ] || die "$bindir/$f is missing (run build.sh first)"
done
for f in vault-agent vault-se-helper libvaultclient.dylib; do
	codesign --verify --strict "$bindir/$f" || die "$bindir/$f is not signed, or was changed since"
done

if [ -n "$addr$name" ] || [ ! -f "$plist" ]; then
	[ -n "$addr" ] && [ -n "$name" ] || die "-H and -N are both needed"
	# They go into the plist: nothing XML or sed could read as syntax.
	case $addr$name in
	*[!A-Za-z0-9.:_-]*) die "-H and -N take letters, digits and . : _ - only" ;;
	esac
	case $addr in
	*?:[0-9]*) ;;
	*) die "-H needs ADDR:PORT" ;;
	esac
	write_plist=1
else
	write_plist=0
fi
if [ -n "$ca" ]; then
	[ -f "$ca" ] || die "$ca is missing"
elif [ ! -f "$state/ca.crt" ]; then
	die "-c is needed on a first install"
fi

# launchd runs these files as root, so nobody else may be able to replace
# them, or a directory above them. (Some tools hand /usr/local to a user.)
for d in /usr/local /usr/local/libexec "$libexec" /usr/local/lib /usr/local/include; do
	[ -e "$d" ] || [ -L "$d" ] || continue
	[ ! -L "$d" ] || die "$d is a symbolic link"
	ls -ldn "$d" | awk '{ exit !($3 == 0 && substr($1, 6, 1) != "w" && substr($1, 9, 1) != "w") }' ||
	    die "$d must belong to root and be writable by root only (see: ls -ld $d)"
done

# Accounts. An ID is free if no user and no group has it.
dseditgroup -o read vault-clients >/dev/null 2>&1 ||
    dseditgroup -o create -r "OpenVault clients" vault-clients
if ! dscl . -read /Users/_vaultagent UniqueID >/dev/null 2>&1; then
	used=$(dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID)
	id=$(echo "$used" | awk '{ u[$NF] = 1 } END { for (i = 450; i > 300; i--) if (!(i in u)) { print i; exit } }')
	[ -n "$id" ] || die "no free account ID between 301 and 450"
	dscl . -create /Groups/_vaultagent
	dscl . -create /Groups/_vaultagent PrimaryGroupID "$id"
	dscl . -create /Groups/_vaultagent RealName "OpenVault agent"
	dscl . -create /Groups/_vaultagent Password "*"
	# UniqueID goes last: a run cut short leaves no half-made account that
	# the next run would take for a whole one.
	dscl . -create /Users/_vaultagent
	dscl . -create /Users/_vaultagent PrimaryGroupID "$id"
	dscl . -create /Users/_vaultagent RealName "OpenVault agent"
	dscl . -create /Users/_vaultagent NFSHomeDirectory /var/empty
	dscl . -create /Users/_vaultagent UserShell /usr/bin/false
	dscl . -create /Users/_vaultagent Password "*"
	dscl . -create /Users/_vaultagent IsHidden 1
	dscl . -create /Users/_vaultagent UniqueID "$id"
fi

loaded() { launchctl print "system/$label" >/dev/null 2>&1; }
if loaded; then
	launchctl bootout "system/$label" || true
	# bootout may return before the job is gone, and bootstrap then fails.
	n=0
	while loaded; do
		n=$((n + 1))
		[ "$n" -le 20 ] || die "the running agent didn't stop"
		sleep 1
	done
fi

# Owner root, group wheel (0:0).
install -d -o 0 -g 0 -m 0755 /usr/local/libexec "$libexec" /usr/local/lib /usr/local/include
install -o 0 -g 0 -m 0755 "$bindir/vault-agent" "$bindir/vault-se-helper" "$libexec/"
install -o 0 -g 0 -m 0755 "$bindir/libvaultclient.dylib" /usr/local/lib/
install -o 0 -g 0 -m 0644 "$bindir/libvaultclient.a" /usr/local/lib/
install -o 0 -g 0 -m 0644 "$bindir/vaultclient.h" /usr/local/include/
install -d -o 0 -g 0 -m 0700 "$state"
if [ -n "$ca" ]; then
	install -o 0 -g 0 -m 0644 "$ca" "$state/ca.crt"
fi
if [ "$write_plist" = 1 ]; then
	tmp=$(mktemp "$state/plist.XXXXXX")
	trap 'rm -f "$tmp"' EXIT
	sed -e "s/@ADDR@/$addr/" -e "s/@NAME@/$name/" "$here/$label.plist" > "$tmp"
	plutil -lint -s "$tmp" || die "the launchd job didn't come out as a valid plist"
	install -o 0 -g 0 -m 0644 "$tmp" "$plist"
fi

if [ -f "$state/state/se-helper" ]; then
	launchctl enable "system/$label"
	launchctl bootstrap system "$plist"
	echo "installed; the agent is running again (log: /var/log/vault-agent.log)"
	exit 0
fi

# Not enrolled: without its keys the agent would only fail and restart, now
# and after every boot.
launchctl disable "system/$label"
arg() { plutil -extract "ProgramArguments.$1" raw -o - "$plist"; }
cat <<NEXT
installed; this Mac is not enrolled yet. Next, as root:

1. Enroll. ID and the one-time code come from "vaultctl enroll HOST T3" on
   an admin's machine. Type the code, press Return, then Ctrl-D:

   $libexec/vault-agent -H $(arg 2) -N $(arg 4) -c $state/ca.crt -d $state/state -e $libexec/vault-se-helper enroll ID

2. An admin approves the fingerprint it prints:

   vaultctl enroll approve ID FINGERPRINT HOST T3

3. Start the agent:

   launchctl enable system/$label && launchctl bootstrap system $plist

4. Let an account use it (it applies to that account's new sessions):

   dseditgroup -o edit -a USER -t user vault-clients
NEXT
