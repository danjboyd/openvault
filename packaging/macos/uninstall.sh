#!/bin/sh
# Remove the OpenVault agent from a Mac. Run as root.
#
#   sh uninstall.sh            keeps the enrollment, accounts and log
#   sh uninstall.sh --purge    removes them too
#
# --purge deletes the Mac's keys for good: it must be enrolled again to
# come back. Either way, an admin also runs "vaultctl revoke ID" if the
# Mac is leaving the vault.
set -eu

die() { echo "uninstall: $*" >&2; exit 1; }
usage() { sed -n '2,9p' "$0" >&2; exit 2; }

purge=0
case $# in
0) ;;
1) [ "$1" = --purge ] || usage; purge=1 ;;
*) usage ;;
esac
[ "$(uname -s)" = Darwin ] || die "this is the macOS uninstaller"
[ "$(id -u)" = 0 ] || die "run as root"

label=org.openvault.vault-agent
loaded() { launchctl print "system/$label" >/dev/null 2>&1; }
if loaded; then
	launchctl bootout "system/$label" || true
	n=0
	while loaded; do
		n=$((n + 1))
		[ "$n" -le 20 ] || die "the running agent didn't stop"
		sleep 1
	done
fi
rm -f "/Library/LaunchDaemons/$label.plist"
rm -rf /usr/local/libexec/openvault /var/run/vault-agent
rm -f /usr/local/lib/libvaultclient.dylib /usr/local/lib/libvaultclient.a \
    /usr/local/include/vaultclient.h
if [ "$purge" = 1 ]; then
	rm -rf /var/db/openvault-agent
	rm -f /var/log/vault-agent.log
	for r in /Users/_vaultagent /Groups/_vaultagent /Groups/vault-clients; do
		if dscl . -read "$r" >/dev/null 2>&1; then dscl . -delete "$r"; fi
	done
	echo "removed, with the enrollment, accounts and log"
else
	echo "removed; kept: /var/db/openvault-agent (the enrollment), the accounts and the log"
fi
