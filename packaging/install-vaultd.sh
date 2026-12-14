#!/bin/sh
# Install vaultd (or the audit collector) on OpenBSD or Linux (spec §
# Install artifacts). Installs the binaries from BINDIR, makes the data
# directory, the rc.d script or systemd unit, and prints a pf or nftables
# snippet to review. It does not run `vaultd init` (the key ceremony,
# docs/runbooks/ceremony.md), start anything, or touch the firewall.
#
#   sh install-vaultd.sh [-c] [-l ADDR:PORT] BINDIR
#
#   -c            install the audit collector (vault-collect) instead
#   -l ADDR:PORT  listen address (default 0.0.0.0:7443, or :7444 with -c)
#
# DESTDIR=/some/root installs under that root and skips rcctl/systemctl
# (packaging and tests). Run as root otherwise. Safe to run again: it
# replaces binaries and service files, never the data directory.
set -eu

collector=0
listen=
while getopts cl: o; do
	case $o in
	c) collector=1 ;;
	l) listen=$OPTARG ;;
	*) sed -n '2,20p' "$0" >&2; exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || { sed -n '2,20p' "$0" >&2; exit 2; }
bindir=$1
here=$(cd "$(dirname "$0")" && pwd)
D=${DESTDIR:-}
os=$(uname -s)

if [ "$collector" = 1 ]; then
	bins="vault-collect"
	data=/var/openvault-collect
	port=7444
else
	bins="vaultd vaultctl"
	data=/var/openvault
	port=7443
fi
listen=${listen:-0.0.0.0:$port}
for b in $bins; do
	[ -x "$bindir/$b" ] || { echo "install-vaultd: $bindir/$b missing" >&2; exit 1; }
done
if [ -z "$D" ] && [ "$(id -u)" != 0 ]; then
	echo "install-vaultd: run as root (or set DESTDIR)" >&2
	exit 1
fi

case $os in
OpenBSD) sbin=/usr/local/sbin ;;
Linux)
	sbin=/usr/sbin
	if [ "$collector" = 1 ]; then
		echo "install-vaultd: the collector has no systemd unit yet; run it on OpenBSD" >&2
		exit 1
	fi
	;;
*) echo "install-vaultd: $os is not a server target" >&2; exit 1 ;;
esac

# The unprivileged user vaultd's children (N64) and vault-collect (N68)
# drop to. Not under DESTDIR: the package's install scripts make it there.
if [ -z "$D" ]; then
	case $os in
	OpenBSD)
		id _vaultd >/dev/null 2>&1 ||
		    useradd -L daemon -c "OpenVault vaultd children" -d /var/empty \
			-s /sbin/nologin _vaultd
		;;
	Linux)
		id vaultd >/dev/null 2>&1 ||
		    useradd --system --user-group --no-create-home --home-dir /nonexistent \
			--shell /usr/sbin/nologin vaultd
		;;
	esac
fi
install -d -m 0755 "$D$sbin"
for b in $bins; do
	install -m 0555 "$bindir/$b" "$D$sbin/$b"
done
# The off-host backup upload (N63), for the vault only. Not enabled: it
# needs the bucket's URL in /etc/openvault/backup-url (root only) first.
if [ "$collector" = 0 ]; then
	install -m 0555 "$here/backup-upload.sh" "$D$sbin/openvault-backup-upload"
fi
# The data directory: root only. Kept if it exists (it holds the vault).
if [ ! -d "$D$data" ]; then
	install -d -m 0700 "$D$data"
fi
chmod 0700 "$D$data"

case $os in
OpenBSD)
	install -d -m 0755 "$D/etc/rc.d"
	if [ "$collector" = 1 ]; then
		rc=vault_collect
		flags="-d $data -l $listen"
	else
		rc=vaultd
		flags="-d $data -l $listen"
	fi
	install -m 0555 "$here/openbsd/$rc.rc" "$D/etc/rc.d/$rc"
	if [ -z "$D" ]; then
		rcctl enable "$rc"
		rcctl set "$rc" flags "$flags"
	fi
	echo "installed: $sbin/{$(echo $bins | tr ' ' ',')}, /etc/rc.d/$rc, $data"
	echo "next: rcctl start $rc (after the key ceremony, for vaultd)"
	if [ "$collector" = 0 ]; then
		echo "off-host backups: put the bucket URL in /etc/openvault/backup-url (mode 0600), then add to root's crontab:"
		echo "  30 4 * * * $sbin/openvault-backup-upload"
	fi
	echo "--- pf.conf snippet (review; replace the tables):"
	if [ "$collector" = 1 ]; then
		cat <<PF
table <vaults> { vault1.example vault2.example }
table <admins> { admin1.example }
block in all
pass in proto tcp from <vaults> to self port $port
pass in proto tcp from <admins> to self port ssh
pass out
PF
	else
		cat <<PF
table <clients> { 192.0.2.0/24 }
table <admins> { admin1.example }
table <peer> { vault2.example }
block all
pass in proto tcp from { <clients> <admins> <peer> } to self port $port
pass in proto tcp from <admins> to self port ssh
pass out proto tcp to <peer> port $port
pass out proto tcp to vaultlog.example port 7444
pass out proto udp to port { domain ntp }
pass out proto tcp to port https   # ntpd constraints; narrow to their hosts
PF
	fi
	;;
Linux)
	install -d -m 0755 "$D/etc/systemd/system" "$D/etc/openvault"
	install -m 0644 "$here/linux/vaultd.service" "$D/etc/systemd/system/vaultd.service"
	for u in openvault-backup-upload.service openvault-backup-upload.timer; do
		install -m 0644 "$here/linux/$u" "$D/etc/systemd/system/$u"
	done
	if [ ! -f "$D/etc/openvault/vaultd.env" ]; then
		umask 077
		printf 'VAULTD_LISTEN=%s\n# e.g. -L vaultlog.example:7444 -R vault2.example:7443\nVAULTD_FLAGS=\n' \
		    "$listen" > "$D/etc/openvault/vaultd.env"
	fi
	if [ -z "$D" ]; then
		systemctl daemon-reload
		systemctl enable vaultd
	fi
	echo "installed: $sbin/{$(echo $bins | tr ' ' ',')}, vaultd.service, /etc/openvault/vaultd.env, $data"
	echo "next: edit /etc/openvault/vaultd.env; systemctl start vaultd (after the key ceremony)"
	echo "off-host backups: put the bucket URL in /etc/openvault/backup-url (mode 0600), then"
	echo "  systemctl enable --now openvault-backup-upload.timer"
	echo "--- firewall: allow tcp/$port from clients, admins and the other vault; ssh from admins only"
	;;
esac
