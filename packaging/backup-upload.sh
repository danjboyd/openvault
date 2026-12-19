#!/bin/sh
# Upload new backup bundles off the host (DECISIONS N63; Dan's yes to ask
# 11901, item 2). Run as root, nightly, after the vault's backup (cron on
# OpenBSD, openvault-backup-upload.timer on Linux). The vault's own
# processes have no network; this script reads the spool and sends each
# bundle not sent before with an HTTP PUT to a write-only URL: an OCI
# pre-authenticated request for the bucket, ending in "/o/". The bucket
# has a 90-day retention lock, so nothing sent can be removed or
# overwritten early, even with this URL.
#
#   openvault-backup-upload [-d DATADIR] [-u URLFILE] [-p PREFIX]
#
#   -d DATADIR  the vault's data directory (default /var/openvault)
#   -u URLFILE  root-only file holding the URL (default
#               /etc/openvault/backup-url); it is a credential
#   -p PREFIX   object name prefix (default: the short hostname)
#
# Objects are named PREFIX/YYYYMMDDTHHMMSSZ-COUNTER.ovb, so a name is
# never reused. What was sent is listed in DATADIR/backup/.uploaded; a
# failed upload is tried again on the next run. Exit 1 if any failed.
set -eu
# cron's PATH leaves out /usr/local/bin, where OpenBSD's curl package
# installs: without this every cron run failed with "curl: not found".
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
command -v curl >/dev/null || { echo "openvault-backup-upload: curl not installed" >&2; exit 1; }
data=/var/openvault
urlfile=/etc/openvault/backup-url
prefix=$(hostname -s 2>/dev/null || hostname)
while getopts d:u:p: o; do
	case $o in
	d) data=$OPTARG ;;
	u) urlfile=$OPTARG ;;
	p) prefix=$OPTARG ;;
	*) sed -n '2,22p' "$0" >&2; exit 2 ;;
	esac
done
spool=$data/backup
state=$spool/.uploaded
[ -d "$spool" ] || { echo "backup-upload: no spool at $spool" >&2; exit 1; }
[ -r "$urlfile" ] || { echo "backup-upload: no URL file $urlfile" >&2; exit 1; }
# The URL is a credential: refuse a file others can read.
case $(ls -l "$urlfile" | cut -c5-10) in
---*---) ;;
*) echo "backup-upload: $urlfile must be readable by its owner only" >&2; exit 1 ;;
esac
url=$(head -n 1 "$urlfile")
case $url in
https://*/o/ | http://127.0.0.1:*/o/) ;;
*) echo "backup-upload: the URL must be https and end in /o/" >&2; exit 1 ;;
esac
touch "$state"
rc=0
sent=0
for f in "$spool"/*.ovb; do
	[ -e "$f" ] || break
	n=$(basename "$f")
	grep -qxF "$n" "$state" && continue
	obj=$prefix/$(date -u +%Y%m%dT%H%M%SZ)-$(echo "$n" | sed 's/^0*\([0-9]\)/\1/')
	# The URL goes to curl on stdin, not argv, so ps(1) doesn't show it.
	if printf 'url = "%s%s"\n' "$url" "$obj" |
	    curl -K - -sS --fail --retry 3 --max-time 600 -T "$f" -o /dev/null; then
		echo "$n" >> "$state"
		sent=$((sent + 1))
	else
		echo "backup-upload: $n failed; tried again next run" >&2
		rc=1
	fi
done
echo "backup-upload: $sent sent"
exit $rc
