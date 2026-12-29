#!/bin/sh
# Export this vault node's committed root as Prometheus textfile metrics,
# so a standby that falls behind its primary is noticed before a failover
# needs it. Run it on the primary and on the standby (cron, every minute);
# the alert compares the two counters.
#
#   openvault-root-metrics [-d DATADIR] -o FILE.prom
#
# -d DATADIR  the vault's data directory (default /var/openvault)
# -o FILE     the textfile to write (atomically, via FILE.tmp)
#
# Read-only and credential-free: it reads DATADIR/root, which holds no
# secret (a counter, a tree size, a Merkle root, a time and a signature,
# all of which an admin's `vaultctl status` or a backup bundle shows
# anyway), and needs no vault login, sealed or not. The signature is not
# checked here; the file is written only by vaultd as root.
#
# Metrics (the layout is vaultd's root::SignedRoot, format 1):
#   openvault_root_counter            the committed root's counter
#   openvault_root_tree_size          log records it covers
#   openvault_root_signed_timestamp_seconds   when vaultd signed it
#   openvault_root_ok                 1 if the file read and parsed, else 0
#   openvault_pending_ops             two-person operations waiting for a
#                                     second admin (from DATADIR/pending;
#                                     each admin may have at most 8)
#   openvault_pending_ops_oldest_age_seconds  how long the oldest has waited
#   openvault_root_metrics_timestamp_seconds  when this script ran
#   openvault_collector_state{state="current"}  1 for the shipper's last
#                                     state (current, unreachable, ahead,
#                                     diverged), 0 for the others; absent
#                                     without -L. Alert when it isn't
#                                     current for long. With a 0.0.2
#                                     collector: diverged after a
#                                     takeover means it needs a fresh
#                                     copy (runbooks/standby.md), and
#                                     ahead is normal on a standby.
#   openvault_collector_state_since_seconds  when that state began
#   openvault_process_resident_bytes{role="store"}  each vaultd child's
#                                     resident memory (store, keeper, ...;
#                                     absent when vaultd isn't running).
#                                     The store grows about 512 B per
#                                     version (docs/memory-plan.md). Summed
#                                     over every vaultd on the host.
#
# DATADIR/pending (vaultd 0.0.2 and later) lists when each pending
# operation was asked, one time per line; who asked is sealed and isn't
# there. One older than a day has lapsed and isn't counted. Without the
# file (an older vaultd), both pending metrics are 0.
set -eu
PATH=/bin:/usr/bin:/sbin:/usr/sbin
dir=/var/openvault
out=
while getopts d:o: o; do
    case $o in
    d) dir=$OPTARG ;;
    o) out=$OPTARG ;;
    *) echo "usage: openvault-root-metrics [-d DATADIR] -o FILE.prom" >&2; exit 2 ;;
    esac
done
[ -n "$out" ] || { echo "usage: openvault-root-metrics [-d DATADIR] -o FILE.prom" >&2; exit 2; }

# Bytes $3 of file $1 from offset $2, as decimal numbers one per word.
# od's own spacing and padding differ: OpenBSD prints "000 013", and a
# shell would read 013 as octal and 008 as an error. awk's +0 reads each
# word as decimal.
bytes() {
    od -An -v -tu1 -j "$2" -N "$3" "$1" | awk '{ for (i = 1; i <= NF; i++) printf "%d ", $i + 0 }'
}

# Bytes off..off+7 of $1 as a big-endian unsigned number (fits: counters
# and times are far below 2^63).
be64() {
    # shellcheck disable=SC2046
    set -- $(bytes "$1" "$2" 8)
    [ $# = 8 ] || return 1
    v=0
    for b in "$@"; do v=$((v * 256 + b)); done
    echo "$v"
}

root=$dir/root
encoded_len=3431 # BODY_LEN 58 + Ed25519 64 + ML-DSA-65 3309
ok=0 counter=0 tree=0 signed=0
if [ -f "$root" ] && [ "$(wc -c < "$root" | tr -d ' ')" = "$encoded_len" ] &&
    [ "$(bytes "$root" 0 2)" = "0 1 " ]; then
    if tree=$(be64 "$root" 2) && counter=$(be64 "$root" 42) && signed=$(be64 "$root" 50); then
        ok=1
    else
        tree=0 counter=0 signed=0
    fi
fi

now=$(date +%s)
pending=0 oldest_age=0
if [ -f "$dir/pending" ]; then
    # shellcheck disable=SC2046
    set -- $(awk -v now="$now" '
        /^[0-9]+$/ && $1 + 86400 > now { n++; if (min == "" || $1 < min) min = $1 }
        END { printf "%d %d\n", n, (n ? now - min : 0) }' "$dir/pending")
    pending=$1 oldest_age=$2
fi
# The shipper's state, from DATADIR/audit/ship-state ("STATE UNIXTIME").
cstate= csince=0
if [ -f "$dir/audit/ship-state" ]; then
    # shellcheck disable=SC2046
    set -- $(head -1 "$dir/audit/ship-state")
    case "${1:-}" in current | unreachable | ahead | diverged) cstate=$1 ;; esac
    case "${2:-}" in '' | *[!0-9]*) ;; *) csince=$2 ;; esac
fi
# Resident memory of vaultd's children by role, from ps (KiB to bytes).
rss=$(ps -A -o rss= -o command= 2>/dev/null | awk '
    { for (i = 2; i < NF; i++) if ($i ~ /(^|\/)vaultd$/ && $(i + 1) == "role") {
        r[$(i + 2)] += $1 * 1024; break } }
    END { for (k in r) printf "openvault_process_resident_bytes{role=\"%s\"} %d\n", k, r[k] }' | sort)
tmp=$out.tmp
{
    echo "# HELP openvault_root_counter Counter of this node's committed database root."
    echo "# TYPE openvault_root_counter gauge"
    echo "openvault_root_counter $counter"
    echo "# HELP openvault_root_tree_size Log records the committed root covers."
    echo "# TYPE openvault_root_tree_size gauge"
    echo "openvault_root_tree_size $tree"
    echo "# HELP openvault_root_signed_timestamp_seconds When vaultd signed the committed root."
    echo "# TYPE openvault_root_signed_timestamp_seconds gauge"
    echo "openvault_root_signed_timestamp_seconds $signed"
    echo "# HELP openvault_root_ok 1 if the root file was read and parsed."
    echo "# TYPE openvault_root_ok gauge"
    echo "openvault_root_ok $ok"
    echo "# HELP openvault_pending_ops Two-person operations waiting for a second admin (at most 8 per admin)."
    echo "# TYPE openvault_pending_ops gauge"
    echo "openvault_pending_ops $pending"
    echo "# HELP openvault_pending_ops_oldest_age_seconds How long the oldest pending operation has waited."
    echo "# TYPE openvault_pending_ops_oldest_age_seconds gauge"
    echo "openvault_pending_ops_oldest_age_seconds $oldest_age"
    echo "# HELP openvault_root_metrics_timestamp_seconds When this exporter last ran."
    echo "# TYPE openvault_root_metrics_timestamp_seconds gauge"
    echo "openvault_root_metrics_timestamp_seconds $now"
    if [ -n "$cstate" ]; then
        echo "# HELP openvault_collector_state The audit shipper's last state: 1 for the current one."
        echo "# TYPE openvault_collector_state gauge"
        for s in current unreachable ahead diverged; do
            v=0; [ "$s" = "$cstate" ] && v=1
            echo "openvault_collector_state{state=\"$s\"} $v"
        done
        echo "# HELP openvault_collector_state_since_seconds When the audit shipper entered that state."
        echo "# TYPE openvault_collector_state_since_seconds gauge"
        echo "openvault_collector_state_since_seconds $csince"
    fi
    echo "# HELP openvault_process_resident_bytes Resident memory of each vaultd child, by role."
    echo "# TYPE openvault_process_resident_bytes gauge"
    [ -z "$rss" ] || echo "$rss"
} > "$tmp"
mv -f "$tmp" "$out"
