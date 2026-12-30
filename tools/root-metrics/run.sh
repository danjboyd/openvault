#!/bin/sh
# Drill for packaging/root-metrics.sh. Synthetic root files: a good one
# reads back its fields; a missing, short, long or wrong-format file
# gives openvault_root_ok 0. With a target/release dir, also a real root
# from a throwaway `vaultd init` (synthetic shares, discarded). Also the
# pending-operation count from DATADIR/pending.
#   sh tools/root-metrics/run.sh [target/release]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
B=${1:-}
exp=$here/../../packaging/root-metrics.sh
W=$(mktemp -d "${TMPDIR:-/tmp}/ov-rootm.XXXXXX")
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
trap '$SUDO rm -rf "$W" 2>/dev/null || rm -rf "$W"' EXIT
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*" >&2; cat "$W/m.prom" >&2 2>/dev/null || true; exit 1; }
metric() { sed -n "s/^$1 //p" "$W/m.prom"; }
u64() { # big-endian bytes of $1 as octal escapes
    v=$1 s=
    for _ in 1 2 3 4 5 6 7 8; do s="\\$(printf %03o $((v % 256)))$s"; v=$((v / 256)); done
    printf "$s"
}
mkroot() { # tree counter time [format] [extra bytes]
    {
        printf '\000\00'"${4:-1}"
        u64 "$1"; dd if=/dev/zero bs=32 count=1 2>/dev/null; u64 "$2"; u64 "$3"
        dd if=/dev/zero bs=$((3373 + ${5:-0})) count=1 2>/dev/null
    } > "$W/d/root"
}
mkdir "$W/d"

mkroot 1234 987654321 1797969000
sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_root_ok)" = 1 ] || fail "good root not ok"
[ "$(metric openvault_root_counter)" = 987654321 ] || fail counter
[ "$(metric openvault_root_tree_size)" = 1234 ] || fail tree
[ "$(metric openvault_root_signed_timestamp_seconds)" = 1797969000 ] || fail time
t=$(metric openvault_root_metrics_timestamp_seconds); now=$(date +%s)
[ $((now - t)) -le 5 ] || fail "run time"
[ ! -e "$W/m.prom.tmp" ] || fail "tmp left behind"
ok "a good root reads back counter, tree size and time"

mkroot 1 4294967297 1; sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_root_counter)" = 4294967297 ] || fail "counter above 2^32"
ok "a counter above 2^32"

# OpenBSD's od zero-pads -tu1 ("000 013"): a shell would read 013 as
# octal and 008 as an error. A copy of the exporter runs with an od that
# pads the same way, on bytes 8, 9 and 13.
mkdir "$W/obsd"
realod=$(command -v od)
cat > "$W/obsd/od" <<EOF
#!/bin/sh
"$realod" "\$@" | awk '{ s = ""; for (i = 1; i <= NF; i++) s = s sprintf("%16s", sprintf("%03d", \$i)); print s }'
EOF
chmod +x "$W/obsd/od"
sed "s|^PATH=|PATH=$W/obsd:|" "$exp" > "$W/obsd/root-metrics.sh"
[ "$(PATH=$W/obsd:$PATH od -An -tu1 -N 2 "$W/d/root" | tr -s ' ')" = " 000 001" ] || fail "the stand-in od"
mkroot 2313 526605 134744072 # 0x0909, 0x08090d, 0x08080808
sh "$W/obsd/root-metrics.sh" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_root_ok)" = 1 ] || fail "zero-padded od: not ok"
[ "$(metric openvault_root_counter)" = 526605 ] || fail "zero-padded od: counter"
[ "$(metric openvault_root_tree_size)" = 2313 ] || fail "zero-padded od: tree"
[ "$(metric openvault_root_signed_timestamp_seconds)" = 134744072 ] || fail "zero-padded od: time"
ok "zero-padded od output (OpenBSD) with bytes 8, 9 and 13"

for case in "short:0 0 0 1 -1" "long:0 0 0 1 1" "format 2:0 0 0 2 0"; do
    what=${case%%:*}; set -- ${case#*:}
    mkroot "$@"; sh "$exp" -d "$W/d" -o "$W/m.prom"
    [ "$(metric openvault_root_ok)" = 0 ] && [ "$(metric openvault_root_counter)" = 0 ] || fail "$what accepted"
    ok "a $what root gives ok 0"
done
rm "$W/d/root"; sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_root_ok)" = 0 ] || fail "missing accepted"
ok "a missing root gives ok 0"

# DATADIR/pending: no file (an older vaultd) is 0; lapsed lines (older
# than a day) and junk don't count; the oldest live one gives the age.
[ "$(metric openvault_pending_ops)" = 0 ] && [ "$(metric openvault_pending_ops_oldest_age_seconds)" = 0 ] ||
    fail "no pending file"
ok "no pending file gives 0 pending"
now=$(date +%s)
printf '%s\n' $((now - 90000)) $((now - 3600)) $((now - 60)) junk $((now - 10)) > "$W/d/pending"
sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_pending_ops)" = 3 ] || fail "pending count"
age=$(metric openvault_pending_ops_oldest_age_seconds)
[ "$age" -ge 3600 ] && [ "$age" -le 3610 ] || fail "oldest age $age"
: > "$W/d/pending"; sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric openvault_pending_ops)" = 0 ] || fail "empty pending file"
ok "pending: 3 live of 4 timed lines, lapsed and junk skipped, oldest an hour; empty is 0"

# DATADIR/audit/ship-state: absent (no -L, or an older vaultd) gives no
# collector metrics; a state gives 1 for it and 0 for the rest; junk is
# ignored.
grep -q openvault_collector_state "$W/m.prom" && fail "collector metrics without a ship-state file"
mkdir -p "$W/d/audit"
echo "diverged 1798570000" > "$W/d/audit/ship-state"
sh "$exp" -d "$W/d" -o "$W/m.prom"
[ "$(metric 'openvault_collector_state{state="diverged"}')" = 1 ] || fail "diverged not 1"
[ "$(metric 'openvault_collector_state{state="current"}')" = 0 ] || fail "current not 0"
[ "$(metric openvault_collector_state_since_seconds)" = 1798570000 ] || fail "since"
echo "nonsense x" > "$W/d/audit/ship-state"
sh "$exp" -d "$W/d" -o "$W/m.prom"
grep -q openvault_collector_state "$W/m.prom" && fail "collector metrics from a junk ship-state"
rm -rf "$W/d/audit"
ok "collector state: absent gives nothing, diverged reads back, junk is ignored"

if [ -n "$B" ]; then
    B=$(cd "$B" && pwd)
    mkdir "$W/v"; chmod 0711 "$W"
    $SUDO "$B/vaultd" init -d "$W/v" -k 2 -n 3 -s a,b,c > /dev/null 2>&1 || fail "vaultd init"
    $SUDO sh "$exp" -d "$W/v" -o "$W/m.prom"
    [ "$(metric openvault_root_ok)" = 1 ] || fail "real root not ok"
    s=$(metric openvault_root_signed_timestamp_seconds); now=$(date +%s)
    [ $((now - s)) -le 60 ] || fail "real root time $s"
    $SUDO test -f "$W/v/pending" || fail "vaultd init wrote no pending file"
    [ "$(metric openvault_pending_ops)" = 0 ] || fail "a new vault has pending ops"
    ok "a real root from vaultd init parses (counter $(metric openvault_root_counter), tree $(metric openvault_root_tree_size)); pending 0"
fi
echo "root-metrics: PASS ($n checks)"
