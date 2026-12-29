#!/bin/sh
# M9 drill (DECISIONS N63): packaging/backup-upload.sh sends each new
# bundle once to a write-only URL, never reuses an object name, tries a
# failed upload again on the next run, and refuses a URL file others can
# read. A local PUT server (put_server.py) stands in for the OCI bucket.
#   sh tools/m9-upload/run.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
up=$here/../../packaging/backup-upload.sh
W=$(mktemp -d /tmp/ov-m9up.XXXXXX)
PORT=17683
SRV=
cleanup() {
    rc=$?
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    rm -rf "${W:?}"
    exit $rc
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }
mkdir -p "$W/data/backup" "$W/bucket"
python3 -I "$here/put_server.py" $PORT "$W/bucket" & SRV=$!
sleep 1
umask 077
echo "http://127.0.0.1:$PORT/p/drilltoken/o/" > "$W/url"
dd if=/dev/urandom bs=3000 count=1 2>/dev/null > "$W/data/backup/00000000000000000041.ovb"
dd if=/dev/urandom bs=5000 count=1 2>/dev/null > "$W/data/backup/00000000000000000042.ovb"
echo partial > "$W/data/backup/00000000000000000043.ovb.tmp"
run() { sh "$up" -d "$W/data" -u "$W/url" -p vault1; }

echo "--- two bundles sent, the half-written one not"
run | tee "$W/out"; grep -q "2 sent" "$W/out" || fail "not 2 sent"
[ "$(find "$W/bucket/vault1" -type f | wc -l)" -eq 2 ] || fail "bucket doesn't hold 2"
for c in 41 42; do
    o=$(find "$W/bucket/vault1" -name "*-$c.ovb")
    [ -n "$o" ] || fail "no object for $c"
    cmp -s "$o" "$W/data/backup/000000000000000000$c.ovb" || fail "$c differs"
done

echo "--- run again: nothing sent"
run | tee "$W/out"; grep -q "0 sent" "$W/out" || fail "sent again"

echo "--- the bucket refuses: failed, kept for next run"
dd if=/dev/urandom bs=4000 count=1 2>/dev/null > "$W/data/backup/00000000000000000044.ovb"
touch "$W/bucket/.fail"
if run > "$W/out" 2>&1; then cat "$W/out"; fail "a refused upload passed"; fi
grep -q "44.ovb failed" "$W/out" || { cat "$W/out"; fail "no failure reported"; }
rm "$W/bucket/.fail"
sleep 1   # a new second: a new object name
run | tee "$W/out"; grep -q "1 sent" "$W/out" || fail "not retried"
cmp -s "$(find "$W/bucket/vault1" -name '*-44.ovb')" "$W/data/backup/00000000000000000044.ovb" || fail "44 differs"

echo "--- a cron-like PATH without curl's directory still uploads"
dd if=/dev/urandom bs=2000 count=1 2>/dev/null > "$W/data/backup/00000000000000000045.ovb"
env PATH=/nonexistent /bin/sh "$up" -d "$W/data" -u "$W/url" -p vault1 | tee "$W/out"
grep -q "1 sent" "$W/out" || fail "the uploader depended on the caller's PATH"

echo "--- a URL file others can read is refused"
chmod 0644 "$W/url"
if run > "$W/out" 2>&1; then fail "a world-readable URL file was used"; fi
grep -q "owner only" "$W/out" || { cat "$W/out"; fail "wrong refusal"; }
chmod 0600 "$W/url"
echo "https://example.org/not-a-par" > "$W/url"
if run > "$W/out" 2>&1; then fail "a URL not ending in /o/ was used"; fi
echo "m9-upload: PASS"
