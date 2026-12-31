#!/bin/sh
# Restore drill (go-live): the vault host is lost, and it comes back from
# the off-site copy. As production: 3 of 5 shares, admins dan and jared,
# a collector. Secrets go in; the vault makes a bundle; the nightly
# uploader (packaging/backup-upload.sh) sends it to the bucket (a local
# PUT server stands in for OCI, as in tools/m9-upload); the data
# directory is destroyed; the bundle is taken back from the bucket;
# `vaultd recover` with 3 shares and the collector's log; unseal with 3
# other shares; every secret is read back by break-glass (dan asks,
# jared approves) and must match what was put.
#   [OV_EXTRA=N] sh tools/restore-drill/run.sh target/release [OLD]
# With OLD (a directory holding an earlier release's vaultd, vaultctl and
# vault-collect), the vault, its collector and its backup are made by the
# earlier release, and the recovery is done by this one: a bundle and a
# collector log in the old formats, restored by the new release.
# OV_EMPTY_HOST=1 (Linux, needs bwrap): the recovery runs on a stand-in
# for a new, empty machine: a bubblewrap sandbox with the system's
# programs and libraries, an empty /var and /tmp, no network, and only
# what a rebuilt host would be given: the package's vaultd and vaultctl,
# the bundle from the bucket, the collector's log, the admins' own key
# files, and the shares (typed by a script here). Nothing of the old
# host, its working folder or this user's home is visible in it.
# Needs sudo or doas (vaultd runs as root; its children drop to nobody).
set -eu
B=${1:?target/release dir}
B=$(cd "$B" && pwd)
V=$B
[ -n "${2:-}" ] && V=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
up=$here/../../packaging/backup-upload.sh
W=$(mktemp -d /tmp/ov-restore.XXXXXX)
chmod 0711 "$W"
VU=${OV_USER:-nobody}
PORT=17673; CPORT=$((PORT + 1)); BPORT=$((PORT + 2))
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
SRV=
cd "$W"
stop_vault() {
    $SUDO pkill -TERM -f "vaultd serve -d $W/" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -f "vaultd (serve|role [a-z]+) -d $W/" >/dev/null || return 0
        sleep 0.5
    done
    V=$B
}
cleanup() {
    rc=$?
    set +e
    stop_vault
    $SUDO pkill -TERM -f "vault-collect -d $W/coll" 2>/dev/null
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    if [ "$rc" != 0 ]; then echo "--- serve.log"; cat serve.log; echo "--- collect.log"; cat collect.log; fi
    $SUDO rm -rf "$W"
    exit $rc
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }
start_vault() { # DATA [flags]
    d=$1; shift
    $SUDO sh -c "nohup $V/vaultd serve -d $W/$d -l 127.0.0.1:$PORT -u $VU -L 127.0.0.1:$CPORT $* >> $W/serve.log 2>&1 < /dev/null &"
    sleep 2
}
share() { grep '^share' init.out | sed -n "${1}p" | sed 's/^share [0-9]*: //'; }
unseal() { # KEEPER SHARE...
    k=$1; shift
    for i in "$@"; do share "$i" | "$V/vaultctl" -P "$k" unseal >/dev/null || return 1; done
}

echo "== the vault as on the day: 3 of 5, dan and jared, a collector"
"$V/vaultctl" keygen dan >/dev/null; "$V/vaultctl" keygen jared >/dev/null
$SUDO "$V/vaultd" init -d "$W/data" -k 3 -n 5 -s localhost -a dan=dan.spki -a jared=jared.spki \
    -o "$W/out" -C 127.0.0.1 > init.out
$SUDO chown -R "$(id -u)" out init.out
[ "$(grep -c '^share' init.out)" = 5 ] || fail "not 5 shares"
mkdir coll; cp out/ca.crt out/collect.crt out/collect.key coll/
$SUDO chown -R "$VU" coll; $SUDO chmod 0700 coll
$SUDO sh -c "nohup $V/vault-collect -d $W/coll -l 127.0.0.1:$CPORT -u $VU >> $W/collect.log 2>&1 < /dev/null &"
sleep 1
start_vault data
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt \
    OPENVAULT_CERT=$W/out/dan.crt OPENVAULT_KEY=$W/dan.key
unseal "$W/out/keeper.pub" 1 2 3
umask 077
for n in db/password api/token smtp/password; do
    v=$(dd if=/dev/urandom bs=24 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
    printf '%s' "$v" > "want.$(echo $n | tr / _)"
    printf '%s' "$v" | "$V/vaultctl" put "$n"
done
# OV_EXTRA=N more made-up secrets, for a bundle of a realistic size.
i=0
while [ "$i" -lt "${OV_EXTRA:-0}" ]; do
    i=$((i + 1))
    printf 'made-up-%s' "$i" | "$V/vaultctl" put "load/s$i"
done
"$V/vaultctl" backup now
"$V/vaultctl" backup verify

echo "== the nightly upload sends it off the host"
mkdir bucket
python3 -I "$here/../m9-upload/put_server.py" $BPORT "$W/bucket" & SRV=$!
sleep 1
echo "http://127.0.0.1:$BPORT/p/drilltoken/o/" > url
$SUDO sh "$up" -d "$W/data" -u "$W/url" -p vault1 | tee up.out
grep -q "^backup-upload: [1-9][0-9]* sent" up.out || fail "the uploader sent nothing"
sleep 2   # the logger ships the latest root to the collector
stop_vault

echo "== the host is lost: its data directory is gone"
$SUDO cp coll/audit/log coll.log; $SUDO chown "$(id -u)" coll.log
$SUDO rm -rf "$W/data"
# The collector's copy is checked offline before it is trusted (only
# keeper.pub and audit.pub, beside the CA certificate).
"$B/vaultctl" audit check coll.log | tee check.out
grep -q '^ok' check.out || fail "the collector's copy of the log doesn't check"
cp coll.log coll.bad
printf 'X' | dd of=coll.bad bs=1 seek=200 conv=notrunc 2>/dev/null
if "$B/vaultctl" audit check coll.bad > /dev/null 2>&1; then fail "a changed log passed the offline check"; fi

echo "== recover from the bucket's copy, with shares 2, 4 and 5"
# The newest bundle: the highest counter (object names end -COUNTER.ovb).
obj=$(find bucket/vault1 -name '*.ovb' | awk -F- '{c=$NF; sub(/\.ovb$/, "", c); print c+0, $0}' \
    | sort -n | tail -1 | cut -d' ' -f2-)
[ -n "$obj" ] || fail "no bundle in the bucket"
cp "$obj" bundle.ovb
# A damaged copy (a flipped byte, or cut short) is refused, and leaves no
# half-made data directory behind.
bs=$(wc -c < bundle.ovb | tr -d ' ')
cp bundle.ovb bad-flip.ovb
printf 'X' | dd of=bad-flip.ovb bs=1 seek=$((bs / 2)) conv=notrunc 2>/dev/null
dd if=bundle.ovb of=bad-short.ovb bs=$((bs - 100)) count=1 2>/dev/null  # no head -c on OpenBSD
for bad in bad-flip bad-short; do
    if printf '%s\n%s\n%s\n' "$(share 2)" "$(share 4)" "$(share 5)" \
        | $SUDO "$B/vaultd" recover -d "$W/data" -b "$W/$bad.ovb" -s localhost -A "$W/coll.log" -o "$W/out-$bad" \
        > "$bad.out" 2>&1; then
        fail "$bad: a damaged bundle was recovered"
    fi
    echo "   $bad: $(tail -1 "$bad.out")"
    [ ! -e "$W/data/root" ] || fail "$bad: a refused recovery left a database behind"
    $SUDO rm -rf "$W/data" "$W/out-$bad"
done
# Seconds, with fractions where date(1) has %N (not on OpenBSD).
now() { t=$(date +%s.%N); case $t in *N*) date +%s ;; *) echo "$t" ;; esac; }
if [ -n "${OV_EMPTY_HOST:-}" ]; then
    echo "== a new, empty machine: only the package, the bundle, the collector's log, admin keys and shares"
    N=$W/newhost
    mkdir -p "$N/bin" "$N/admin" "$N/want"
    cp "$B/vaultd" "$B/vaultctl" "$N/bin/"
    cp bundle.ovb coll.log "$N/"
    cp out/ca.crt out/dan.crt out/jared.crt dan.key jared.key "$N/admin/"
    cp want.* "$N/want/"
    echo "${OV_EXTRA:-0}" > "$N/extra"
    for i in 2 4 5; do share "$i"; done > "$N/recover.shares"
    for i in 1 3 5; do share "$i"; done > "$N/unseal.shares"
    cat > "$N/phase2.sh" <<'P2'
#!/bin/sh
# On the empty machine. / is the system's programs only; /var and /tmp are
# empty; there is no network but loopback.
set -eu
H=/newhost; D=/var/openvault; VU=nobody; PORT=7443
fail() { echo "FAIL: $*"; exit 1; }
now() { date +%s.%N; }
[ ! -e "$D" ] || fail "the new machine already has $D"
[ -z "$(ls -A /var)" ] || fail "/var isn't empty: $(ls -A /var | tr '\n' ' ')"
[ ! -e "$HOME/.config" ] || [ "$HOME" = / ] || fail "a home folder is visible"
t0=$(now)
sed -n 1,3p $H/recover.shares | $H/bin/vaultd recover -d $D -b $H/bundle.ovb -s localhost -A $H/coll.log -o /var/out > /tmp/recover.out
cat /tmp/recover.out
grep -q "audit chain continues" /tmp/recover.out || fail "chain not carried over"
cmp -s $H/admin/ca.crt /var/out/ca.crt || fail "the CA changed"
t1=$(now)
nohup $H/bin/vaultd serve -d $D -l 127.0.0.1:$PORT -u $VU -N -g > /tmp/serve.log 2>&1 < /dev/null &
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$H/admin/ca.crt \
    OPENVAULT_CERT=$H/admin/dan.crt OPENVAULT_KEY=$H/admin/dan.key
V="$H/bin/vaultctl -P /var/out/keeper.pub"
for _ in $(seq 1 40); do $V status >/dev/null 2>&1 && break; sleep 0.25; done
for i in 1 2 3; do sed -n "${i}p" $H/unseal.shares | $V unseal >/dev/null; done
$V status | grep -q '^unsealed' || { cat /tmp/serve.log; fail "not unsealed"; }
t2=$(now)
for w in $H/want/want.*; do
    n=$(basename "$w" | sed 's/^want\.//; s/_/\//')
    op=$($V get "$n" | awk '$1=="op"{print $2}')
    OPENVAULT_CERT=$H/admin/jared.crt OPENVAULT_KEY=$H/admin/jared.key $V approve -y "$op" >/dev/null
    [ "$($V get --op "$op" "$n")" = "$(cat "$w")" ] || fail "$n differs after the restore"
    echo "$n: matches"
done
got=$($V list | grep -c '^load/' || true)
[ "$got" = "$(cat $H/extra)" ] || fail "$got of $(cat $H/extra) extra secrets came back"
$V audit verify
t3=$(now)
kill %1 2>/dev/null || true
awk -v a="$t0" -v b="$t1" -v c="$t2" -v d="$t3" 'BEGIN{printf "   on the new machine: recover %.1f s, start and unseal %.1f s, every secret checked %.1f s; %.1f s in all (shares typed by a script)\n", b-a, c-b, d-c, d-a}'
P2
    t0=$(now)
    $SUDO bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --symlink usr/bin /bin --symlink usr/sbin /sbin --ro-bind /etc /etc \
        --proc /proc --dev /dev --tmpfs /tmp --tmpfs /var --tmpfs /root \
        --bind "$N" /newhost --unshare-net --unshare-pid --unshare-ipc --die-with-parent \
        --cap-add ALL --setenv HOME /root --chdir /newhost \
        sh /newhost/phase2.sh || fail "the recovery on the empty machine"
    t1=$(now)
    echo "   bwrap start to finish: $(awk "BEGIN{printf \"%.1f\", $t1 - $t0}") s"
    echo "restore-drill: PASS (empty machine)"
    exit 0
fi
t0=$(now)
printf '%s\n%s\n%s\n' "$(share 2)" "$(share 4)" "$(share 5)" \
    | $SUDO "$B/vaultd" recover -d "$W/data" -b "$W/bundle.ovb" -s localhost -A "$W/coll.log" -o "$W/out2" \
    > recover.out
t1=$(now)
cat recover.out
echo "   recover took $(awk "BEGIN{printf \"%.1f\", $t1 - $t0}") s for a $bs-byte bundle"
grep -q "audit chain continues" recover.out || fail "chain not carried over"
$SUDO chown -R "$(id -u)" out2
cmp -s out/ca.crt out2/ca.crt || fail "the CA changed"

echo "== unseal with shares 1, 3 and 5 (two are not enough)"
start_vault data -g
unseal "$W/out2/keeper.pub" 1 3
"$B/vaultctl" -P "$W/out2/keeper.pub" status | grep -q '^sealed' || fail "unsealed with 2 shares"
unseal "$W/out2/keeper.pub" 5
"$B/vaultctl" -P "$W/out2/keeper.pub" status | tee st
grep -q '^unsealed' st || fail "not unsealed"

echo "== every secret matches (break-glass: dan asks, jared approves)"
for n in db/password api/token smtp/password; do
    "$B/vaultctl" -P "$W/out2/keeper.pub" get "$n" > get.out
    op=$(awk '$1=="op"{print $2}' get.out)
    OPENVAULT_CERT=$W/out/jared.crt OPENVAULT_KEY=$W/jared.key \
        "$B/vaultctl" -P "$W/out2/keeper.pub" approve -y "$op" >/dev/null
    got=$("$B/vaultctl" -P "$W/out2/keeper.pub" get --op "$op" "$n")
    [ "$got" = "$(cat "want.$(echo $n | tr / _)")" ] || fail "$n differs after the restore"
    echo "$n: matches"
done
"$B/vaultctl" -P "$W/out2/keeper.pub" audit verify
got=$("$B/vaultctl" -P "$W/out2/keeper.pub" list | grep -c '^load/' || true)
[ "$got" = "${OV_EXTRA:-0}" ] || fail "$got of ${OV_EXTRA:-0} extra secrets came back"
t2=$(now)
echo "   from the start of recover to every secret checked: $(awk "BEGIN{printf \"%.1f\", $t2 - $t0}") s (shares typed by a script)"
echo "restore-drill: PASS"
