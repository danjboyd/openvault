#!/bin/sh
# Drill for packaging/release/{sign,verify}.sh with a throwaway key (never
# the release key): a signed release verifies; a changed, added or missing
# file, another key, and a damaged signature are all refused.
#   sh tools/release-sign/run.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
rel=$here/../../packaging/release
SIGNIFY=signify; command -v signify >/dev/null || SIGNIFY=signify-openbsd
W=$(mktemp -d "${TMPDIR:-/tmp}/ov-relsign.XXXXXX")
trap 'rm -rf "$W"' EXIT
n=0
ok() { n=$((n + 1)); echo "ok $n: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
refused() { # what, command...
    what=$1; shift
    if "$@" >"$W/out" 2>&1; then cat "$W/out"; fail "$what was accepted"; fi
    ok "$what refused"
}

"$SIGNIFY" -G -n -p "$W/test.pub" -s "$W/test.sec"
"$SIGNIFY" -G -n -p "$W/other.pub" -s "$W/other.sec"
mk() {
    rm -rf "$W/r"; mkdir "$W/r"
    printf 'vaultd binary\n' > "$W/r/vaultd"
    printf 'agent binary\n' > "$W/r/vault-agent"
    printf 'tarball\n' > "$W/r/openvault-0.1.0-linux-amd64.tar.gz"
    sh "$rel/sign.sh" -s "$W/test.sec" "$W/r" >/dev/null
}

mk
[ -f "$W/r/SHA256.sig" ] && [ ! -e "$W/r/SHA256" ] || fail "sign.sh output"
grep -q '^SHA256 (vaultd) = ' "$W/r/SHA256.sig" || fail "list missing vaultd"
ok "sign.sh writes one embedded signature"
sh "$rel/verify.sh" -p "$W/test.pub" "$W/r" >/dev/null || fail "good release refused"
ok "a good release verifies"

printf 'evil\n' > "$W/r/vaultd"
refused "a changed file" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

mk; printf 'extra\n' > "$W/r/payload"
refused "an unsigned extra file" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

mk; rm "$W/r/vault-agent"
refused "a missing file" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

mk
refused "another key" sh "$rel/verify.sh" -p "$W/other.pub" "$W/r"

mk; sed -i.bak 's/^SHA256 (vaultd) = ./SHA256 (vaultd) = 0/' "$W/r/SHA256.sig"; rm -f "$W/r/SHA256.sig.bak"
refused "an edited list" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

mk; printf 'SHA256 (payload) = %064d\n' 0 >> "$W/r/SHA256.sig"
refused "a line added after the signature" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

mk; rm "$W/r/SHA256.sig"
refused "no signature" sh "$rel/verify.sh" -p "$W/test.pub" "$W/r"

rm -rf "$W/r"; mkdir "$W/r"; printf x > "$W/r/bad name"
refused "a file name with a space (sign)" sh "$rel/sign.sh" -s "$W/test.sec" "$W/r"
echo "release-sign: PASS ($n checks)"
