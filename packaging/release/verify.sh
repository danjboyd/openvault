#!/bin/sh
# Check a signed release before installing it: the signature must be the
# release key's, and every file the list names must be present and match.
# A file in DIR that the list does not name is refused too, so nothing
# unsigned rides along.
#   sh packaging/release/verify.sh -p RELEASE.pub DIR
# Exit 0 only when all of that holds.
set -eu
usage() { echo "usage: verify.sh -p RELEASE.pub DIR" >&2; exit 2; }
pub=
while getopts p: o; do
    case $o in p) pub=$OPTARG ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# = 1 ] && [ -n "$pub" ] || usage
dir=$1
SIGNIFY=signify; command -v signify >/dev/null || SIGNIFY=signify-openbsd
command -v "$SIGNIFY" >/dev/null || { echo "verify.sh: signify not found" >&2; exit 1; }
[ -r "$pub" ] || { echo "verify.sh: can't read $pub" >&2; exit 1; }
pub=$(cd "$(dirname "$pub")" && pwd)/$(basename "$pub")
cd "$dir"
[ -f SHA256.sig ] || { echo "verify.sh: no SHA256.sig in $dir" >&2; exit 1; }
# -C checks the signature, then every file the embedded list names.
"$SIGNIFY" -C -p "$pub" -x SHA256.sig
# The names the signed list covers (signify has just vouched for them).
listed=$(sed -n 's/^SHA256 (\(.*\)) = [0-9a-f]\{64\}$/\1/p' SHA256.sig | LC_ALL=C sort)
present=$(find . -maxdepth 1 -type f ! -name SHA256.sig | sed 's|^\./||' | LC_ALL=C sort)
if [ "$listed" != "$present" ]; then
    echo "verify.sh: files in $dir that the signature does not cover:" >&2
    echo "$present" | grep -vxF "$listed" >&2 || true
    exit 1
fi
echo "verify.sh: $(echo "$listed" | wc -l | tr -d ' ') files OK"
