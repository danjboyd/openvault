#!/bin/sh
# Sign a release (docs/m9-plan.md item 8): a SHA256 list of every file in
# DIR, signed with signify(1) into DIR/SHA256.sig, the list embedded.
#   sh packaging/release/sign.sh -s SECRET.sec DIR
# The secret key is the owner's; signify asks for its passphrase. Nothing
# else is written. A host checks a release with verify.sh and the public
# key it was given out of band (packaging/release/README.md).
set -eu
usage() { echo "usage: sign.sh -s SECRET.sec DIR" >&2; exit 2; }
key=
while getopts s: o; do
    case $o in s) key=$OPTARG ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# = 1 ] && [ -n "$key" ] || usage
dir=$1
SIGNIFY=signify; command -v signify >/dev/null || SIGNIFY=signify-openbsd
command -v "$SIGNIFY" >/dev/null || { echo "sign.sh: signify not found" >&2; exit 1; }
[ -r "$key" ] || { echo "sign.sh: can't read $key" >&2; exit 1; }
[ -d "$dir" ] || { echo "sign.sh: $dir is not a directory" >&2; exit 1; }
cd "$dir"
rm -f SHA256 SHA256.sig
# Regular files only, sorted, no paths with spaces or newlines (the list's
# format can't carry them unambiguously).
files=$(find . -maxdepth 1 -type f ! -name SHA256 ! -name SHA256.sig | sed 's|^\./||' | LC_ALL=C sort)
[ -n "$files" ] || { echo "sign.sh: $dir has no files" >&2; exit 1; }
for f in $files; do
    case $f in *[!A-Za-z0-9._+-]*) echo "sign.sh: refusing file name: $f" >&2; exit 1 ;; esac
done
if command -v sha256 >/dev/null; then
    # OpenBSD
    # shellcheck disable=SC2086
    sha256 $files > SHA256
else
    # shellcheck disable=SC2086
    sha256sum --tag $files > SHA256
fi
"$SIGNIFY" -S -e -s "$key" -m SHA256 -x SHA256.sig
rm -f SHA256
echo "signed $(echo "$files" | wc -l | tr -d ' ') files into $dir/SHA256.sig"
