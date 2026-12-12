#!/bin/sh
# Pack the external-review bundle: the source at COMMIT (git archive,
# so only committed files), docs/review/README.md as the entry point,
# and reports made now: cargo deny, cargo vet, the unsafe inventory, the
# dependency tree. Writes OUTDIR/openvault-review-SHORTSHA.tar.gz and its
# SHA-256.
#   sh tools/review-bundle.sh [COMMIT] OUTDIR
set -eu
if [ $# -eq 2 ]; then commit=$1; out=$2; else commit=HEAD; out=${1:?OUTDIR}; fi
root=$(cd "$(dirname "$0")/.." && pwd)
sha=$(git -C "$root" rev-parse --short=12 "$commit")
name=openvault-review-$sha
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-review.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/$name/reports" "$out"
git -C "$root" archive --format=tar --prefix=source/ "$commit" | tar -x -C "$work/$name"
cp "$work/$name/source/docs/review/README.md" "$work/$name/README.md"
r=$work/$name/reports
src=$work/$name/source
git -C "$root" log -1 --format='commit %H%nauthor-date %aI%n%s' "$commit" > "$r/commit.txt"
(cd "$src" && grep -rn --include='*.rs' 'unsafe' crates | grep -v '^crates/.*/tests/' |
    grep -E 'unsafe (\{|fn|impl)') > "$r/unsafe-inventory.txt" || true
(cd "$root" && cargo deny check > "$r/cargo-deny.txt" 2>&1) || echo "cargo deny: see report" >&2
(cd "$root" && cargo vet > "$r/cargo-vet.txt" 2>&1) || echo "cargo vet: see report" >&2
(cd "$root" && cargo tree --workspace -e normal --prefix depth > "$r/dependency-tree.txt" 2>&1) || true
tar -C "$work" -czf "$out/$name.tar.gz" "$name"
(cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256" 2>/dev/null ||
    sha256 -r "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$out/$name.tar.gz"
cat "$out/$name.tar.gz.sha256"
