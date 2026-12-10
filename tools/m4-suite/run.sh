#!/bin/sh
# M4 shared client suite (docs/m4-plan.md step 1): build vault-fake-agent
# and libvaultclient, serve tests/shared/cases.txt, and run every language
# runner that exists against it. Exits non-zero on any failure.
#
#   sh tools/m4-suite/run.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Runners for
# Objective-C, Python and Perl join as M4 steps 3-5 add them.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${1:-${CARGO_TARGET_DIR:-$root/target}}
cases=$root/tests/shared/cases.txt
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-m4.XXXXXX")
sock=$work/agent.sock
agent_pid=
cleanup() {
	[ -n "$agent_pid" ] && kill "$agent_pid" 2>/dev/null || :
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

cd "$root"
echo "== build"
CARGO_TARGET_DIR=$target cargo build -q --release -p openvault-fake-agent -p openvault-client-ffi -p openvault-client-py

echo "== rust runner (shared cases; memory scan and fork)"
CARGO_TARGET_DIR=$target cargo test -q --release -p openvault-fake-agent --test rust_runner --test memory

if [ "$(uname -s)" = Linux ]; then
	echo "== C memory scanner self-test"
	${CC:-cc} -O1 -Wall -Werror -o "$work/scan_test" \
	    "$root/tests/shared/scan_test.c" "$root/tests/shared/scan.c"
	"$work/scan_test"
fi

"$target/release/vault-fake-agent" "$sock" "$cases" > "$work/agent.out" &
agent_pid=$!
i=0
until grep -q '^ready' "$work/agent.out" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 50 ] || { echo "fake agent did not start" >&2; exit 1; }
	sleep 0.1
done
export OPENVAULT_AGENT_SOCKET="$sock" OPENVAULT_CASES="$cases"
export OPENVAULT_LIBDIR="$target/release"

ran=1
for r in objc python perl; do
	script=$root/tests/shared/$r/run.sh
	[ -f "$script" ] || { echo "== $r runner: not built yet (skipped)"; continue; }
	echo "== $r runner"
	sh "$script"
	ran=$((ran + 1))
done
echo "m4-suite: PASS ($ran runners)"
