#!/bin/sh
# M4 shared client suite (docs/m4-plan.md step 1): build vault-fake-agent
# and libvaultclient, serve tests/shared/cases.txt, and run every language
# runner that exists against it. Exits non-zero on any failure.
#
#   sh tools/m4-suite/run.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. A language whose
# toolchain is missing (python3; GNUstep's gnustep-config; perl) is skipped
# and named in the summary; set OPENVAULT_REQUIRE_ALL=1 to fail instead.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${1:-${CARGO_TARGET_DIR:-$root/target}}
cases=$root/tests/shared/cases.txt
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-m4.XXXXXX")
sock=$work/agent.sock
case $(uname -s) in
MINGW*|MSYS*|CYGWIN*)
	sock="\\\\.\\pipe\\ov-m4-$$"	# a named pipe
	# The fake agent runs as us, not as the service account, and admits
	# every local user (tests only).
	export OPENVAULT_AGENT_ACCOUNT="$COMPUTERNAME\\$USERNAME"
	export OPENVAULT_CLIENTS_GROUP='BUILTIN\Users'
	;;
esac
agent_pid=
cleanup() {
	[ -n "$agent_pid" ] && kill "$agent_pid" 2>/dev/null || :
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

have() {
	case $1 in
	python)	command -v python3 >/dev/null || command -v python >/dev/null ;;
	objc)	command -v gnustep-config >/dev/null ||
		    [ -x /usr/GNUstep/System/Tools/gnustep-config ] ;;
	perl)	command -v perl >/dev/null ;;
	esac
}

cd "$root"
echo "== build"
py=
have python && py="-p openvault-client-py"
CARGO_TARGET_DIR=$target cargo build -q --release -p openvault-fake-agent -p openvault-client-ffi $py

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
# On Linux the library's SONAME is libvaultclient.so.0 (client-ffi's
# build.rs): what an install provides, and what a program linked against
# it looks for at run time.
if readelf -d "$OPENVAULT_LIBDIR/libvaultclient.so" 2>/dev/null | grep -q 'SONAME.*libvaultclient\.so\.0'; then
	ln -sf libvaultclient.so "$OPENVAULT_LIBDIR/libvaultclient.so.0"
fi

ran=1
skipped=
for r in objc python perl; do
	script=$root/tests/shared/$r/run.sh
	if ! have "$r"; then
		[ "${OPENVAULT_REQUIRE_ALL:-0}" = 1 ] &&
		    { echo "== $r runner: toolchain missing" >&2; exit 1; }
		echo "== $r runner: toolchain missing (skipped)"
		skipped="$skipped $r"
		continue
	fi
	echo "== $r runner"
	sh "$script"
	ran=$((ran + 1))
done
echo "m4-suite: PASS ($ran runners${skipped:+; skipped:$skipped})"
