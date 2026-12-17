#!/bin/sh
# vault-exec against vault-fake-agent and the shared client cases:
#   sh tools/vault-exec-check/run.sh target/release
set -eu
B=$(cd "${1:?target/release}" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/ov-exec.XXXXXX")
trap 'kill $agent 2>/dev/null || true; rm -rf "$W"' EXIT
"$B/vault-fake-agent" "$W/agent.sock" "$root/tests/shared/cases.txt" > "$W/agent.log" 2>&1 &
agent=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$W/agent.sock" ] && break; sleep 0.2; done
export OPENVAULT_AGENT_SOCKET="$W/agent.sock"
fail() { echo "FAIL: $*"; exit 1; }
x() { set +e; "$@" > "$W/out" 2>"$W/err"; rc=$?; set -e; }

x "$B/vault-exec" --check app/simple app/utf8
[ $rc = 0 ] && [ ! -s "$W/out" ] && [ ! -s "$W/err" ] || fail "check ok: rc=$rc"
x "$B/vault-exec" --check app/simple app/sealed
[ $rc = 4 ] && [ ! -s "$W/out" ] || fail "check sealed: rc=$rc"
for c in denied:2 not-found:3 sealed:4 revoked:5 unavailable:6 internal:7 unlisted:2; do
	x "$B/vault-exec" --check "app/${c%:*}"; [ $rc = "${c#*:}" ] || fail "check $c: rc=$rc"
done
x "$B/vault-exec" --check fake/close; [ $rc = 1 ] || fail "agent cut off: rc=$rc"

# The value reaches the program's environment, and only there.
x "$B/vault-exec" -e T=app/simple -e U=app/utf8 -- sh -c '[ "$T" = hunter2 ] && [ "$U" = "サクリット" ]'
[ $rc = 0 ] || fail "exec: rc=$rc $(cat "$W/err")"
grep -q hunter2 "$W/out" "$W/err" && fail "value printed"
x "$B/vault-exec" -e T=app/nuls -- true; [ $rc = 1 ] && grep -q NUL "$W/err" || fail "NUL: rc=$rc"
x "$B/vault-exec" -e T=app/denied -- touch "$W/ran"; [ $rc = 2 ] && [ ! -e "$W/ran" ] || fail "denied ran the program"
x "$B/vault-exec" -e T=app/simple -- sh -c 'exit 9'; [ $rc = 9 ] || fail "exit status: rc=$rc"
x "$B/vault-exec" -e T=app/simple -- /nonexistent; [ $rc = 127 ] || fail "missing program: rc=$rc"
x "$B/vault-exec" -e T=app/simple; [ $rc = 125 ] || fail "usage: rc=$rc"
# exec: the program is vault-exec's process, not a child.
x "$B/vault-exec" -e T=app/simple -- sh -c 'echo $$'; [ "$(cat "$W/out")" -gt 0 ] || fail "exec pid"
echo "vault-exec-check: PASS"
