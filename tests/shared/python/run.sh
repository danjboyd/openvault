#!/bin/sh
# Python runner of the M4 shared suite. Called by tools/m4-suite/run.sh with
# OPENVAULT_AGENT_SOCKET, OPENVAULT_CASES and OPENVAULT_LIBDIR set.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-py.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
# The cdylib, under the name CPython imports for a stable-ABI module.
cp "$OPENVAULT_LIBDIR/libvaultclient_py.so" "$work/vaultclient.abi3.so"
if [ "$(uname -s)" = Linux ]; then
	${CC:-cc} -O1 -shared -fPIC -o "$work/libovscan.so" "$here/../scan.c"
	export OPENVAULT_SCAN_LIB="$work/libovscan.so"
fi
export OPENVAULT_PYPATH="$work"
${PYTHON:-python3} -I "$here/test_vaultclient.py" -v
