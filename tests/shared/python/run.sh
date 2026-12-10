#!/bin/sh
# Python runner of the M4 shared suite. Called by tools/m4-suite/run.sh with
# OPENVAULT_AGENT_SOCKET, OPENVAULT_CASES and OPENVAULT_LIBDIR set.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-py.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
# The cdylib, under the name CPython imports for a stable-ABI module.
case $(uname -s) in
MINGW*|MSYS*|CYGWIN*) cp "$OPENVAULT_LIBDIR/vaultclient_py.dll" "$work/vaultclient.pyd" ;;
Darwin) cp "$OPENVAULT_LIBDIR/libvaultclient_py.dylib" "$work/vaultclient.abi3.so" ;;
*) cp "$OPENVAULT_LIBDIR/libvaultclient_py.so" "$work/vaultclient.abi3.so" ;;
esac
if [ "$(uname -s)" = Linux ]; then
	${CC:-cc} -O1 -shared -fPIC -o "$work/libovscan.so" "$here/../scan.c"
	export OPENVAULT_SCAN_LIB="$work/libovscan.so"
fi
export OPENVAULT_PYPATH="$work"
py=${PYTHON:-python3}
command -v "$py" >/dev/null || py=python
"$py" -I "$here/test_vaultclient.py" -v
