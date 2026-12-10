#!/bin/sh
# Objective-C runner of the M4 shared suite. Called by tools/m4-suite/run.sh
# with OPENVAULT_AGENT_SOCKET, OPENVAULT_CASES and OPENVAULT_LIBDIR set.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-objc.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
gc=${GNUSTEP_CONFIG:-$(command -v gnustep-config || echo /usr/GNUstep/System/Tools/gnustep-config)}
sh "$root/crates/client-objc/build.sh" "$work"
scan=
[ "$(uname -s)" = Linux ] && scan="$root/tests/shared/scan.c -DOV_HAVE_SCAN"
${OBJCC:-clang} -fobjc-arc -fblocks -Wall -Werror -Wno-import $("$gc" --objc-flags) \
    -I"$root/crates/client-objc" -I"$root/tests/shared" -o "$work/objc_runner" \
    "$here/test.m" $scan \
    $("$gc" --base-libs) -ldispatch -L"$work" -lvclient -Wl,-rpath,"$work"
# What sourcing GNUstep.sh would do for a GNUstep application.
LD_LIBRARY_PATH="$("$gc" --variable=GNUSTEP_SYSTEM_LIBRARIES):$("$gc" --variable=GNUSTEP_LOCAL_LIBRARIES)${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$work/objc_runner"
