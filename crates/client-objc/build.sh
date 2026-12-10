#!/bin/sh
# Build libvclient.so (VClient + VSecret) against libvaultclient with the
# GNUstep clang stack:  OPENVAULT_LIBDIR=target/release sh build.sh OUTDIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?output directory}
lib=${OPENVAULT_LIBDIR:?set OPENVAULT_LIBDIR to the directory with libvaultclient.so}
gc=${GNUSTEP_CONFIG:-$(command -v gnustep-config || echo /usr/GNUstep/System/Tools/gnustep-config)}
mkdir -p "$out"
${OBJCC:-clang} -fobjc-arc -fblocks -Wall -Werror -Wno-import $("$gc" --objc-flags) \
    -I"$here" -I"$here/../client-ffi/include" -shared -fPIC \
    -o "$out/libvclient.so" "$here/VClient.m" \
    $("$gc" --base-libs) -ldispatch -L"$lib" -lvaultclient -Wl,-rpath,"$lib"
