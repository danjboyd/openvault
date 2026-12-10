#!/bin/sh
# Perl runner of the M4 shared suite. Called by tools/m4-suite/run.sh with
# OPENVAULT_AGENT_SOCKET, OPENVAULT_CASES and OPENVAULT_LIBDIR set.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-pl.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
cp -R "$root/crates/client-perl/." "$work/"
cd "$work"
perl=${PERL:-perl}
case $(uname -s) in
MINGW*|MSYS*|CYGWIN*)
	# Git for Windows' sh puts its own perl first, which can't build XS;
	# use Strawberry Perl's.
	[ -x /c/Strawberry/perl/bin/perl ] && perl=${PERL:-/c/Strawberry/perl/bin/perl}
	;;
esac
OPENVAULT_INCLUDE="$root/crates/client-ffi/include" "$perl" Makefile.PL >/dev/null
case $(uname -s) in
MINGW*|MSYS*|CYGWIN*)
	# Strawberry Perl: gmake, and the DLL found on PATH at run time.
	gmake -s >/dev/null
	PATH="$OPENVAULT_LIBDIR:$PATH" "$perl" -Mblib "$here/shared.t"
	;;
*)
	make -s >/dev/null
	"$perl" -Mblib "$here/shared.t"
	;;
esac
