#!/bin/sh
# Build the Debian packages (spec § Install artifacts: agent packages)
# from release binaries, with dpkg-deb only (no debhelper):
#
#   sh packaging/debian/build-deb.sh target/release OUTDIR
#
#   openvault-agent    vault-agent, its systemd unit, libvaultclient
#                      (shared library and header), vaultclient(3)
#   openvault-vaultctl the admin tool, vaultctl(8)
#
# The agent is not started on install: a host enrolls first
# (docs/runbooks/hosts.md), then `systemctl enable --now vault-agent`.
set -eu
rel=$(cd "${1:?target/release}" && pwd)
out=${2:?output directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
arch=$(dpkg --print-architecture)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ov-deb.XXXXXX")
trap 'rm -rf "$work"' EXIT

man() { # page section destroot
	install -d -m 0755 "$3/usr/share/man/man$2"
	gzip -9n < "$root/docs/man/$1.$2" > "$3/usr/share/man/man$2/$1.$2.gz"
	chmod 0644 "$3/usr/share/man/man$2/$1.$2.gz"
}
doc() { # package destroot
	install -d -m 0755 "$2/usr/share/doc/$1"
	{
		echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
		echo "Upstream-Name: OpenVault"
		echo "Source: https://github.com/danjboyd/openvault"
		echo
		echo "Files: *"
		echo "License: ISC"
		sed 's/^/ /; s/^ $/ ./' "$root/LICENSE"
	} > "$2/usr/share/doc/$1/copyright"
	chmod 0644 "$2/usr/share/doc/$1/copyright"
}
control() { # package destroot depends description...
	pkg=$1 d=$2 deps=$3; shift 3
	size=$(du -sk "$d" | cut -f1)
	install -d -m 0755 "$d/DEBIAN"
	{
		echo "Package: $pkg"
		echo "Version: $version"
		echo "Architecture: $arch"
		echo "Maintainer: OpenVault <noreply@openvault.invalid>"
		echo "Installed-Size: $size"
		echo "Depends: $deps"
		echo "Section: admin"
		echo "Priority: optional"
		echo "Homepage: https://github.com/danjboyd/openvault"
		echo "Description: $1"
		shift
		for l in "$@"; do echo " $l"; done
	} > "$d/DEBIAN/control"
}

# Depends from what the binaries really link (dpkg-shlibdeps' job, done
# with the shlibs files of the release we build on): each NEEDED library
# maps to its package and minimum version. Built on Debian 13, the
# packages are for Debian 13.
shlibdeps() { # binaries...
	for lib in $(for b in "$@"; do readelf -d "$b"; done |
	    sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort -u); do
		case $lib in
		libc.so.6) libc6 "$@" ;;
		*) dep $lib ;;
		esac
	done | sort -u | paste -sd, - | sed 's/,/, /g'
}
# libc6 from the newest GLIBC_ symbol version the binaries really use
# (dpkg-shlibdeps reads libc6's symbols file for this), not the version
# we build on: the shlibs file names the build host's glibc, which would
# refuse older systems that run the binaries fine.
libc6() { # binaries...
	v=$(for b in "$@"; do readelf -W --version-info "$b"; done |
	    sed -n 's/.*Name: GLIBC_\([0-9.]*\).*/\1/p' | sort -uV | tail -1)
	[ -n "$v" ] || { echo "build-deb: no GLIBC_ versions found" >&2; exit 1; }
	echo "libc6 (>= $v)"
}
dep() { # libNAME.so.N: "package (>= version)" from the shlibs files
	name=${1%%.so.*} soversion=${1##*.so.}
	case $1 in ld-linux*) return ;; esac
	line=$(cat /var/lib/dpkg/info/*.shlibs 2>/dev/null |
	    awk -v n="$name" -v v="$soversion" '$1 == n && $2 == v { $1 = ""; $2 = ""; print; exit }')
	[ -n "$line" ] || { echo "build-deb: no shlibs entry for $1" >&2; exit 1; }
	echo "$line" | sed 's/^ *//'
}

# openvault-agent
a=$work/agent
install -d -m 0755 "$a/usr/sbin" "$a/usr/lib" "$a/usr/include" "$a/lib/systemd/system"
install -m 0755 "$rel/vault-agent" "$a/usr/sbin/vault-agent"
# Installed under its SONAME (set by crates/client-ffi/build.rs), with
# the unversioned name for linking (-lvaultclient) and the bindings.
soname=$(readelf -d "$rel/libvaultclient.so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
[ "$soname" = libvaultclient.so.0 ] || { echo "build-deb: libvaultclient.so has SONAME '$soname'" >&2; exit 1; }
install -m 0644 "$rel/libvaultclient.so" "$a/usr/lib/$soname"
ln -s "$soname" "$a/usr/lib/libvaultclient.so"
install -m 0644 "$root/crates/client-ffi/include/vaultclient.h" "$a/usr/include/vaultclient.h"
install -m 0644 "$root/packaging/linux/vault-agent.service" "$a/lib/systemd/system/vault-agent.service"
man vault-agent 8 "$a"
man vaultclient 3 "$a"
doc openvault-agent "$a"
# The TCTI loader opens the device TCTI at run time (/dev/tpmrm0): a
# dependency readelf can't see. An agent built without the TPM back end
# (--no-default-features: tier T3 only) links no libtss2 and needs none.
tcti=
if readelf -d "$rel/vault-agent" | grep -q 'NEEDED.*libtss2'; then
	tcti=", $(dep libtss2-tcti-device.so.0)"
fi
control openvault-agent "$a" "$(shlibdeps "$rel/vault-agent" "$rel/libvaultclient.so")$tcti, adduser" \
    "OpenVault host agent and client library" \
    "vault-agent fetches secrets from an OpenVault server for the" \
    "applications on this host, caches them in locked memory, and serves" \
    "them over a local socket to members of the vault-clients group." \
    "libvaultclient is the C ABI the language bindings use."
cat > "$a/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
	getent group vault-clients >/dev/null || addgroup --system vault-clients
	install -d -m 0700 /etc/vault-agent
	if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
fi
POST
cat > "$a/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && [ "$1" = remove ]; then
	systemctl disable --now vault-agent >/dev/null 2>&1 || true
fi
PRERM
cat > "$a/DEBIAN/triggers" <<'TRIG'
activate-noawait ldconfig
TRIG
chmod 0755 "$a/DEBIAN/postinst" "$a/DEBIAN/prerm"
chmod 0644 "$a/DEBIAN/triggers"
dpkg-deb --root-owner-group --build "$a" "$out/openvault-agent_${version}_${arch}.deb"

# openvault-vaultctl
c=$work/ctl
install -d -m 0755 "$c/usr/bin"
install -m 0755 "$rel/vaultctl" "$c/usr/bin/vaultctl"
man vaultctl 8 "$c"
doc openvault-vaultctl "$c"
control openvault-vaultctl "$c" "$(shlibdeps "$rel/vaultctl")" \
    "OpenVault administration tool" \
    "vaultctl unseals and administers an OpenVault server: secrets, hosts," \
    "policy, admins, backups and the audit log."
dpkg-deb --root-owner-group --build "$c" "$out/openvault-vaultctl_${version}_${arch}.deb"
