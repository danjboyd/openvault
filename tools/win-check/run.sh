#!/bin/sh
# Cross-check the workspace for Windows from Linux (docs/m5-plan.md step
# 0): cargo check and clippy for x86_64-pc-windows-gnu. aws-lc's C code is
# compiled with the system clang against Debian's MinGW-w64 headers,
# unpacked without root into ~/.cache/openvault-build/mingw. Nothing here
# runs Windows code; that needs the Windows host.
#
#   sh tools/win-check/run.sh
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
d=${OPENVAULT_MINGW:-$HOME/.cache/openvault-build/mingw}
inc=$d/root/usr/x86_64-w64-mingw32/include
if [ ! -d "$inc" ]; then
	mkdir -p "$d/debs"
	(cd "$d/debs" && apt-get download mingw-w64-x86-64-dev mingw-w64-common)
	for f in "$d"/debs/*.deb; do dpkg -x "$f" "$d/root"; done
fi
cat > "$d/cc.sh" <<CC
#!/bin/sh
exec clang --target=x86_64-w64-mingw32 -isystem $inc -fuse-ld=lld "\$@"
CC
chmod +x "$d/cc.sh"
rustup target list --installed | grep -qx x86_64-pc-windows-gnu ||
    rustup target add x86_64-pc-windows-gnu
export CC_x86_64_pc_windows_gnu="$d/cc.sh" AR_x86_64_pc_windows_gnu=ar
cd "$root"
# client-py needs a Windows Python to link against: built on the host.
cargo clippy -q --target x86_64-pc-windows-gnu --workspace --all-targets \
    --exclude openvault-client-py -- -D warnings
echo "win-check: PASS (cargo clippy, x86_64-pc-windows-gnu)"
