#!/bin/sh
# Cross-build vaultctl.exe for Windows (x86_64) on Debian, without root:
# MinGW-w64 headers, libraries and binutils are unpacked from Debian's
# packages into ~/.cache/openvault-build/mingw, and clang + lld compile and
# link. The result is one .exe that needs only Windows' own DLLs.
#
#   sh packaging/windows/build-vaultctl.sh [PACKAGE BIN]   # prints the .exe and its SHA256
#   (default openvault-vaultctl vaultctl; vault-exec: openvault-vault-exec vault-exec)
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
d=${OPENVAULT_MINGW:-$HOME/.cache/openvault-build/mingw}
mkdir -p "$d/debs" "$d/bin"
for p in mingw-w64-x86-64-dev mingw-w64-common binutils-mingw-w64-x86-64 \
    gcc-mingw-w64-x86-64-win32; do
	ls "$d/debs/${p}_"*.deb >/dev/null 2>&1 ||
	    (cd "$d/debs" && apt-get download "$p")
	dpkg -x "$d/debs/${p}_"*.deb "$d/root"
done
for f in "$d"/root/usr/bin/x86_64-w64-mingw32-*; do ln -sf "$f" "$d/bin/"; done
inc=$d/root/usr/x86_64-w64-mingw32/include
lib=$d/root/usr/x86_64-w64-mingw32/lib
gcc=$(dirname "$(find "$d/root/usr/lib/gcc/x86_64-w64-mingw32" -name libgcc_eh.a | head -1)")
# Not named link*: rustc would take a linker called "link" for MSVC's.
cat > "$d/wincc.sh" <<CC
#!/bin/sh
exec clang --target=x86_64-w64-mingw32 -isystem $inc -fuse-ld=lld -L$lib -L$gcc "\$@"
CC
chmod +x "$d/wincc.sh"
rustup target list --installed | grep -qx x86_64-pc-windows-gnu ||
    rustup target add x86_64-pc-windows-gnu
export PATH="$d/bin:$PATH" CC_x86_64_pc_windows_gnu="$d/wincc.sh" \
    AR_x86_64_pc_windows_gnu=ar CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$d/wincc.sh"
cd "$root"
cargo build --release --target x86_64-pc-windows-gnu -p "${1:-openvault-vaultctl}"
exe=${CARGO_TARGET_DIR:-target}/x86_64-pc-windows-gnu/release/${2:-vaultctl}.exe
sha256sum "$exe"
