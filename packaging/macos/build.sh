#!/bin/sh
# Build the macOS agent, its Secure Enclave helper and the client library
# into OUTDIR, signed ad hoc with the hardened runtime
# (docs/macos-packaging-plan.md, level 1). Run on an Apple silicon Mac with
# the Command Line Tools and Rust; needs no root.
#   sh packaging/macos/build.sh OUTDIR
set -eu
[ $# -eq 1 ] || { echo "usage: build.sh OUTDIR" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$root"
# No TPM back end: a Mac has no TPM.
cargo build --release --locked -p openvault-agent --no-default-features --bin vault-agent
cargo build --release --locked -p openvault-client-ffi
rel=${CARGO_TARGET_DIR:-$root/target}/release
swiftc -O -o "$out/vault-se-helper" helpers/macos-se/main.swift
cp "$rel/vault-agent" "$rel/libvaultclient.dylib" "$rel/libvaultclient.a" "$out/"
cp crates/client-ffi/include/vaultclient.h "$out/"
for f in vault-agent vault-se-helper libvaultclient.dylib; do
	codesign -f -s - -o runtime "$out/$f"
	codesign --verify --strict "$out/$f"
done
echo "built in $out; next, as root: sh packaging/macos/install.sh -H ADDR:PORT -N NAME -c CA.crt $out"
