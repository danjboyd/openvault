#!/bin/sh
# The tier-T3-only agent (no TPM back end, for hosts like Debian 12 whose
# tss2 libraries are too old): build vault-agent with
# --no-default-features, check it links no libtss2, and run the agent's
# tests in that configuration.
#   sh tools/t3-agent/run.sh [TARGET_DIR]
# TARGET_DIR defaults to ./target/t3 (kept apart from the default build,
# whose features differ).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
target=${1:-$root/target/t3}
fail() { echo "FAIL: $*"; exit 1; }
cd "$root"
CARGO_TARGET_DIR=$target cargo build -q --release -p openvault-agent --no-default-features --bin vault-agent
bin=$target/release/vault-agent
if readelf -d "$bin" | grep -q 'NEEDED.*libtss2'; then
	fail "the T3 agent links libtss2"
fi
CARGO_TARGET_DIR=$target cargo test -q --release -p openvault-agent -p openvault-platform-tpm --no-default-features
echo "t3-agent: PASS"
