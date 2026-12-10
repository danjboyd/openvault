#!/bin/sh
# Round trip for crypto::tpm::make_credential against a software TPM, for
# both accepted EK templates (RSA 2048 and ECC P-256): the vault's
# MakeCredential output must activate on swtpm, and only for the AK it
# names; then the agent's TPM back end end to end. Linux only (swtpm, tpm2-tools); run from the repo root.
#   sh tools/tpm-check/run.sh
set -eu
command -v swtpm >/dev/null && command -v tpm2_activatecredential >/dev/null || {
	echo "needs swtpm and tpm2-tools" >&2; exit 2; }
ROOT=$(pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tpmcheck.XXXXXX")
PORT=${TPM_PORT:-23311}
cleanup() { [ -f "$W/pid" ] && kill "$(cat "$W/pid")" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT INT TERM
mkdir "$W/state"
swtpm_setup --tpm2 --tpmstate "$W/state" --overwrite >/dev/null
swtpm socket --tpm2 --tpmstate dir="$W/state" --server type=tcp,port=$PORT \
	--ctrl type=tcp,port=$((PORT + 1)) --flags startup-clear --daemon --pid file="$W/pid"
export TPM2TOOLS_TCTI=swtpm:port=$PORT
cd "$W"

activate() { # ak-context
	tpm2_startauthsession --policy-session -S s.ctx
	tpm2_policysecret -S s.ctx -c e >/dev/null
	r=0; tpm2_activatecredential -c "$1" -C ek.ctx -i cred -o out -P session:s.ctx >/dev/null 2>&1 || r=$?
	tpm2_flushcontext s.ctx; tpm2_flushcontext -t
	return $r
}

for alg in rsa ecc; do
	rm -f ek.ctx ak.ctx ak2.ctx cred out
	tpm2_createek -c ek.ctx -G $alg -u ek.pub >/dev/null; tpm2_flushcontext -t
	tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -n ak.name >/dev/null; tpm2_flushcontext -t
	tpm2_createak -C ek.ctx -c ak2.ctx -G ecc -g sha256 -s ecdsa -n ak2.name >/dev/null; tpm2_flushcontext -t
	head -c 16 /dev/urandom > secret
	# TPM2B_PUBLIC ends with the RSA modulus, or with TPM2B x || TPM2B y.
	if [ $alg = rsa ]; then
		tail -c 256 ek.pub > ek.mod; set -- TPM_EK_MODULUS="$W/ek.mod"
	else
		tail -c 68 ek.pub > ek.pt
		{ dd if=ek.pt bs=1 skip=2 count=32; dd if=ek.pt bs=1 skip=36 count=32; } 2>/dev/null > ek.xy
		set -- TPM_EK_XY="$W/ek.xy"
	fi
	(cd "$ROOT" && env "$@" TPM_AK_NAME="$W/ak.name" TPM_SECRET="$W/secret" TPM_OUT="$W/cred" \
		cargo test -q -p openvault-crypto --lib tpm::tests::write_credential_for_swtpm -- --ignored >/dev/null)
	activate ak.ctx && cmp -s out secret || { echo "FAIL ($alg EK): did not activate for its AK"; exit 1; }
	echo "ok ($alg EK): activates for the named AK"
	rm -f out
	if activate ak2.ctx; then echo "FAIL ($alg EK): activated for another AK"; exit 1; fi
	echo "ok ($alg EK): refused for a different AK"
done

# The agent's TPM back end (crates/platform-tpm) on the same swtpm.
if (cd "$ROOT" && TPM_TCTI="swtpm:port=$PORT" \
	cargo test -q -p openvault-platform-tpm --test swtpm -- --ignored) > test.log 2>&1; then
	echo "ok: platform-tpm back end (provision, reload, unseal, sign, quote, activate AK and identity key)"
else
	tail -30 test.log; echo "FAIL: platform-tpm back end"; exit 1
fi
