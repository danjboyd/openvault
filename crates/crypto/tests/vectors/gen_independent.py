#!/usr/bin/env python3
"""Independent known-answer vectors for OpenVault's own compositions.

The Rust code under test and this script share nothing but the byte layouts
documented in src/record.rs, src/e2e.rs, src/kcv.rs and src/shamir.rs. The
primitives here come from libsodium (via PyNaCl) and Python's hashlib/hmac,
so a mistake in the Rust framing, AAD construction, HKDF use or GF(256) math
shows up as a mismatch.

    python3 -m venv venv && venv/bin/pip install pynacl
    venv/bin/python gen_independent.py > independent_vectors.json

The X-Wing shared secret and ciphertext are taken from the draft's first test
vector (xwing_test_vectors.json); everything after the KEM is recomputed here.
"""

import hashlib
import hmac
import json
import os
import struct

from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as xchacha_seal

HERE = os.path.dirname(os.path.abspath(__file__))


def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:length]


def sha512_256(data: bytes) -> bytes:
    return hashlib.new("sha512_256", data).digest()


def seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    return xchacha_seal(pt, aad, nonce, key)


def pattern(n: int, start: int) -> bytes:
    return bytes((start + i) % 256 for i in range(n))


# --- record.rs ---------------------------------------------------------------

def record_vector():
    mk = pattern(32, 0x10)
    dek = pattern(32, 0x40)
    nonce = pattern(24, 0x70)
    wrap_nonce = pattern(24, 0x90)
    name = "db/prod/password"
    version = 7
    policy_hash = pattern(32, 0xC0)
    fv = 1
    pt = b"correct horse battery staple"

    aad = struct.pack(">HB", fv, len(name)) + name.encode() + struct.pack(">Q", version) + policy_hash
    ciphertext = seal(dek, nonce, aad, pt)
    wrap_aad = b"openvault/dek-wrap/v1" + aad
    wrapped_dek = wrap_nonce + seal(mk, wrap_nonce, wrap_aad, dek)
    return {
        "mk": mk.hex(), "dek": dek.hex(), "nonce": nonce.hex(), "wrap_nonce": wrap_nonce.hex(),
        "format_version": fv, "name": name, "version": version, "policy_hash": policy_hash.hex(),
        "plaintext": pt.hex(), "wrapped_dek": wrapped_dek.hex(), "ciphertext": ciphertext.hex(),
    }


# --- e2e.rs ------------------------------------------------------------------

def e2e_vector():
    xw = json.load(open(os.path.join(HERE, "xwing_test_vectors.json")))[0]
    ss = bytes.fromhex(xw["ss"])
    ct = bytes.fromhex(xw["ct"])
    rid = pattern(16, 0x01)
    eid = b"enr-0001"
    name = "api/stripe/key"
    version = 42
    nonce = pattern(24, 0xA0)
    pt = b"sk_live_example_value"

    ctx = (b"openvault/e2e/v1" + rid + struct.pack(">H", len(eid)) + eid
           + struct.pack(">H", len(name)) + name.encode() + struct.pack(">Q", version))
    key = hkdf_sha512(b"", ss, ctx, 32)
    blob = bytes([1]) + ct + nonce + seal(key, nonce, ctx, pt)
    return {
        "xwing_seed": xw["seed"], "xwing_eseed": xw["eseed"], "xwing_pk": xw["pk"],
        "request_id": rid.hex(), "enrollment_id": eid.hex(), "name": name, "version": version,
        "nonce": nonce.hex(), "plaintext": pt.hex(), "blob": blob.hex(),
    }


# --- kcv.rs ------------------------------------------------------------------

def kcv_vector():
    key = pattern(32, 0x33)
    return {"key": key.hex(), "label": b"mk".hex(),
            "kcv": hkdf_sha512(b"openvault/kcv/v1", key, b"mk", 32).hex()}


# --- shamir.rs ---------------------------------------------------------------

def gf_mul(a: int, b: int) -> int:
    """Carry-less multiply mod x^8 + x^4 + x^3 + x + 1 (0x11B), bit by bit."""
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def gf_pow(x: int, e: int) -> int:
    r = 1
    for _ in range(e):
        r = gf_mul(r, x)
    return r


def shamir_vector():
    rk = pattern(32, 0x55)
    k, xs = 3, [1, 2, 3, 4, 5]
    coeffs = [pattern(32, 0x11), pattern(32, 0xE3)]  # degree-1 and degree-2 terms
    set_id = hkdf_sha512(b"openvault/kcv/v1", rk, b"openvault/shamir-set/v1", 32)[:8]
    shares = []
    for x in xs:
        y = bytearray(rk)
        for c, coeff in enumerate(coeffs, start=1):
            xp = gf_pow(x, c)
            for i in range(32):
                y[i] ^= gf_mul(coeff[i], xp)
        head = bytes([1, k]) + set_id + bytes([x]) + bytes(y)
        shares.append((head + sha512_256(b"openvault/share-checksum/v1" + head)[:4]).hex())
    return {"rk": rk.hex(), "threshold": k, "shares": shares}


if __name__ == "__main__":
    print(json.dumps({
        "record": record_vector(),
        "e2e": e2e_vector(),
        "kcv": kcv_vector(),
        "shamir": shamir_vector(),
    }, indent=2))
