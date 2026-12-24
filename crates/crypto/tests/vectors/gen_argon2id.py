#!/usr/bin/env python3
"""Independent Argon2id vectors, from the reference C code (argon2-cffi).

    python3 -m venv venv && venv/bin/pip install argon2-cffi
    venv/bin/python gen_argon2id.py > argon2id_vectors.json
"""

import json

from argon2.low_level import Type, hash_secret_raw

CASES = [
    # passphrase, salt, memory in KiB, passes, lanes, output length
    (b"", bytes(8), 8, 1, 1, 4),
    (b"correct horse battery staple", bytes(range(16)), 64 * 1024, 3, 4, 32),
    ("pässwörd 🔑".encode(), bytes(range(16, 32)), 1024, 1, 1, 32),
    (bytes(range(256)), bytes(range(32)), 1000, 2, 3, 64),
    (b"p" * 1000, b"\xff" * 16, 4096, 5, 2, 65),
    (b"the least allowed", bytes(range(16)), 19 * 1024, 1, 1, 16),
    (b"longer salt and output", bytes(range(64)), 32 * 1024, 2, 16, 64),
    (b"long output", bytes(range(16)), 256, 2, 4, 200),
]

print(json.dumps([
    {
        "passphrase": p.hex(), "salt": s.hex(), "memory_kib": m, "passes": t,
        "lanes": l, "tag": hash_secret_raw(p, s, t, m, l, n, Type.ID).hex(),
    }
    for p, s, m, t, l, n in CASES
], indent=1))
