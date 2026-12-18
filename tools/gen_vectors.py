#!/usr/bin/env python3
"""Independent reference implementation of blake3-cipher format v1 and generator for
tests/vectors.json. Uses the official `blake3` package, shares no code with the Rust crate.

Usage: gen_vectors.py          rewrite tests/vectors.json
       gen_vectors.py --check  fail if tests/vectors.json differs
"""
import json
import sys
from pathlib import Path

import blake3

VERSION = 1
ENC_CONTEXT = "blake3-cipher 2026-12-17 format v1 encryption key"
MAC_CONTEXT = "blake3-cipher 2026-12-17 format v1 authentication key"
LENGTHS = [0, 1, 31, 32, 33, 63, 64, 65, 1023, 1024, 1025, 65535, 65536, 65537, 196615]
# One AAD length per entry of LENGTHS. The MAC input starts with 41 bytes (version, nonce,
# AAD length), so 23 and 983 end the AAD exactly on a BLAKE3 block and chunk boundary.
AAD_LENGTHS = [0, 1, 22, 23, 24, 63, 64, 65, 982, 983, 984, 1024, 1025, 0, 23]
INLINE_MAX = 1024
OUTPUT = Path(__file__).resolve().parent.parent / "tests" / "vectors.json"


def encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    enc_key = blake3.blake3(key, derive_key_context=ENC_CONTEXT).digest()
    mac_key = blake3.blake3(key, derive_key_context=MAC_CONTEXT).digest()
    stream = blake3.blake3(nonce, key=enc_key).digest(length=len(plaintext))
    n = len(plaintext)
    ciphertext = (int.from_bytes(plaintext, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")
    header = bytes([VERSION]) + nonce
    tag = blake3.blake3(
        header + len(aad).to_bytes(8, "big") + aad + ciphertext, key=mac_key
    ).digest()
    return header + ciphertext + tag


def seed(label: str, length: int) -> bytes:
    return blake3.blake3(label.encode()).digest(length=length)


def vector(index: int, length: int) -> dict:
    key = seed(f"blake3-cipher test key {index}", 32)
    nonce = seed(f"blake3-cipher test nonce {index}", 32)
    aad = seed(f"blake3-cipher test aad {index}", AAD_LENGTHS[index])
    plaintext = bytes(i % 251 for i in range(length))
    message = encrypt(key, nonce, aad, plaintext)
    entry = {
        "key": key.hex(),
        "nonce": nonce.hex(),
        "aad": aad.hex(),
        "plaintext_len": length,
        "message_blake3": blake3.blake3(message).hexdigest(),
    }
    if length <= INLINE_MAX:
        entry["message"] = message.hex()
    return entry


def build() -> str:
    data = {
        "format_version": VERSION,
        "plaintext": "byte i of the plaintext is i mod 251",
        "vectors": [vector(i, n) for i, n in enumerate(LENGTHS)],
    }
    return json.dumps(data, indent=2) + "\n"


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        if OUTPUT.read_text() != text:
            sys.exit("tests/vectors.json is out of date, run tools/gen_vectors.py")
    else:
        OUTPUT.write_text(text)
