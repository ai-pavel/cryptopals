"""Challenge 47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case).

The server reveals whether a decrypted block starts with 00 02. Multiplying the ciphertext by
chosen numbers and watching that one bit narrows the plaintext down to a single value.
"""
from bb98 import run


def solve():
    return run(4743, 128, b"kick it, CC")
