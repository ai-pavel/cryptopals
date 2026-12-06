"""Challenge 42 — Bleichenbacher's e=3 RSA Attack.

A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
take an ordinary cube root: no private key is involved.
"""
from bigmath import from_bytes, hexnum, icbrt, rsa_keygen, to_bytes
from hashes import sha1
from lib import Rng

MESSAGE = b"hi mom"
ASN1_SHA1 = bytes.fromhex("3021300906052b0e03021a05000414")
SIZE = 128  # bytes in a 1024-bit modulus


def sloppy_verify(n: int, message: bytes, signature: int) -> bool:
    block = to_bytes(pow(signature, 3, n)).rjust(SIZE, b"\x00")
    if block[:2] != b"\x00\x01":
        return False
    i = 2
    while i < SIZE and block[i] == 0xFF:
        i += 1
    if i == 2 or block[i:i + 1] != b"\x00":
        return False
    rest = block[i + 1:]
    return rest[:len(ASN1_SHA1) + 20] == ASN1_SHA1 + sha1(message)   # the bug: ignores what follows


def strict_verify(n: int, message: bytes, signature: int) -> bool:
    block = to_bytes(pow(signature, 3, n)).rjust(SIZE, b"\x00")
    tail = b"\x00" + ASN1_SHA1 + sha1(message)
    return block == b"\x00\x01" + b"\xff" * (SIZE - 2 - len(tail)) + tail


def solve():
    key = rsa_keygen(Rng(42), bits=512)
    n = key["n"]

    prefix = b"\x00\x01\xff\x00" + ASN1_SHA1 + sha1(MESSAGE)
    target = from_bytes(prefix + b"\x00" * (SIZE - len(prefix)))
    forged = icbrt(target) + 1          # the next integer up: its cube keeps the prefix intact
    cubed = to_bytes(forged ** 3).rjust(SIZE, b"\x00")

    real = pow(from_bytes(b"\x00\x01" + b"\xff" * (SIZE - 38) + b"\x00" + ASN1_SHA1 + sha1(MESSAGE)), key["d"], n)
    accepted = sloppy_verify(n, MESSAGE, forged)
    return str(accepted).lower(), {
        "message": MESSAGE.decode(),
        "digest": sha1(MESSAGE).hex(),
        "prefix": prefix.hex(),
        "forged": hexnum(forged),
        "cubed": cubed.hex(),
        "garbage_len": SIZE - len(prefix),
        "wraps_modulus": forged ** 3 >= n,
        "sloppy_accepts_forged": accepted,
        "strict_accepts_forged": strict_verify(n, MESSAGE, forged),
        "strict_accepts_real": strict_verify(n, MESSAGE, real),
    }
