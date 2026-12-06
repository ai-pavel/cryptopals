"""Challenge 27 — Recover the key from CBC with IV=Key.

If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
"""
from aes import cbc_decrypt, cbc_encrypt
from lib import Rng, blocks, pkcs7_pad

KEY = Rng(27).bytes(16)
MESSAGE = b"comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon"


class NotAscii(Exception):
    """The receiver's error; it carries the decrypted bytes, as real systems often do."""


def receive(ct: bytes) -> None:
    plain = cbc_decrypt(KEY, KEY, ct)   # the bug: the key doubles as the IV
    if any(b > 127 for b in plain):
        raise NotAscii(plain)


def solve():
    ct = cbc_encrypt(KEY, KEY, pkcs7_pad(MESSAGE))
    c = blocks(ct)
    forged = c[0] + bytes(16) + c[0] + b"".join(c[3:])

    leaked = b""
    try:
        receive(forged)
    except NotAscii as e:
        leaked = e.args[0]
    p = blocks(leaked)
    key = bytes(a ^ b for a, b in zip(p[0], p[2]))

    return key.hex(), {
        "cipher": [b.hex() for b in c],
        "forged": [b.hex() for b in blocks(forged)],
        "error_plain": [b.hex() for b in p],
        "key": key.hex(),
        "correct": key == KEY,
        "decrypted_with_key": cbc_decrypt(key, key, ct)[:len(MESSAGE)].decode("latin-1"),
    }
