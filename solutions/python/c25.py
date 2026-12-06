"""Challenge 25 — Break "random access read/write" AES CTR.

An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
ciphertext makes it return the keystream itself.
"""
import base64

from aes import ctr, ecb_decrypt
from lib import Rng, pkcs7_unpad

KEY = Rng(25).bytes(16)
NONCE = 0


def edit(ct: bytes, offset: int, new_text: bytes) -> bytes:
    """The exposed API: replace plaintext bytes at offset and return the new ciphertext."""
    plain = bytearray(ctr(KEY, NONCE, ct))
    plain[offset:offset + len(new_text)] = new_text
    return ctr(KEY, NONCE, bytes(plain))


def solve():
    with open("data/25.txt") as f:
        secret = pkcs7_unpad(ecb_decrypt(b"YELLOW SUBMARINE", base64.b64decode(f.read())))
    ct = ctr(KEY, NONCE, secret)

    keystream = edit(ct, 0, bytes(len(ct)))             # zeros XOR keystream = keystream
    recovered = bytes(a ^ b for a, b in zip(ct, keystream))

    text = recovered.decode()
    return text.split("\n")[0], {
        "length": len(ct),
        "ciphertext_head": ct[:32].hex(),
        "keystream_head": keystream[:32].hex(),
        "plaintext_head": recovered[:32].hex(),
        "edits": 1,
        "plaintext": text,
        "correct": recovered == secret,
    }
