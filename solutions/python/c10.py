"""Challenge 10 — Implement CBC mode on top of the single-block AES primitive."""
import base64

from aes import cbc_encrypt, decrypt_block, expand_key
from lib import blocks, pkcs7_unpad

KEY = b"YELLOW SUBMARINE"
IV = bytes(16)


def solve():
    with open("data/10.txt") as f:
        ct = base64.b64decode(f.read())

    rk = expand_key(KEY)
    steps, plain, prev = [], [], IV
    for block in blocks(ct):
        dec = decrypt_block(rk, block)                 # AES^-1 of the ciphertext block
        pt = bytes(a ^ b for a, b in zip(dec, prev))   # XOR with the previous ciphertext block
        steps.append({"ct": block.hex(), "dec": dec.hex(), "prev": prev.hex(), "pt": pt.hex()})
        plain.append(pt)
        prev = block
    padded = b"".join(plain)
    plaintext = pkcs7_unpad(padded).decode()

    return plaintext.split("\n")[0], {
        "key": KEY.decode(),
        "iv": IV.hex(),
        "steps": steps,
        "plaintext": plaintext,
        "roundtrip": cbc_encrypt(KEY, IV, padded) == ct,  # encrypting again gives the file back
    }
