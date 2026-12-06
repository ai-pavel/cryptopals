"""Challenge 16 — CBC bitflipping attacks.

In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
(and scrambles plaintext block i-1, which we do not care about).
"""
from aes import cbc_decrypt, cbc_encrypt
from lib import Rng, blocks, pkcs7_pad, pkcs7_unpad

PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"
_rng = Rng(16)
KEY, IV = _rng.bytes(16), _rng.bytes(16)


def encrypt(userdata: str) -> bytes:
    quoted = userdata.replace(";", "%3B").replace("=", "%3D")
    return cbc_encrypt(KEY, IV, pkcs7_pad(PREFIX + quoted.encode() + SUFFIX))


def decrypt(ct: bytes) -> bytes:
    return pkcs7_unpad(cbc_decrypt(KEY, IV, ct))


def is_admin(ct: bytes) -> bool:
    return b";admin=true;" in decrypt(ct)


def solve():
    # ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
    userdata = ":admin<true:"
    ct = bytearray(encrypt(userdata))
    original = bytes(ct)
    before = decrypt(original)

    # The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
    target_block = len(PREFIX) // 16
    steps = []
    for offset in (0, 6, 11):
        pos = (target_block - 1) * 16 + offset
        old = ct[pos]
        ct[pos] ^= 1
        now = decrypt(bytes(ct))
        steps.append({"block": target_block - 1, "offset": offset,
                      "ct_before": old, "ct_after": ct[pos],
                      "pt_before": before[target_block * 16 + offset],
                      "pt_after": now[target_block * 16 + offset],
                      "cipher": [b.hex() for b in blocks(bytes(ct))],
                      "plain": [b.hex() for b in blocks(now)]})

    admin = is_admin(bytes(ct))
    return str(admin).lower(), {
        "userdata": userdata,
        "target_block": target_block,
        "cipher": [b.hex() for b in blocks(original)],
        "plain": [b.hex() for b in blocks(before)],
        "admin_before": is_admin(original),
        "steps": steps,
        "admin_after": admin,
    }
