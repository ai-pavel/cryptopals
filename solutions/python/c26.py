"""Challenge 26 — CTR bitflipping.

In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
plaintext bit — and, unlike CBC, nothing else is damaged.
"""
from aes import ctr
from lib import Rng

PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"
KEY = Rng(26).bytes(16)
NONCE = 0


def encrypt(userdata: str) -> bytes:
    quoted = userdata.replace(";", "%3B").replace("=", "%3D")
    return ctr(KEY, NONCE, PREFIX + quoted.encode() + SUFFIX)


def decrypt(ct: bytes) -> bytes:
    return ctr(KEY, NONCE, ct)


def is_admin(ct: bytes) -> bool:
    return b";admin=true;" in decrypt(ct)


def solve():
    userdata = ":admin<true:"   # one bit away from ";admin=true;" and not quoted
    ct = bytearray(encrypt(userdata))
    original = bytes(ct)

    steps = []
    for offset in (0, 6, 11):
        pos = len(PREFIX) + offset   # our data sits right after the known prefix
        old = ct[pos]
        ct[pos] ^= 1
        steps.append({"pos": pos, "offset": offset, "ct_before": old, "ct_after": ct[pos],
                      "pt_before": decrypt(original)[pos], "pt_after": decrypt(bytes(ct))[pos],
                      "plain": decrypt(bytes(ct)).hex()})

    admin = is_admin(bytes(ct))
    return str(admin).lower(), {
        "userdata": userdata,
        "start": len(PREFIX),
        "cipher": original.hex(),
        "plain": decrypt(original).hex(),
        "admin_before": is_admin(original),
        "steps": steps,
        "cipher_after": bytes(ct).hex(),
        "admin_after": admin,
    }
