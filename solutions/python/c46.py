"""Challenge 46 — RSA parity oracle.

The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
"""
import base64

from bigmath import from_bytes, rsa_decrypt, rsa_keygen, to_bytes
from lib import Rng

SECRET = base64.b64decode(
    "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==")
KEEP_EVERY = 8   # the trace keeps every 8th of the 1024 steps


def solve():
    key = rsa_keygen(Rng(46), bits=512)
    n, e = key["n"], key["e"]

    def is_even(c: int) -> bool:
        return rsa_decrypt(key, c) % 2 == 0

    c = pow(from_bytes(SECRET), e, n)
    double = pow(2, e, n)

    # The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
    lo, hi, bits = 0, 1, n.bit_length()
    steps = []
    for i in range(1, bits + 1):
        c = c * double % n
        even = is_even(c)
        lo, hi = 2 * lo, 2 * hi
        if even:
            hi -= 1      # no wrap: the plaintext is in the lower half
        else:
            lo += 1      # wrapped past n: the upper half
        if i % KEEP_EVERY == 0 or i == bits:
            upper = n * hi >> i
            steps.append({"i": i, "even": even, "upper": to_bytes(upper).hex()})

    recovered = to_bytes(n * hi >> bits)
    return recovered.decode(), {
        "bits": bits,
        "queries": bits,
        "keep_every": KEEP_EVERY,
        "steps": steps,
        "recovered": recovered.decode(),
        "correct": recovered == SECRET,
    }
