"""Challenge 39 — Implement RSA.

Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
decryption are a single modular exponentiation each.
"""
from bigmath import from_bytes, hexnum, invmod, rsa_keygen, to_bytes
from lib import Rng

MESSAGE = b"RSA is just modular exponentiation"


def egcd_steps(a: int, b: int) -> list[dict]:
    """The rows of extended Euclid, for the visualization."""
    rows, x0, x1 = [], 1, 0
    while b:
        q = a // b
        rows.append({"a": a, "b": b, "q": q, "x": x0})
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
    rows.append({"a": a, "b": 0, "q": 0, "x": x0})
    return rows


def solve():
    # A toy key from a prime table, small enough to follow by hand.
    p, q, e = 71, 89, 3
    n, et = p * q, (p - 1) * (q - 1)
    d = invmod(e, et)
    small = {"p": p, "q": q, "n": n, "et": et, "e": e, "d": d, "m": 42,
             "c": pow(42, e, n), "back": pow(pow(42, e, n), d, n)}

    # A real-sized key: two 256-bit primes.
    key = rsa_keygen(Rng(39))
    m = from_bytes(MESSAGE)
    c = pow(m, key["e"], key["n"])
    back = to_bytes(pow(c, key["d"], key["n"]))

    return back.decode(), {
        "invmod_check": {"a": 17, "m": 3120, "result": invmod(17, 3120), "expected": 2753},
        "egcd": egcd_steps(17, 3120),
        "small": small,
        "big": {"p": hexnum(key["p"]), "q": hexnum(key["q"]), "n": hexnum(key["n"]), "e": 3,
                "d": hexnum(key["d"]), "m": hexnum(m), "c": hexnum(c)},
        "decrypted": back.decode(),
    }
