"""Challenge 33 — Implement Diffie-Hellman.

Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
value to your own secret gives the same number on both sides.
"""
from bigmath import NIST_G, NIST_P, hexnum, rand_below, to_bytes
from hashes import sha1
from lib import Rng


def exchange(rng: Rng, p: int, g: int) -> dict:
    a, b = rand_below(rng, p), rand_below(rng, p)
    big_a, big_b = pow(g, a, p), pow(g, b, p)
    return {"p": p, "g": g, "a": a, "b": b, "A": big_a, "B": big_b,
            "s_alice": pow(big_b, a, p), "s_bob": pow(big_a, b, p)}


def solve():
    rng = Rng(33)
    small = exchange(rng, 37, 5)
    big = exchange(rng, NIST_P, NIST_G)
    key = sha1(to_bytes(big["s_alice"]))[:16]   # 128 bits of key material from the shared secret
    return key.hex(), {
        "small": small,
        "big": {k: hexnum(v) for k, v in big.items()},
        "match": small["s_alice"] == small["s_bob"] and big["s_alice"] == big["s_bob"],
        "key": key.hex(),
    }
