"""Challenge 45 — DSA parameter tampering.

If an attacker may choose the generator g, signatures stop meaning anything:
g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
"""
from bigmath import hexnum, invmod, rand_below
from dsa import P, Q, digest, sign, verify
from lib import Rng

MESSAGES = [b"Hello, world", b"Goodbye, world"]


def solve():
    rng = Rng(45)
    x = 1 + rand_below(rng, Q - 1)
    k = 1 + rand_below(rng, Q - 1)

    # g = 0: the public key and every r collapse to 0.
    g0 = 0
    y0 = pow(g0, x, P)
    r0, s0 = sign(x, digest(MESSAGES[0]), k, g=g0, strict=False)
    zero = {"y": hexnum(y0), "r": hexnum(r0), "s": hexnum(s0),
            "accepts": [verify(y0, digest(m), r0, s0, g=g0, strict=False) for m in MESSAGES],
            "strict_accepts": [verify(y0, digest(m), r0, s0, g=g0) for m in MESSAGES]}

    # g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
    g1 = P + 1
    y1 = pow(g1, x, P)
    z = 1 + rand_below(rng, Q - 1)
    r1 = pow(y1, z, P) % Q
    s1 = r1 * invmod(z, Q) % Q
    one = {"y": hexnum(y1), "z": hexnum(z), "r": hexnum(r1), "s": hexnum(s1),
           "accepts": [verify(y1, digest(m), r1, s1, g=g1) for m in MESSAGES]}

    forged = sum(zero["accepts"]) + sum(one["accepts"])
    return f"{forged}/4", {"messages": [m.decode() for m in MESSAGES], "g_zero": zero, "g_p_plus_1": one}
