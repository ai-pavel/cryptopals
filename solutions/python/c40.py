"""Challenge 40 — Implement an E=3 RSA Broadcast attack.

The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
"""
from bigmath import from_bytes, hexnum, icbrt, invmod, rsa_keygen, to_bytes
from lib import Rng

MESSAGE = b"The same secret sent to three friends"


def solve():
    rng = Rng(40)
    m = from_bytes(MESSAGE)
    keys = [rsa_keygen(rng) for _ in range(3)]
    captured = [{"n": k["n"], "c": pow(m, 3, k["n"])} for k in keys]   # all the attacker sees

    # CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
    big_n = captured[0]["n"] * captured[1]["n"] * captured[2]["n"]
    terms, total = [], 0
    for item in captured:
        ms = big_n // item["n"]
        term = item["c"] * ms * invmod(ms, item["n"])
        terms.append(hexnum(term % big_n))
        total += term
    cube = total % big_n            # equals m^3 exactly, because m^3 < n0 * n1 * n2
    root = icbrt(cube)

    text = to_bytes(root).decode()
    return text, {
        "captured": [{"n": hexnum(i["n"]), "c": hexnum(i["c"])} for i in captured],
        "terms": terms,
        "cube": hexnum(cube),
        "root": hexnum(root),
        "exact": root ** 3 == cube,
        "message": text,
    }
