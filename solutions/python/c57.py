"""Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.

The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
"public key" of small order r, his answer depends only on his secret modulo r, which we can find
by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
"""
from bigmath import hexnum
from lib import Rng
from subgroup import Bob, confine, small_factors

P = 7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771
G = 4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143
Q = 236234353446506858198510045061214171961


def solve():
    rng = Rng(57)
    bob = Bob(rng, P, G, Q)
    factors = small_factors((P - 1) // Q)
    x, modulus, steps = confine(rng, bob, P, factors, enough=Q)
    return hexnum(x), {
        "q_bits": Q.bit_length(),
        "factors": factors,
        "steps": steps,
        "modulus_bits": modulus.bit_length(),
        "queries": bob.queries,
        "mac_checks": sum(s["tries"] for s in steps),
        "secret": hexnum(x),
        "correct": x == bob.secret,
    }
