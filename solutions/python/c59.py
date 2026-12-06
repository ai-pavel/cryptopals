"""Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.

The point addition formulas never use the curve's b. If Alice does not check that the point she
receives is on her curve, we can send points from other curves (same a, different b) that have
small-order subgroups, learn her secret modulo each small order, and combine the residues.
"""
from bigmath import hexnum, hmac_sha256, rand_below
from ec import B, G, N, add, mul, on_curve, random_point
from lib import Rng
from subgroup import crt, small_factors

MESSAGE = b"crazy flamboyant for the rap enjoyment"
# Curves that differ from ours only in b, with the number of points on each (given in the statement).
WEAK_CURVES = (
    (210, 233970423115425145550826547352470124412),
    (504, 233970423115425145544350131142039591210),
    (727, 233970423115425145545378039958152057148),
)


def mac(point, message: bytes) -> bytes:
    key = b"O" if point is None else f"{point[0]},{point[1]}".encode()
    return hmac_sha256(key, message)


def solve():
    rng = Rng(59)

    # A normal handshake works: both sides derive the same point.
    a_secret, b_secret = 1 + rand_below(rng, N - 1), 1 + rand_below(rng, N - 1)
    handshake_ok = mul(a_secret, mul(b_secret, G)) == mul(b_secret, mul(a_secret, G))

    # Alice answers any point with a MAC keyed by secret * point; she never validates the point.
    secret = 1 + rand_below(rng, N - 1)
    queries = [0]

    def alice(point) -> bytes:
        queries[0] += 1
        return mac(mul(secret, point), MESSAGE)

    residues, moduli, steps, product = [], [], [], 1
    for b, order in WEAK_CURVES:
        for r in small_factors(order):
            if r == 2 or r in moduli or product > N:
                continue
            h = None
            while h is None:                       # a point of order r on the weak curve
                h = mul(order // r, random_point(rng, b))
            tag = alice(h)
            k, residue = None, 0
            while mac(k, MESSAGE) != tag:          # k runs through 0*h, 1*h, 2*h, ...
                k = add(k, h)
                residue += 1
            residues.append(residue)
            moduli.append(r)
            product *= r
            steps.append({"b": b, "r": r, "x": hexnum(h[0]), "on_real_curve": on_curve(h),
                          "on_weak_curve": on_curve(h, b), "residue": residue})

    x, modulus = crt(residues, moduli)
    return hexnum(x), {
        "base_order_is_n": mul(N, G) is None,
        "handshake_ok": handshake_ok,
        "real_b": B,
        "steps": steps,
        "queries": queries[0],
        "modulus_bits": modulus.bit_length(),
        "n_bits": N.bit_length(),
        "secret": hexnum(x),
        "correct": x == secret,
    }
