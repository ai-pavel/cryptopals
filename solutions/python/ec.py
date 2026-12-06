"""Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.

A point is a pair (x, y); the point at infinity (the group identity) is None.
"""
from bigmath import invmod, rand_below
from lib import Rng

P = 233970423115425145524320034830162017933
A = -95051
B = 11279326
G = (182, 85518893674295321206118380980485522083)
N = 29246302889428143187362802287225875743     # the prime order of G
ORDER = 233970423115425145498902418297807005944  # points on the whole curve: 8 * N


def add(p1, p2, a: int = A, p: int = P):
    """Point addition. Note that the curve's b never appears: the formulas work on any curve with this a."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1 + a) * invmod(2 * y1 % p, p) % p
    else:
        m = (y2 - y1) * invmod((x2 - x1) % p, p) % p
    x3 = (m * m - x1 - x2) % p
    return x3, (m * (x1 - x3) - y1) % p


def mul(k: int, point, a: int = A, p: int = P):
    """Scalar multiplication by double-and-add."""
    result = None
    while k > 0:
        if k & 1:
            result = add(result, point, a, p)
        point = add(point, point, a, p)
        k >>= 1
    return result


def on_curve(point, b: int = B, a: int = A, p: int = P) -> bool:
    if point is None:
        return True
    x, y = point
    return (y * y - x * x * x - a * x - b) % p == 0


def sqrt_mod(n: int, p: int):
    """A square root of n modulo the prime p by Tonelli–Shanks, or None if n is not a square."""
    n %= p
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:   # the smallest non-residue
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


def random_point(rng: Rng, b: int, a: int = A, p: int = P):
    """A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a square."""
    while True:
        x = rand_below(rng, p)
        y = sqrt_mod(x * x * x + a * x + b, p)
        if y:
            return x, y
