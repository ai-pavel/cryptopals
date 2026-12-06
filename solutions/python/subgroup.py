"""Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.

Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
"""
from bigmath import hmac_sha256, invmod, rand_below, to_bytes
from lib import Rng

MESSAGE = b"crazy flamboyant for the rap enjoyment"


def small_factors(n: int, limit: int = 1 << 16) -> list[int]:
    """Primes below `limit` that divide n exactly once (repeated factors are skipped)."""
    out, d = [], 2
    while d < limit:
        if n % d == 0:
            count = 0
            while n % d == 0:
                n //= d
                count += 1
            if count == 1:
                out.append(d)
        d += 1
    return out


def crt(residues: list[int], moduli: list[int]) -> tuple[int, int]:
    """Combines x = r_i (mod m_i) for pairwise coprime moduli into x mod (product of m_i)."""
    x, m = 0, 1
    for r, mod in zip(residues, moduli):
        x += m * ((r - x) * invmod(m, mod) % mod)   # shift x by a multiple of m to fix it mod `mod`
        m *= mod
    return x % m, m


def mac(key: int, message: bytes) -> bytes:
    return hmac_sha256(to_bytes(key), message)


class Bob:
    """Completes a key agreement with whatever public key he is given — he never checks its order."""

    def __init__(self, rng: Rng, p: int, g: int, q: int):
        self.p = p
        self.secret = rand_below(rng, q)
        self.public = pow(g, self.secret, p)
        self.queries = 0

    def respond(self, h: int) -> tuple[bytes, bytes]:
        self.queries += 1
        return MESSAGE, mac(pow(h, self.secret, self.p), MESSAGE)


def confine(rng: Rng, bob: Bob, p: int, factors: list[int], enough: int) -> tuple[int, int, list[dict]]:
    """Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.

    Returns (secret mod product, product, trace). If the factors run out first, the product is smaller.
    """
    residues, moduli, steps, product = [], [], [], 1
    for r in factors:
        if product > enough:
            break
        h = 1
        while h == 1:                                   # an element of order r
            h = pow(1 + rand_below(rng, p - 1), (p - 1) // r, p)
        message, tag = bob.respond(h)
        k, residue = 1, 0
        while mac(k, message) != tag:                   # only r values are possible for h^x
            k = k * h % p
            residue += 1
        residues.append(residue)
        moduli.append(r)
        product *= r
        steps.append({"r": r, "residue": residue, "tries": residue + 1})
    x, m = crt(residues, moduli)
    return x, m, steps


def isqrt(n: int) -> int:
    """Integer square root (floor) by Newton's method."""
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def kangaroo(p: int, g: int, y: int, a: int, b: int) -> dict:
    """Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.

    A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
    Both jump by 2^(position mod k), so once their paths meet they stay together.
    """
    k = 1
    while ((1 << k) - 1) // k < isqrt(b - a) // 2:      # mean jump of about half the square root
        k += 1
    while True:
        jumps = [pow(g, 1 << i, p) for i in range(k)]
        n = 4 * ((1 << k) - 1) // k                     # the tame kangaroo makes four times the mean jump size in steps
        xt, yt = 0, pow(g, b, p)
        for _ in range(n):
            j = yt % k
            xt += 1 << j
            yt = yt * jumps[j] % p
        xw, yw, wild = 0, y, 0
        while xw < b - a + xt:
            j = yw % k
            xw += 1 << j
            yw = yw * jumps[j] % p
            wild += 1
            if yw == yt:
                return {"index": b + xt - xw, "k": k, "tame_steps": n, "wild_steps": wild}
        k += 1                                          # the wild one jumped past the trap: change the jumps
