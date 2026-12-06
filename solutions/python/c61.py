"""Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).

A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
anyone can construct a different public key under which someone else's signature verifies:
in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
"""
from bigmath import from_bytes, hexnum, invmod, is_probable_prime, rand_below, rsa_keygen, sha256, to_bytes
from ec import G, N, add, mul
from hashes import sha1
from lib import Rng
from subgroup import crt

MESSAGE = b"I, Alice, wrote this"
ASN1_SHA1 = bytes.fromhex("3021300906052b0e03021a05000414")
SMALL_PRIMES = [n for n in range(3, 2000, 2) if all(n % d for d in range(3, 45, 2) if d < n)]
PRIME_BITS = 260


def digest(message: bytes) -> int:
    return from_bytes(sha256(message)) % N


def ecdsa_sign(message: bytes, d: int, k: int) -> tuple[int, int]:
    r = mul(k, G)[0] % N
    return r, (digest(message) + d * r) * invmod(k, N) % N


def ecdsa_verify(message: bytes, sig: tuple[int, int], public, base=G) -> bool:
    r, s = sig
    w = invmod(s, N)
    point = add(mul(digest(message) * w % N, base), mul(r * w % N, public))
    return point is not None and point[0] % N == r


def pad(message: bytes, size: int) -> int:
    """PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest."""
    tail = b"\x00" + ASN1_SHA1 + sha1(message)
    return from_bytes(b"\x00\x01" + b"\xff" * (size - 2 - len(tail)) + tail)


def smooth_prime(rng: Rng, banned: set, roots: tuple) -> tuple[int, list[int], int]:
    """A prime p = 2 * (product of distinct small primes) + 1 for which every number in `roots` is a
    primitive root. Returns (p, the small primes, candidates tried)."""
    tries = 0
    while True:
        tries += 1
        chosen, product = [], 2
        while product.bit_length() < PRIME_BITS:
            f = SMALL_PRIMES[rng.randint(0, len(SMALL_PRIMES) - 1)]
            if f not in chosen and f not in banned:
                chosen.append(f)
                product *= f
        p = product + 1
        if not is_probable_prime(p):
            continue
        if all(pow(g, (p - 1) // f, p) != 1 for g in roots for f in [2] + chosen):
            return p, sorted(chosen), tries


def dlog_smooth(g: int, y: int, p: int, factors: list[int]) -> int:
    """Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time."""
    residues = []
    for f in factors:
        gf, yf = pow(g, (p - 1) // f, p), pow(y, (p - 1) // f, p)   # both now live in the subgroup of order f
        e, cur = 0, 1
        while cur != yf:
            cur = cur * gf % p
            e += 1
        residues.append(e)
    return crt(residues, factors)[0]


def solve():
    rng = Rng(61)

    # --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
    d = 1 + rand_below(rng, N - 1)
    q_alice = mul(d, G)
    sig = ecdsa_sign(MESSAGE, d, 1 + rand_below(rng, N - 1))
    r, s = sig
    d_eve = 1 + rand_below(rng, N - 1)
    u1, u2 = digest(MESSAGE) * invmod(s, N) % N, r * invmod(s, N) % N
    big_r = add(mul(u1, G), mul(u2, q_alice))               # the point the verifier reconstructs
    g_eve = mul(invmod((u1 + u2 * d_eve) % N, N), big_r)
    q_eve = mul(d_eve, g_eve)
    ecdsa = {
        "r": hexnum(r), "s": hexnum(s),
        "alice_key": [hexnum(q_alice[0]), hexnum(q_alice[1])],
        "eve_base": [hexnum(g_eve[0]), hexnum(g_eve[1])],
        "eve_key": [hexnum(q_eve[0]), hexnum(q_eve[1])],
        "alice_verifies": ecdsa_verify(MESSAGE, sig, q_alice),
        "eve_verifies": ecdsa_verify(MESSAGE, sig, q_eve, base=g_eve),
        "eve_base_has_order_n": mul(N, g_eve) is None,
        "keys_differ": q_eve != q_alice,
    }

    # --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
    key = rsa_keygen(rng)
    size = (key["n"].bit_length() + 7) // 8
    padded = pad(MESSAGE, size)
    signature = pow(padded, key["d"], key["n"])
    p, p_factors, p_tries = smooth_prime(rng, set(), (signature, padded))
    q, q_factors, q_tries = smooth_prime(rng, set(p_factors), (signature, padded))
    ep = dlog_smooth(signature, padded, p, [2] + p_factors)
    eq = dlog_smooth(signature, padded, q, [2] + q_factors)
    e_eve = crt([ep, eq % ((q - 1) // 2)], [p - 1, (q - 1) // 2])[0]   # p-1 and q-1 share only the factor 2
    n_eve = p * q
    rsa = {
        "alice_n": hexnum(key["n"]),
        "signature": hexnum(signature),
        "alice_verifies": pow(signature, key["e"], key["n"]) == padded,
        "p": hexnum(p), "q": hexnum(q),
        "p_factors": p_factors, "q_factors": q_factors,
        "candidates_tried": p_tries + q_tries,
        "eve_e": hexnum(e_eve), "eve_n": hexnum(n_eve),
        "eve_n_larger": n_eve > key["n"],
        "eve_verifies": pow(signature, e_eve, n_eve) == padded,
        "eve_has_private_key": pow(pow(padded, e_eve, n_eve), invmod(e_eve, (p - 1) * (q - 1)), n_eve) == padded,
    }

    forged = int(ecdsa["eve_verifies"]) + int(rsa["eve_verifies"])
    return f"{forged}/2", {"message": MESSAGE.decode(), "ecdsa": ecdsa, "rsa": rsa}
