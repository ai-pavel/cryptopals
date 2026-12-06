"""Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA."""
import hashlib
import hmac

from lib import Rng

# The 1536-bit MODP group from RFC 3526, as given in challenge 33.
NIST_P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff", 16)
NIST_G = 2
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def to_bytes(n: int) -> bytes:
    """Minimal big-endian bytes; zero is the empty string."""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def from_bytes(data: bytes) -> int:
    return int.from_bytes(data, "big")


def hexnum(n: int) -> str:
    """Numbers travel through the trace as lowercase hex strings without a prefix."""
    return format(n, "x")


def rand_below(rng: Rng, n: int) -> int:
    """A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n."""
    return from_bytes(rng.bytes((n.bit_length() + 7) // 8)) % n


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def invmod(a: int, m: int) -> int:
    """The multiplicative inverse of a modulo m; raises if it does not exist."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("no inverse")
    return x % m


def is_probable_prime(n: int) -> bool:
    """Miller–Rabin with twelve fixed bases, so every language agrees on the answer."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in SMALL_PRIMES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(rng: Rng, bits: int = 256) -> int:
    """A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1."""
    n = from_bytes(rng.bytes(bits // 8)) | (1 << (bits - 1)) | 1
    while n % 3 != 2 or not is_probable_prime(n):
        n += 2
    return n


def rsa_keygen(rng: Rng, bits: int = 256) -> dict:
    """RSA key with e = 3 from two `bits`-bit primes."""
    p, q = gen_prime(rng, bits), gen_prime(rng, bits)
    n, et = p * q, (p - 1) * (q - 1)
    return {"p": p, "q": q, "n": n, "e": 3, "d": invmod(3, et)}


def icbrt(n: int) -> int:
    """Integer cube root (floor) by binary search."""
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def rsa_decrypt(key: dict, c: int) -> int:
    """c^d mod n computed through the two prime factors (CRT), about four times faster."""
    p, q = key["p"], key["q"]
    mp = pow(c % p, key["d"] % (p - 1), p)
    mq = pow(c % q, key["d"] % (q - 1), q)
    return (mq + q * ((mp - mq) * invmod(q, p) % p)) % key["n"]


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)
