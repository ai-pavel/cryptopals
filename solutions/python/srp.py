"""Secure Remote Password (SRP), shared by challenges 36 and 37.

Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
hex digest as a number.
"""
from bigmath import NIST_G, NIST_P, from_bytes, hmac_sha256, rand_below, sha256
from lib import Rng

N, G, K = NIST_P, NIST_G, 3


def hash_int(*parts: bytes) -> int:
    return from_bytes(sha256(b"".join(parts)))


def dec(n: int) -> bytes:
    return str(n).encode()


class Server:
    """Stores a salt and a verifier v = g^x, never the password."""

    def __init__(self, rng: Rng, password: bytes):
        self.rng = rng
        self.salt = rng.bytes(16)
        x = hash_int(self.salt, password)
        self.v = pow(G, x, N)

    def hello(self, big_a: int) -> tuple[bytes, int]:
        """Receives A, answers with the salt and B = k*v + g^b."""
        self.big_a = big_a
        self.b = rand_below(self.rng, N)
        self.big_b = (K * self.v + pow(G, self.b, N)) % N
        return self.salt, self.big_b

    def check(self, proof: bytes) -> bool:
        u = hash_int(dec(self.big_a), dec(self.big_b))
        s = pow(self.big_a * pow(self.v, u, N), self.b, N)
        self.s = s
        return hmac_sha256(sha256(dec(s)), self.salt) == proof


def client_proof(salt: bytes, password: bytes, a: int, big_a: int, big_b: int) -> tuple[bytes, int]:
    """The honest client's side: returns the HMAC it sends and the secret S it computed."""
    u = hash_int(dec(big_a), dec(big_b))
    x = hash_int(salt, password)
    s = pow(big_b - K * pow(G, x, N), a + u * x, N)
    return hmac_sha256(sha256(dec(s)), salt), s
