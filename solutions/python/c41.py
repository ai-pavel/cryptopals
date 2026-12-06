"""Challenge 41 — Implement unpadded message recovery oracle.

Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
"""
from bigmath import from_bytes, hexnum, invmod, rand_below, rsa_decrypt, rsa_keygen, to_bytes
from hashes import sha1
from lib import Rng

MESSAGE = b"{ time: 1356304276, social: '555-55-5555' }"


class Server:
    """Decrypts anything once; remembers hashes of what it has already seen."""

    def __init__(self, key: dict):
        self.key, self.seen = key, set()

    def decrypt(self, c: int) -> int:
        tag = sha1(to_bytes(c))
        if tag in self.seen:
            raise ValueError("replay")
        self.seen.add(tag)
        return rsa_decrypt(self.key, c)


def solve():
    rng = Rng(41)
    key = rsa_keygen(rng)
    n, e = key["n"], key["e"]
    server = Server(key)
    c = pow(from_bytes(MESSAGE), e, n)
    server.decrypt(c)   # the legitimate user already sent it

    rejected = False
    try:
        server.decrypt(c)
    except ValueError:
        rejected = True

    s = 2 + rand_below(rng, n - 2)
    c_blinded = pow(s, e, n) * c % n
    p_blinded = server.decrypt(c_blinded)
    recovered = to_bytes(p_blinded * invmod(s, n) % n)

    return recovered.decode(), {
        "n": hexnum(n), "e": e, "c": hexnum(c),
        "replay_rejected": rejected,
        "s": hexnum(s),
        "c_blinded": hexnum(c_blinded),
        "p_blinded": hexnum(p_blinded),
        "recovered": recovered.decode(),
    }
