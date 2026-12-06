"""A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.

Nothing goes over a network: the parties are objects and the attacker sits between their calls.
"""
from aes import cbc_decrypt, cbc_encrypt
from bigmath import rand_below, to_bytes
from hashes import sha1
from lib import Rng, pkcs7_pad, pkcs7_unpad


def session_key(s: int) -> bytes:
    return sha1(to_bytes(s))[:16]


def seal(rng: Rng, s: int, message: bytes) -> bytes:
    """AES-CBC under the key derived from s, with a fresh IV appended."""
    iv = rng.bytes(16)
    return cbc_encrypt(session_key(s), iv, pkcs7_pad(message)) + iv


def open_sealed(s: int, packet: bytes) -> bytes:
    """Decrypts a packet; raises ValueError if the key is wrong (the padding will be invalid)."""
    return pkcs7_unpad(cbc_decrypt(session_key(s), packet[-16:], packet[:-16]))


class Party:
    def __init__(self, rng: Rng):
        self.rng = rng

    def keygen(self, p: int, g: int) -> int:
        self.p = p
        self.secret = rand_below(self.rng, p)
        return pow(g, self.secret, p)

    def finish(self, other_public: int) -> None:
        self.s = pow(other_public, self.secret, self.p)
