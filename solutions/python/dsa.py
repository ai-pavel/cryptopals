"""DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43."""
from bigmath import invmod
from hashes import sha1

P = int(
    "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76"
    "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232"
    "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1", 16)
Q = int("f4f47f05794b256174bba6e9b396a7707e563c5b", 16)
G = int(
    "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389"
    "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88"
    "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291", 16)


def digest(message: bytes) -> int:
    return int.from_bytes(sha1(message), "big")


def sign(x: int, h: int, k: int, g: int = G, strict: bool = True) -> tuple[int, int]:
    """Signs the hash h with private key x and nonce k. strict=False skips the r != 0 check."""
    r = pow(g, k, P) % Q
    s = invmod(k, Q) * (h + x * r) % Q
    if strict and (r == 0 or s == 0):
        raise ValueError("unusable nonce")
    return r, s


def verify(y: int, h: int, r: int, s: int, g: int = G, strict: bool = True) -> bool:
    """strict=False models an implementation that forgets to check 0 < r < q."""
    if strict and not (0 < r < Q and 0 < s < Q):
        return False
    w = invmod(s, Q)
    v = pow(g, h * w % Q, P) * pow(y, r * w % Q, P) % P % Q
    return v == r


def key_from_nonce(h: int, r: int, s: int, k: int) -> int:
    """x = (s*k - h) / r mod q: knowing one nonce gives away the private key."""
    return (s * k - h) * invmod(r, Q) % Q


def fingerprint(x: int) -> str:
    """SHA-1 of the key written as lowercase hex text, as the challenge defines it."""
    return sha1(format(x, "x").encode()).hex()
