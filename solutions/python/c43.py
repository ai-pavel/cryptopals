"""Challenge 43 — DSA key recovery from nonce.

The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
k until g^k mod p mod q equals r, then solve the signing equation for the private key.
"""
from bigmath import hexnum, rand_below
from dsa import G, P, Q, digest, fingerprint, key_from_nonce, sign, verify
from lib import Rng

MESSAGE = (b"For those that envy a MC it can be hazardous to your health\n"
           b"So be friendly, a matter of life and death, just like a etch-a-sketch\n")
Y = int(
    "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc"
    "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb"
    "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17", 16)
R = 548099063082341131477253921760299949438196259240
S = 857042759984254168557880549501802188789837994940
EXPECTED_FINGERPRINT = "0954edd5e0afe5542a4adf012611a91912a3ec16"


def solve():
    # Our own DSA works: sign and verify with a fresh key.
    rng = Rng(43)
    x_own = 1 + rand_below(rng, Q - 1)
    k_own = 1 + rand_below(rng, Q - 1)
    h_own = digest(b"hello, DSA")
    r_own, s_own = sign(x_own, h_own, k_own)
    own = {"r": hexnum(r_own), "s": hexnum(s_own),
           "valid": verify(pow(G, x_own, P), h_own, r_own, s_own),
           "tampered_valid": verify(pow(G, x_own, P), h_own + 1, r_own, s_own),
           "key_from_known_nonce": key_from_nonce(h_own, r_own, s_own, k_own) == x_own}

    # The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
    h = digest(MESSAGE)
    found, gk = -1, 1
    for k in range(1, 1 << 16):
        gk = gk * G % P
        if gk % Q == R:
            found = k
            break
    x = key_from_nonce(h, R, S, found)

    return fingerprint(x), {
        "digest": hexnum(h),
        "own": own,
        "k": found,
        "x": hexnum(x),
        "public_key_matches": pow(G, x, P) == Y,
        "resigned_matches": sign(x, h, found) == (R, S),
        "fingerprint": fingerprint(x),
        "fingerprint_ok": fingerprint(x) == EXPECTED_FINGERPRINT,
    }
