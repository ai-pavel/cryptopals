"""Challenge 24 — Create the MT19937 stream cipher and break it.

The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
"""
from lib import Rng
from mt import mt_crypt, mt_keystream

KNOWN = b"A" * 14
START = 1_700_000_000  # virtual clock, as in challenge 22


def solve():
    rng = Rng(24)
    seed = rng.randint(0, 0xFFFF)
    prefix = rng.bytes(rng.randint(4, 20))
    ct = mt_crypt(seed, prefix + KNOWN)

    # Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
    tail = ct[-len(KNOWN):]
    want = bytes(a ^ b for a, b in zip(tail, KNOWN))  # the keystream those bytes must have had
    found = -1
    for guess in range(0x10000):
        if mt_keystream(guess, len(ct))[-len(KNOWN):] == want:
            found = guess
            break
    plaintext = mt_crypt(found, ct)

    # Part 2: is this password-reset token just MT19937 seeded with a recent timestamp?
    def time_seed_of(token: bytes, now: int, window: int = 3600) -> int:
        for t in range(now, now - window, -1):
            if mt_keystream(t, len(token)) == token:
                return t
        return -1

    issued = START + rng.randint(0, 600)
    now = issued + rng.randint(1, 600)
    weak_token = mt_keystream(issued, 16)
    strong_token = rng.bytes(16)  # stands in for a token from a real random source

    return str(found), {
        "ciphertext": ct.hex(),
        "prefix_len": len(prefix),
        "known": KNOWN.decode(),
        "seed": found,
        "seeds_tried": found + 1,
        "correct": found == seed,
        "plaintext": plaintext.hex(),
        "tokens": [
            {"token": weak_token.hex(), "seed": time_seed_of(weak_token, now), "now": now},
            {"token": strong_token.hex(), "seed": time_seed_of(strong_token, now), "now": now},
        ],
    }
