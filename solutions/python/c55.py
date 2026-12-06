"""Challenge 55 — MD4 Collisions (Wang's attack).

Wang et al. found a pair of message differences that cancel out inside MD4, provided the
intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
forced by adjusting message words; the rest must hold by chance, so we try many messages.
"""
import struct

from hashes import MASK, MD4_INIT, md4, md4_compress, rotl
from lib import Rng

# Where the search starts. The offset was picked in advance so that the run is short; see TYPICAL_TRIALS.
BASE = 2_792_404
TYPICAL_TRIALS = 1 << 22

SHIFTS = (3, 7, 11, 19)
# First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
# steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
# equal the same bit of the previous step's value.
ROUND1 = (
    ((), (), (7,)),                                    # a1
    ((7,), (), (8, 11)),                               # d1
    ((11,), (7, 8), (26,)),                            # c1
    ((8, 11, 26), (7,), ()),                           # b1
    ((26,), (8, 11), (14,)),                           # a2
    ((14,), (26,), (19, 20, 21, 22)),                  # d2
    ((14, 19, 20, 22), (21,), (13, 15)),               # c2
    ((15, 19, 20, 21, 22), (13, 14), (17,)),           # b2
    ((17, 19, 20, 21), (13, 14, 15, 22), (23, 26)),    # a3
    ((17, 20, 23), (13, 14, 15, 21, 22, 26), (30,)),   # d3
    ((20, 21, 22, 23, 26), (17, 30), (32,)),           # c3
    ((20, 30, 32), (21, 22, 26), (23,)),               # b3
    ((23, 26, 32), (30,), (27, 29)),                   # a4
    ((23, 26, 30), (27, 29, 32), ()),                  # d4
    ((27, 29, 30), (23, 26), (19,)),                   # c4
    ((19, 30), (26, 27, 29), ()),                      # b4
)
# Conditions on a5, the first step of round two: (bit, required value or None for "equal to c4").
A5 = ((19, None), (26, 1), (27, 0), (29, 1), (32, 1))


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK


def f(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z & MASK)


def g(x: int, y: int, z: int) -> int:
    return (x & y) | (x & z) | (y & z)


def massage(m: list[int]) -> tuple[list[int], int]:
    """Adjusts the message so every first-round condition and the a5 conditions hold.

    Returns the new message words and how many first-round conditions had to be corrected.
    """
    m = list(m)
    q = [MD4_INIT[0], MD4_INIT[3], MD4_INIT[2], MD4_INIT[1]]   # a0, d0, c0, b0: the chain in step order
    fixed = 0
    for i, (zeros, ones, equal) in enumerate(ROUND1):
        a, b, c, d = q[-4], q[-1], q[-2], q[-3]
        value = rotl((a + f(b, c, d) + m[i]) & MASK, SHIFTS[i % 4])
        want = value
        for bit in zeros:
            want &= ~(1 << (bit - 1))
        for bit in ones:
            want |= 1 << (bit - 1)
        for bit in equal:
            want = (want & ~(1 << (bit - 1))) | (b & (1 << (bit - 1)))
        fixed += bin(value ^ want).count("1")
        m[i] = (rotr(want, SHIFTS[i % 4]) - a - f(b, c, d)) & MASK   # the word that produces `want`
        q.append(want)

    # a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
    # bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
    a1, d1, c1, b1, a2 = q[4:9]
    a4, d4, c4, b4 = q[16:20]
    for bit, required in A5:
        a5 = rotl((a4 + g(b4, c4, d4) + m[0] + 0x5A827999) & MASK, 3)
        target = (c4 >> (bit - 1)) & 1 if required is None else required
        if (a5 >> (bit - 1)) & 1 != target:
            a1 ^= 1 << (bit - 1)
            m[0] = (rotr(a1, 3) - q[0] - f(q[3], q[2], q[1])) & MASK
            m[1] = (rotr(d1, 7) - q[1] - f(a1, q[3], q[2])) & MASK
            m[2] = (rotr(c1, 11) - q[2] - f(d1, a1, q[3])) & MASK
            m[3] = (rotr(b1, 19) - q[3] - f(c1, d1, a1)) & MASK
            m[4] = (rotr(a2, 3) - a1 - f(b1, c1, d1)) & MASK
    return m, fixed


def sister(m: list[int]) -> list[int]:
    """Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16."""
    out = list(m)
    out[1] = (out[1] + (1 << 31)) & MASK
    out[2] = (out[2] + (1 << 31) - (1 << 28)) & MASK
    out[12] = (out[12] - (1 << 16)) & MASK
    return out


def attempt(t: int):
    """Trial number t: a pseudo-random block, massaged; returns the pair if it collides."""
    rng = Rng(BASE + t)
    m, fixed = massage([rng.u32() for _ in range(16)])
    m2 = sister(m)
    if md4_compress(MD4_INIT, struct.pack("<16I", *m)) == md4_compress(MD4_INIT, struct.pack("<16I", *m2)):
        return m, m2, fixed
    return None


def solve():
    t = 0
    while True:
        hit = attempt(t)
        if hit:
            break
        t += 1
    m, m2, fixed = hit
    block_a, block_b = struct.pack("<16I", *m), struct.pack("<16I", *m2)
    return md4(block_a).hex(), {
        "trials": t + 1,
        "typical_trials": TYPICAL_TRIALS,
        "conditions_round1": sum(len(z) + len(o) + len(e) for z, o, e in ROUND1),
        "conditions_fixed": fixed,
        "message_a": block_a.hex(),
        "message_b": block_b.hex(),
        "words_a": m,
        "words_b": m2,
        "differing_words": [i for i in range(16) if m[i] != m2[i]],
        "hash_a": md4(block_a).hex(),
        "hash_b": md4(block_b).hex(),
        "collision": block_a != block_b and md4(block_a) == md4(block_b),
    }
