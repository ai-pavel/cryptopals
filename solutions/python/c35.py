"""Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.

If the attacker controls g, the shared secret collapses to a value the attacker can name:
g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
"""
from bigmath import NIST_P, hexnum
from dh import Party, open_sealed, seal
from lib import Rng

MESSAGE = b"Ice ice baby, too cold"


def run(rng: Rng, name: str, g: int) -> dict:
    p = NIST_P
    alice, bob = Party(rng), Party(rng)
    # The attacker rewrites g during the negotiation, so both sides accept the bad group.
    big_a, big_b = alice.keygen(p, g), bob.keygen(p, g)
    alice.finish(big_b)
    bob.finish(big_a)
    packet = seal(rng, alice.s, MESSAGE)

    # What the attacker deduces from g and the public values alone.
    if name == "1":
        guess = 1
    elif name == "p":
        guess = 0
    else:  # g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd
        guess = p - 1 if big_a == p - 1 and big_b == p - 1 else 1

    return {"g": name, "A": hexnum(big_a), "B": hexnum(big_b), "s_guess": hexnum(guess),
            "s_correct": guess == alice.s == bob.s, "attacker_reads": open_sealed(guess, packet).decode()}


def solve():
    rng = Rng(35)
    cases = [run(rng, "1", 1), run(rng, "p", NIST_P), run(rng, "p-1", NIST_P - 1)]
    broken = sum(c["s_correct"] and c["attacker_reads"] == MESSAGE.decode() for c in cases)
    return f"{broken}/{len(cases)}", {"message": MESSAGE.decode(), "cases": cases}
