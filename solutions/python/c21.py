"""Challenge 21 — Implement the MT19937 Mersenne Twister RNG."""
from mt import MT19937, temper_stages

SEED = 5489          # the reference implementation's default seed
KNOWN_FIRST = 3499211612  # its well-known first output


def solve():
    gen = MT19937(SEED)
    steps = []
    for i in range(10):
        raw = gen.raw()
        steps.append({"index": i, "raw": raw, "stages": temper_stages(raw)})
    first = steps[0]["stages"][-1]
    return str(first), {
        "seed": SEED,
        "state_head": MT19937(SEED).mt[:6],   # state right after seeding, before the first twist
        "steps": steps,
        "known_first": KNOWN_FIRST,
        "matches": first == KNOWN_FIRST,
    }
