"""Challenge 22 — Crack an MT19937 seed.

A generator seeded with the current time has only as many possible seeds as there were seconds
recently. We replay the clock backwards until the first output matches.
The waiting is simulated with a virtual clock, so the run is instant and reproducible.
"""
from lib import Rng
from mt import MT19937

START = 1_700_000_000  # virtual "now" at the beginning, Unix seconds


def routine(rng: Rng) -> tuple[int, int, int]:
    """Waits, seeds with the timestamp, waits again. Returns (first output, time now, secret seed)."""
    seed = START + rng.randint(40, 1000)
    now = seed + rng.randint(40, 1000)
    return MT19937(seed).next(), now, seed


def solve():
    output, now, true_seed = routine(Rng(22))

    tried, found, recent = 0, None, []
    for t in range(now, now - 3600, -1):
        value = MT19937(t).next()
        tried += 1
        recent.append({"t": t, "out": value, "match": value == output})
        if value == output:
            found = t
            break

    return str(found), {
        "output": output,
        "now": now,
        "tried": tried,
        "steps": recent[-12:],   # the last candidates before the hit
        "seed": found,
        "correct": found == true_seed,
    }
