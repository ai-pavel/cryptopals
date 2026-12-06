"""Challenge 23 — Clone an MT19937 RNG from its output.

Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
and from then on our copy produces the same numbers as the original.
"""
from lib import Rng
from mt import MT19937, N, untemper, untemper_stages

PREDICT = 1000


def solve():
    victim = MT19937(Rng(23).u32())
    outputs = [victim.next() for _ in range(N)]

    clone = MT19937.from_state([untemper(y) for y in outputs])
    hits, sample = 0, []
    for i in range(PREDICT):
        real, ours = victim.next(), clone.next()
        hits += real == ours
        if i < 8:
            sample.append({"real": real, "predicted": ours})

    steps = [{"index": i, "out": y, "stages": untemper_stages(y)} for i, y in enumerate(outputs[:8])]
    return f"{hits}/{PREDICT}", {
        "observed": N,
        "steps": steps,
        "sample": sample,
        "hits": hits,
        "predict": PREDICT,
    }
