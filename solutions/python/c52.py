"""Challenge 52 — Iterated Hash Function Multicollisions.

In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
each position can use either block of its pair. That makes concatenating two hashes far weaker
than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
"""
import mdhash
from mdhash import block, collide, compress

F_BITS, G_BITS = 16, 20
F_INIT, G_INIT = 0x5EED, 0xC0FFE


def solve():
    mdhash.calls[0] = 0
    pairs, steps = [], []
    h = F_INIT
    g_states = [G_INIT]        # g's state after every combination of the pairs so far
    found = None
    f_calls = g_calls = 0

    while found is None:
        # One more collision in the cheap hash f doubles the pool of colliding messages.
        before = mdhash.calls[0]
        a, b, nxt, tries = collide(h, h, F_BITS)
        f_calls += mdhash.calls[0] - before
        pairs.append((a, b))
        steps.append({"n": len(pairs), "state": h, "a": a, "b": b, "next": nxt, "tries": tries})
        h = nxt

        # Extend every message in the pool by either block and hash it with g.
        before = mdhash.calls[0]
        g_states = [compress(s, block(choice), G_BITS) for s in g_states for choice in (a, b)]
        g_calls += mdhash.calls[0] - before

        if len(pairs) >= G_BITS // 2:      # the pool is big enough for a birthday collision in g
            first = {}
            for index, s in enumerate(g_states):
                if s in first:
                    found = (first[s], index, s)
                    break
                first[s] = index

    i, j, g_hash = found
    n = len(pairs)

    def message(index: int) -> bytes:
        """Message number `index`: bit k (from the top) picks block a or b of pair k."""
        return b"".join(block(pairs[k][(index >> (n - 1 - k)) & 1]) for k in range(n))

    return f"{h:04x}{g_hash:05x}", {
        "f_bits": F_BITS, "g_bits": G_BITS,
        "steps": steps,
        "pool": 1 << n,
        "f_calls": f_calls, "g_calls": g_calls,
        "naive_cost": 1 << ((F_BITS + G_BITS) // 2),
        "pick_a": i, "pick_b": j,
        "message_a": message(i).hex(), "message_b": message(j).hex(),
        "f_hash": h, "g_hash": g_hash,
        "differ": message(i) != message(j),
    }
