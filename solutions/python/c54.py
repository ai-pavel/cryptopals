"""Challenge 54 — Kelsey and Kohno's Nostradamus Attack.

Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
"""
import mdhash
from lib import Rng
from mdhash import absorb, block, collide, compress, finish

BITS, INIT, K = 16, 0x5EED, 5
MESSAGE_BLOCKS = 4
RESULT = b"Final score: Boston 5, New York 3. I knew it all along."


def solve():
    mdhash.calls[0] = 0
    rng = Rng(54)

    # 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
    leaves = []
    while len(leaves) < 1 << K:
        s = rng.randint(0, (1 << BITS) - 1)
        if s not in leaves:
            leaves.append(s)
    levels, states = [], leaves
    while len(states) > 1:
        nodes, nxt = [], []
        for j in range(0, len(states), 2):
            a, b, out, _ = collide(states[j], states[j + 1], BITS)
            nodes += [{"state": states[j], "block": a}, {"state": states[j + 1], "block": b}]
            nxt.append(out)
        levels.append(nodes)
        states = nxt
    root = states[0]
    total_len = 16 * (MESSAGE_BLOCKS + 1 + K)     # message + glue block + K blocks down the funnel
    commitment = finish(root, total_len, BITS)
    build_calls = mdhash.calls[0]

    # 2. After the event: write the real result, then find a glue block into any leaf.
    message = RESULT.ljust(16 * MESSAGE_BLOCKS)
    h = absorb(INIT, message, BITS)
    leaf_index = {s: i for i, s in enumerate(leaves)}
    t = 0
    while compress(h, block(t), BITS) not in leaf_index:
        t += 1
    leaf = leaf_index[compress(h, block(t), BITS)]

    # 3. Follow the funnel from that leaf to the root.
    suffix, path, pos = b"", [], leaf
    for nodes in levels:
        suffix += block(nodes[pos]["block"])
        path.append(pos)
        pos //= 2
    forged = message + block(t) + suffix

    final = finish(absorb(INIT, forged, BITS), len(forged), BITS)
    return f"{commitment:04x}", {
        "bits": BITS, "k": K,
        "levels": levels,
        "root": root,
        "commitment": commitment,
        "build_calls": build_calls,
        "message": message.decode(),
        "glue": {"block": t, "tries": t + 1, "leaf": leaf},
        "path": path,
        "forged_blocks": len(forged) // 16,
        "final": final,
        "match": final == commitment and len(forged) == total_len,
        "expected_glue_cost": 1 << (BITS - K),
    }
