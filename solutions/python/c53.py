"""Challenge 53 — Kelsey and Schneier's Expandable Messages.

A long message passes through many intermediate hash states. Hitting any one of them is far
easier than hitting the final hash. The length in the padding would give the trick away, so we
first build an "expandable message": a prefix that can be made any length without changing its hash.
"""
import mdhash
from lib import Rng
from mdhash import absorb, block, collide, compress, md

BITS, INIT, K = 16, 0x5EED, 8


def solve():
    mdhash.calls[0] = 0
    original = Rng(53).bytes(16 << K)            # 2^K blocks
    target = md(original, INIT, BITS)

    # 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
    pairs, h = [], INIT
    dummy = block(0)
    for i in range(K - 1, -1, -1):
        long_start = absorb(h, dummy * (1 << i), BITS)
        a, b, nxt, tries = collide(h, long_start, BITS)
        pairs.append({"extra": 1 << i, "short": a, "long_last": b, "state": nxt, "tries": tries})
        h = nxt

    # 2. Every intermediate state of the original, by the number of blocks consumed.
    where, s = {}, INIT
    for i in range(1 << K):
        s = compress(s, original[16 * i:16 * i + 16], BITS)
        if i + 1 > K:                             # the prefix needs at least K blocks plus the bridge
            where.setdefault(s, i + 1)

    # 3. A bridge block from the expandable message's end into one of those states.
    t = 0
    while compress(h, block(t), BITS) not in where:
        t += 1
    index = where[compress(h, block(t), BITS)]

    # 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
    extra = index - 1 - K
    prefix, chosen = b"", []
    for p in pairs:
        take_long = bool(extra & p["extra"])
        chosen.append(take_long)
        prefix += dummy * p["extra"] + block(p["long_last"]) if take_long else block(p["short"])
    forged = prefix + block(t) + original[16 * index:]

    forged_hash = md(forged, INIT, BITS)
    return f"{forged_hash:04x}", {
        "bits": BITS, "blocks": 1 << K,
        "pairs": pairs,
        "bridge": {"block": t, "tries": t + 1, "index": index},
        "chosen": chosen,
        "prefix_blocks": len(prefix) // 16,
        "target": target, "forged_hash": forged_hash,
        "same_length": len(forged) == len(original),
        "differ": forged != original,
        "match": forged_hash == target,
        "calls": mdhash.calls[0],
        "brute_force_cost": 1 << BITS,
    }
