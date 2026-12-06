"""A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.

The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
"""
from aes import encrypt_block, expand_key

_round_keys: dict = {}
calls = [0]   # how many times the compression function ran


def compress(h: int, block: bytes, bits: int) -> int:
    calls[0] += 1
    rk = _round_keys.get(h)
    if rk is None:
        rk = _round_keys[h] = expand_key(h.to_bytes(4, "big") + bytes(12))
    return int.from_bytes(encrypt_block(rk, block)[:4], "big") >> (32 - bits)


def block(i: int) -> bytes:
    """The i-th candidate message block: just the counter as 16 bytes."""
    return i.to_bytes(16, "big")


def absorb(h: int, data: bytes, bits: int) -> int:
    """Runs whole 16-byte blocks through the compression function, without the final padding."""
    for i in range(0, len(data), 16):
        h = compress(h, data[i:i + 16], bits)
    return h


def finish(h: int, total_len: int, bits: int) -> int:
    """The padding block carries the message length — the Merkle–Damgård strengthening."""
    return compress(h, total_len.to_bytes(16, "big"), bits)


def md(data: bytes, h: int, bits: int) -> int:
    return finish(absorb(h, data, bits), len(data), bits)


def collide(h1: int, h2: int, bits: int) -> tuple[int, int, int, int]:
    """Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).

    Returns (a, b, common output, candidates tried). With h1 == h2 it finds two different blocks.
    """
    seen1, seen2 = {}, {}
    t = 0
    while True:
        x = compress(h1, block(t), bits)
        if h1 == h2:
            if x in seen1:
                return seen1[x], t, x, t + 1
            seen1[x] = t
        else:
            y = compress(h2, block(t), bits)
            seen1.setdefault(x, t)
            seen2.setdefault(y, t)
            if x in seen2:
                return t, seen2[x], x, t + 1
            if y in seen1:
                return seen1[y], t, y, t + 1
        t += 1
