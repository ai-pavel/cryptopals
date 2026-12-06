"""Challenge 2 — Fixed XOR."""

A = "1c0111001f010100061a024b53535009181c"
B = "686974207468652062756c6c277320657965"


def solve():
    a, b = bytes.fromhex(A), bytes.fromhex(B)
    out = bytes(x ^ y for x, y in zip(a, b))
    return out.hex(), {"a": A, "b": B, "out": out.hex()}
