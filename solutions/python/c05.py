"""Challenge 5 — Implement repeating-key XOR."""
from lib import xor_repeat

PLAINTEXT = ("Burning 'em, if you ain't quick and nimble\n"
             "I go crazy when I hear a cymbal")
KEY = "ICE"


def solve():
    ct = xor_repeat(PLAINTEXT.encode(), KEY.encode())
    return ct.hex(), {"plaintext": PLAINTEXT, "key": KEY, "ciphertext": ct.hex()}
