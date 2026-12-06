"""Challenge 11 — An ECB/CBC detection oracle.

The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
"""
from aes import cbc_encrypt, ecb_encrypt
from lib import Rng, blocks, count_repeats, pkcs7_pad

TRIALS = 16
PROBE = b"A" * 48  # long enough to give two identical blocks after any 5-10 byte prefix


def oracle(rng: Rng, data: bytes) -> tuple[bytes, dict]:
    """Returns the ciphertext and, for checking only, what the oracle secretly did."""
    key = rng.bytes(16)
    prefix = rng.bytes(rng.randint(5, 10))
    suffix = rng.bytes(rng.randint(5, 10))
    padded = pkcs7_pad(prefix + data + suffix)
    if rng.randint(0, 1) == 0:
        return ecb_encrypt(key, padded), {"mode": "ECB", "prefix_len": len(prefix), "suffix_len": len(suffix)}
    iv = rng.bytes(16)
    return cbc_encrypt(key, iv, padded), {"mode": "CBC", "prefix_len": len(prefix), "suffix_len": len(suffix)}


def detect(ct: bytes) -> str:
    return "ECB" if count_repeats(ct) > 0 else "CBC"


def solve():
    rng = Rng(11)
    steps, correct = [], 0
    for trial in range(TRIALS):
        ct, secret = oracle(rng, PROBE)
        guess = detect(ct)
        correct += guess == secret["mode"]
        steps.append({"trial": trial + 1, **secret, "blocks": [b.hex() for b in blocks(ct)],
                      "repeats": count_repeats(ct), "guess": guess})
    return f"{correct}/{TRIALS}", {"probe_len": len(PROBE), "steps": steps, "correct": correct}
