"""Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text."""
from lib import score, xor_single

INPUT = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"


def solve():
    ct = bytes.fromhex(INPUT)
    candidates = []
    best = 0
    for key in range(256):
        text = xor_single(ct, key)
        candidates.append({"key": key, "score": score(text), "text_hex": text.hex()})
        if candidates[key]["score"] > candidates[best]["score"]:
            best = key
    plaintext = xor_single(ct, best).decode()
    return plaintext, {
        "ciphertext": INPUT,
        "candidates": candidates,
        "best_key": best,
        "plaintext": plaintext,
    }
