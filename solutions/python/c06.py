"""Challenge 6 — Break repeating-key XOR (Vigenère).

1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
2. Each column is a single-byte XOR and is broken as in challenge 3.
"""
import base64

from lib import best_single, hamming, xor_repeat


def keysize_distance(ct: bytes, size: int) -> int:
    """Average Hamming distance per byte, multiplied by 1000 (an integer)."""
    blocks = len(ct) // size
    total = sum(hamming(ct[i * size:(i + 1) * size], ct[(i + 1) * size:(i + 2) * size])
                for i in range(blocks - 1))
    return total * 1000 // ((blocks - 1) * size)


def solve():
    with open("data/6.txt") as f:
        ct = base64.b64decode(f.read())

    keysizes = [{"size": s, "distance": keysize_distance(ct, s)} for s in range(2, 41)]
    size = min(keysizes, key=lambda k: (k["distance"], k["size"]))["size"]

    key_bytes = []
    for pos in range(size):
        k, sc = best_single(ct[pos::size])
        key_bytes.append({"pos": pos, "key": k, "score": sc})
    key = bytes(k["key"] for k in key_bytes)
    plaintext = xor_repeat(ct, key).decode()

    return key.decode(), {
        "hamming_test": hamming(b"this is a test", b"wokka wokka!!!"),
        "ciphertext": ct.hex(),
        "keysizes": keysizes,
        "keysize": size,
        "key_bytes": key_bytes,
        "key": key.decode(),
        "plaintext": plaintext,
    }
