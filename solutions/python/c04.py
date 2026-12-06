"""Challenge 4 — Detect single-character XOR: find the one encrypted line."""
from lib import best_single, read_lines, xor_single


def solve():
    lines = read_lines("data/4.txt")
    per_line = []
    win = 0
    for i, line in enumerate(lines):
        key, sc = best_single(bytes.fromhex(line))
        per_line.append({"line": i + 1, "key": key, "score": sc})
        if sc > per_line[win]["score"]:
            win = i
    key = per_line[win]["key"]
    plaintext = xor_single(bytes.fromhex(lines[win]), key).decode()
    return plaintext, {
        "per_line": per_line,
        "winner": {"line": win + 1, "key": key, "ciphertext": lines[win],
                   "plaintext": plaintext},
    }
