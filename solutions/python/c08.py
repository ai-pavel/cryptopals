"""Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away."""
from lib import read_lines


def solve():
    lines = read_lines("data/8.txt")
    per_line = []
    win = 0
    for i, line in enumerate(lines):
        blocks = [line[j:j + 32] for j in range(0, len(line), 32)]
        repeats = len(blocks) - len(set(blocks))
        per_line.append({"line": i + 1, "repeats": repeats})
        if repeats > per_line[win]["repeats"]:
            win = i
    line = lines[win]
    return str(win + 1), {
        "per_line": per_line,
        "winner": {"line": win + 1,
                   "blocks": [line[j:j + 32] for j in range(0, len(line), 32)]},
    }
