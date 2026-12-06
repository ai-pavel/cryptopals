"""Challenge 20 — Break fixed-nonce CTR statistically.

Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
key is the keystream, and now every column has a sample from every line.
"""
from aes import ctr
from lib import Rng, best_column_key, read_base64_lines


def solve():
    key = Rng(20).bytes(16)
    plaintexts = read_base64_lines("data/20.txt")
    ciphertexts = [ctr(key, 0, p) for p in plaintexts]

    width = min(len(c) for c in ciphertexts)
    true_keystream = ctr(key, 0, bytes(width))  # known only for scoring the result
    keystream, columns = bytearray(), []
    for col in range(width):
        k = best_column_key(bytes(c[col] for c in ciphertexts), first=col == 0)
        keystream.append(k)
        columns.append({"col": col, "key": k, "correct": k == true_keystream[col]})

    recovered = [bytes(a ^ b for a, b in zip(c, keystream)) for c in ciphertexts]
    return recovered[0].decode("latin-1"), {
        "lines": len(ciphertexts),
        "width": width,
        "longest": max(len(c) for c in ciphertexts),
        "columns": columns,
        "recovered": [r.hex() for r in recovered],
        "correct_columns": sum(c["correct"] for c in columns),
    }
