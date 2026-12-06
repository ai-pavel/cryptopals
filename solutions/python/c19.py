"""Challenge 19 — Break fixed-nonce CTR mode using substitutions.

Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
Columns that only a few long lines reach have too little data — that is where guessing by hand
would have to take over.
"""
from aes import ctr
from lib import Rng, best_column_key, read_base64_lines


def attack(ciphertexts: list[bytes], true_keystream: bytes):
    """Returns the guessed keystream and one trace entry per column."""
    width = max(len(c) for c in ciphertexts)
    keystream, columns = bytearray(), []
    for col in range(width):
        column = bytes(c[col] for c in ciphertexts if len(c) > col)
        k = best_column_key(column, first=col == 0)
        keystream.append(k)
        columns.append({"col": col, "samples": len(column), "key": k, "correct": k == true_keystream[col]})
    return bytes(keystream), columns


def solve():
    key = Rng(19).bytes(16)
    plaintexts = read_base64_lines("data/19.txt")
    ciphertexts = [ctr(key, 0, p) for p in plaintexts]
    true_keystream = ctr(key, 0, bytes(max(map(len, plaintexts))))  # known only for scoring the result

    keystream, columns = attack(ciphertexts, true_keystream)
    recovered = [bytes(a ^ b for a, b in zip(c, keystream)) for c in ciphertexts]
    return recovered[0].decode("latin-1"), {
        "ciphertexts": [c.hex() for c in ciphertexts],
        "columns": columns,
        "recovered": [r.hex() for r in recovered],
        "correct_columns": sum(c["correct"] for c in columns),
        "exact_lines": sum(r == p for r, p in zip(recovered, plaintexts)),
    }
