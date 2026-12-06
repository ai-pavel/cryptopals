"""Shared primitives for the cryptopals solutions (Python)."""

# English letter frequencies in per mille; the space is the most frequent character.
FREQ = {
    "a": 82, "b": 15, "c": 28, "d": 43, "e": 127, "f": 22, "g": 20, "h": 61,
    "i": 70, "j": 2, "k": 8, "l": 40, "m": 24, "n": 67, "o": 75, "p": 19,
    "q": 1, "r": 60, "s": 63, "t": 91, "u": 28, "v": 10, "w": 24, "x": 2,
    "y": 20, "z": 1, " ": 130,
}
PENALTY = -200  # non-printable byte


def _byte_score(b: int) -> int:
    if b == 10 or 32 <= b <= 126:
        return FREQ.get(chr(b).lower(), 0)
    return PENALTY


BYTE_SCORE = [_byte_score(b) for b in range(256)]


def score(data: bytes) -> int:
    """Integer measure of how English-like the data is, identical in every language."""
    return sum(BYTE_SCORE[b] for b in data)


def xor_single(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def xor_repeat(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def best_single(data: bytes) -> tuple[int, int]:
    """Best single-byte key: (key, score). On a tie the smaller key wins."""
    best_key, best_score = 0, score(data)
    for key in range(1, 256):
        s = score(xor_single(data, key))
        if s > best_score:
            best_key, best_score = key, s
    return best_key, best_score


def hamming(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def read_lines(path: str) -> list[str]:
    with open(path) as f:
        return [line.strip() for line in f if line.strip()]
