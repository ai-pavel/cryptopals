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


def pkcs7_pad(data: bytes, size: int = 16) -> bytes:
    """Appends N bytes of value N so the length becomes a multiple of size (a full block if already aligned)."""
    n = size - len(data) % size
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, size: int = 16) -> bytes:
    """Strips PKCS#7 padding; raises ValueError if the padding is malformed."""
    if not data or len(data) % size:
        raise ValueError("bad_length")
    n = data[-1]
    if n == 0 or n > size:
        raise ValueError("bad_value")
    if data[-n:] != bytes([n]) * n:
        raise ValueError("mismatch")
    return data[:-n]


def blocks(data: bytes, size: int = 16) -> list[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)]


def count_repeats(data: bytes) -> int:
    """Number of 16-byte blocks that duplicate an earlier block."""
    bs = blocks(data)
    return len(bs) - len(set(bs))


class Rng:
    """xorshift32: deterministic "randomness", so every language produces the same trace.

    The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
    """

    def __init__(self, seed: int):
        self.x = (seed ^ 0x9E3779B9) & 0xFFFFFFFF or 1

    def u32(self) -> int:
        x = self.x
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        self.x = x
        return x

    def randint(self, lo: int, hi: int) -> int:
        """Uniform-ish integer in [lo, hi]."""
        return lo + self.u32() % (hi - lo + 1)

    def bytes(self, n: int) -> bytes:
        return bytes((self.u32() >> 16) & 0xFF for _ in range(n))


# How often each letter starts an English word, in per mille. Used for the first column of a text.
FIRST_FREQ = {
    "t": 160, "a": 117, "o": 76, "i": 73, "s": 67, "w": 55, "c": 52, "b": 44, "p": 43, "h": 42,
    "f": 40, "m": 38, "d": 32, "r": 28, "e": 28, "l": 24, "n": 23, "g": 16, "u": 12, "k": 9,
    "v": 8, "y": 8, "j": 5, "q": 2, "x": 1, "z": 1,
}


def score_first(data: bytes) -> int:
    """Score for bytes that each start a line: capital letters, weighted by word-initial frequency.

    XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
    equally good keys under score(). Expecting capitals at the start of a line breaks the tie.
    """
    total = 0
    for b in data:
        if 65 <= b <= 90:
            total += FIRST_FREQ[chr(b + 32)]
        elif 97 <= b <= 122:
            total += FIRST_FREQ[chr(b)] // 2
        else:
            total += BYTE_SCORE[b]
    return total


def best_column_key(column: bytes, first: bool) -> int:
    """Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key."""
    rate = score_first if first else score
    best_key, best_score = 0, rate(column)
    for key in range(1, 256):
        s = rate(xor_single(column, key))
        if s > best_score:
            best_key, best_score = key, s
    return best_key


def read_base64_lines(path: str) -> list[bytes]:
    import base64
    return [base64.b64decode(line) for line in read_lines(path)]
