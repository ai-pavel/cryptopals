"""A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.

Every language's standard zlib produces slightly different output, so challenge 51 uses this
implementation instead: the compressed length is then the same everywhere.
Its output is a valid raw DEFLATE stream that any inflater can read.
"""

LENGTH_BASE = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
               163, 195, 227, 258)
LENGTH_EXTRA = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0)
DIST_BASE = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
             3073, 4097, 6145, 8193, 12289, 16385, 24577)
DIST_EXTRA = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13)


class BitWriter:
    def __init__(self):
        self.out, self.acc, self.n = bytearray(), 0, 0

    def bits(self, value: int, count: int) -> None:
        """Appends `count` bits, least significant first (how DEFLATE packs extra bits)."""
        self.acc |= value << self.n
        self.n += count
        while self.n >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.n -= 8

    def code(self, value: int, count: int) -> None:
        """Appends a Huffman code, most significant bit first."""
        for i in range(count - 1, -1, -1):
            self.bits((value >> i) & 1, 1)

    def finish(self) -> bytes:
        if self.n:
            self.out.append(self.acc & 0xFF)
        return bytes(self.out)


def _symbol(w: BitWriter, sym: int) -> None:
    """A literal/length symbol in the fixed Huffman code."""
    if sym < 144:
        w.code(0x30 + sym, 8)
    elif sym < 256:
        w.code(0x190 + sym - 144, 9)
    elif sym < 280:
        w.code(sym - 256, 7)
    else:
        w.code(0xC0 + sym - 280, 8)


def _find(base: tuple, value: int) -> int:
    i = len(base) - 1
    while base[i] > value:
        i -= 1
    return i


def compress(data: bytes) -> bytes:
    w = BitWriter()
    w.bits(1, 1)   # last block
    w.bits(1, 2)   # fixed Huffman codes
    seen: dict = {}   # 3-byte sequence -> positions where it occurred, oldest first
    i, n = 0, len(data)
    while i < n:
        best_len, best_dist = 0, 0
        key = data[i:i + 3]
        if len(key) == 3:
            for j in reversed(seen.get(key, ())):   # nearest candidates first
                length = 3
                while length < 258 and i + length < n and data[j + length] == data[i + length]:
                    length += 1
                if length > best_len:               # a tie keeps the nearer match
                    best_len, best_dist = length, i - j
        if best_len:
            li = _find(LENGTH_BASE, best_len)
            _symbol(w, 257 + li)
            w.bits(best_len - LENGTH_BASE[li], LENGTH_EXTRA[li])
            di = _find(DIST_BASE, best_dist)
            w.code(di, 5)
            w.bits(best_dist - DIST_BASE[di], DIST_EXTRA[di])
            step = best_len
        else:
            _symbol(w, data[i])
            step = 1
        for k in range(i, i + step):                # index every position we pass
            if k + 3 <= n:
                seen.setdefault(data[k:k + 3], []).append(k)
        i += step
    _symbol(w, 256)   # end of block
    return w.finish()
