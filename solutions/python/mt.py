"""MT19937 (32-bit Mersenne Twister), written from the reference pseudocode."""

N, M = 624, 397
MASK = 0xFFFFFFFF


def temper_stages(y: int) -> list[int]:
    """The four tempering steps, returned one by one so they can be shown."""
    y1 = y ^ (y >> 11)
    y2 = y1 ^ ((y1 << 7) & 0x9D2C5680)
    y3 = y2 ^ ((y2 << 15) & 0xEFC60000)
    y4 = y3 ^ (y3 >> 18)
    return [y1, y2, y3, y4]


def temper(y: int) -> int:
    return temper_stages(y)[-1]


def untemper_stages(y: int) -> list[int]:
    """Inverts the tempering steps in reverse order; returns each intermediate value."""
    y3 = y ^ (y >> 18)                        # a shift by >= 16 undoes itself in one step
    y2 = y3 ^ ((y3 << 15) & 0xEFC60000)       # same for a left shift by 15 with this mask
    y1 = y2
    for _ in range(4):                        # a 7-bit shift needs 32/7 rounds to propagate
        y1 = y2 ^ ((y1 << 7) & 0x9D2C5680)
    y0 = y1
    for _ in range(2):                        # an 11-bit shift needs 32/11 rounds
        y0 = y1 ^ (y0 >> 11)
    return [y3, y2, y1, y0]


def untemper(y: int) -> int:
    return untemper_stages(y)[-1]


class MT19937:
    def __init__(self, seed: int):
        self.mt = [seed & MASK]
        for i in range(1, N):
            prev = self.mt[-1]
            self.mt.append((1812433253 * (prev ^ (prev >> 30)) + i) & MASK)
        self.index = N

    @classmethod
    def from_state(cls, state: list[int]) -> "MT19937":
        """A generator that continues from a full 624-word state (used to clone one)."""
        gen = cls.__new__(cls)
        gen.mt, gen.index = list(state), N
        return gen

    def twist(self) -> None:
        mt = self.mt
        for i in range(N):
            y = (mt[i] & 0x80000000) | (mt[(i + 1) % N] & 0x7FFFFFFF)
            mt[i] = mt[(i + M) % N] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
        self.index = 0

    def raw(self) -> int:
        """Next state word before tempering."""
        if self.index >= N:
            self.twist()
        self.index += 1
        return self.mt[self.index - 1]

    def next(self) -> int:
        return temper(self.raw())


def mt_keystream(seed: int, n: int) -> bytes:
    """n keystream bytes: each 32-bit output contributes 4 bytes, least significant first."""
    gen = MT19937(seed)
    out = bytearray()
    while len(out) < n:
        out += gen.next().to_bytes(4, "little")
    return bytes(out[:n])


def mt_crypt(seed: int, data: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, mt_keystream(seed, len(data))))
