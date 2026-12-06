"""SHA-1, MD4 and HMAC written from the specifications.

Both hash functions can be resumed from a given internal state, which is what a
length-extension attack needs.
"""
import struct

MASK = 0xFFFFFFFF
SHA1_INIT = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
MD4_INIT = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)


def rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & MASK


def md_padding(total_len: int, big_endian: bool) -> bytes:
    """Merkle–Damgård padding for a message of total_len bytes: 0x80, zeros, 64-bit bit length."""
    zeros = (55 - total_len) % 64
    return b"\x80" + bytes(zeros) + (total_len * 8).to_bytes(8, "big" if big_endian else "little")


def sha1_compress(state: tuple, block: bytes) -> tuple:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 80):
        w.append(rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    a, b, c, d, e = state
    for i in range(80):
        if i < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif i < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif i < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        a, b, c, d, e = (rotl(a, 5) + f + e + k + w[i]) & MASK, a, rotl(b, 30), c, d
    return tuple((x + y) & MASK for x, y in zip(state, (a, b, c, d, e)))


def sha1(data: bytes, state: tuple = SHA1_INIT, prior_len: int = 0) -> bytes:
    """SHA-1 of data. With state/prior_len it continues a hash that already absorbed prior_len bytes."""
    data += md_padding(prior_len + len(data), big_endian=True)
    for i in range(0, len(data), 64):
        state = sha1_compress(state, data[i:i + 64])
    return struct.pack(">5I", *state)


def md4_compress(state: tuple, block: bytes) -> tuple:
    x = struct.unpack("<16I", block)
    a, b, c, d = state

    def step(a, b, c, d, f, k, s, add):
        return rotl((a + f(b, c, d) + x[k] + add) & MASK, s)

    f1 = lambda b, c, d: (b & c) | (~b & d)
    f2 = lambda b, c, d: (b & c) | (b & d) | (c & d)
    f3 = lambda b, c, d: b ^ c ^ d
    order2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
    order3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    for f, order, shifts, add in ((f1, range(16), (3, 7, 11, 19), 0),
                                  (f2, order2, (3, 5, 9, 13), 0x5A827999),
                                  (f3, order3, (3, 9, 11, 15), 0x6ED9EBA1)):
        for i in range(0, 16, 4):
            a = step(a, b, c, d, f, order[i], shifts[0], add)
            d = step(d, a, b, c, f, order[i + 1], shifts[1], add)
            c = step(c, d, a, b, f, order[i + 2], shifts[2], add)
            b = step(b, c, d, a, f, order[i + 3], shifts[3], add)
    return tuple((p + q) & MASK for p, q in zip(state, (a, b, c, d)))


def md4(data: bytes, state: tuple = MD4_INIT, prior_len: int = 0) -> bytes:
    data += md_padding(prior_len + len(data), big_endian=False)
    for i in range(0, len(data), 64):
        state = md4_compress(state, data[i:i + 64])
    return struct.pack("<4I", *state)


def hmac_sha1(key: bytes, message: bytes) -> bytes:
    if len(key) > 64:
        key = sha1(key)
    key = key.ljust(64, b"\x00")
    inner = sha1(bytes(k ^ 0x36 for k in key) + message)
    return sha1(bytes(k ^ 0x5C for k in key) + inner)
