"""AES-128 in pure Python: only the block transform, the modes are written separately."""


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def _make_sbox() -> list[int]:
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)  # p *= 3
        q ^= q << 1  # q /= 3
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda x, n: ((x << n) | (x >> (8 - n))) & 0xFF
        sbox[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
MUL = {k: [_gmul(x, k) for x in range(256)] for k in (2, 3, 9, 11, 13, 14)}


def expand_key(key: bytes) -> list[list[int]]:
    """11 round keys of 16 bytes each."""
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = _gmul(rcon, 2)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


# The state is 16 bytes in column order: index = row + 4 * column.
_SHIFT = [(i % 4) + 4 * ((i // 4 + i % 4) % 4) for i in range(16)]
_INV_SHIFT = [(i % 4) + 4 * ((i // 4 - i % 4) % 4) for i in range(16)]


def encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rk[0])]
    for rnd in range(1, 11):
        s = [SBOX[s[j]] for j in _SHIFT]
        if rnd < 10:
            m2, m3 = MUL[2], MUL[3]
            out = []
            for c in range(0, 16, 4):
                a, b, cc, d = s[c:c + 4]
                out += [m2[a] ^ m3[b] ^ cc ^ d, a ^ m2[b] ^ m3[cc] ^ d,
                        a ^ b ^ m2[cc] ^ m3[d], m3[a] ^ b ^ cc ^ m2[d]]
            s = out
        s = [b ^ k for b, k in zip(s, rk[rnd])]
    return bytes(s)


def decrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rk[10])]
    m9, m11, m13, m14 = MUL[9], MUL[11], MUL[13], MUL[14]
    for rnd in range(9, -1, -1):
        s = [INV_SBOX[s[j]] for j in _INV_SHIFT]
        s = [b ^ k for b, k in zip(s, rk[rnd])]
        if rnd > 0:
            out = []
            for c in range(0, 16, 4):
                a, b, cc, d = s[c:c + 4]
                out += [m14[a] ^ m11[b] ^ m13[cc] ^ m9[d], m9[a] ^ m14[b] ^ m11[cc] ^ m13[d],
                        m13[a] ^ m9[b] ^ m14[cc] ^ m11[d], m11[a] ^ m13[b] ^ m9[cc] ^ m14[d]]
            s = out
    return bytes(s)


def ecb_decrypt(key: bytes, data: bytes) -> bytes:
    rk = expand_key(key)
    return b"".join(decrypt_block(rk, data[i:i + 16]) for i in range(0, len(data), 16))


def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    rk = expand_key(key)
    return b"".join(encrypt_block(rk, data[i:i + 16]) for i in range(0, len(data), 16))


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """CBC: each plaintext block is XORed with the previous ciphertext block before encryption."""
    rk = expand_key(key)
    out, prev = [], iv
    for i in range(0, len(data), 16):
        prev = encrypt_block(rk, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out.append(prev)
    return b"".join(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    rk = expand_key(key)
    out, prev = [], iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        out.append(bytes(a ^ b for a, b in zip(decrypt_block(rk, block), prev)))
        prev = block
    return b"".join(out)


def ctr(key: bytes, nonce: int, data: bytes) -> bytes:
    """CTR: encrypt a running counter and XOR the result with the data. The same call decrypts.

    Counter block = 64-bit little-endian nonce || 64-bit little-endian block number.
    """
    rk = expand_key(key)
    out = bytearray()
    for i in range(0, len(data), 16):
        stream = encrypt_block(rk, nonce.to_bytes(8, "little") + (i // 16).to_bytes(8, "little"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], stream))
    return bytes(out)
