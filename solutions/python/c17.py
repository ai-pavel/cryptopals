"""Challenge 17 — The CBC padding oracle.

The server only says whether the padding of a decrypted message is valid. That single bit is
enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
"""
from aes import cbc_decrypt, cbc_encrypt
from lib import Rng, blocks, pkcs7_pad, pkcs7_unpad, read_base64_lines

_rng = Rng(17)
KEY = _rng.bytes(16)


def encrypt_one() -> tuple[bytes, bytes, int]:
    lines = read_base64_lines("data/17.txt")
    pick = _rng.randint(0, len(lines) - 1)
    iv = _rng.bytes(16)
    return iv, cbc_encrypt(KEY, iv, pkcs7_pad(lines[pick])), pick


def padding_ok(iv: bytes, ct: bytes) -> bool:
    """The oracle: everything the attacker ever learns."""
    try:
        pkcs7_unpad(cbc_decrypt(KEY, iv, ct))
        return True
    except ValueError:
        return False


def solve():
    iv, ct, pick = encrypt_one()
    chain = [iv] + blocks(ct)
    steps, plain, queries = [], [], 0

    for b in range(1, len(chain)):
        prev, target = chain[b - 1], chain[b]
        inter = [0] * 16  # AES^-1(target): what the cipher outputs before the CBC XOR
        for pos in range(15, -1, -1):
            pad = 16 - pos
            # Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
            forged = bytearray(16)
            for j in range(pos + 1, 16):
                forged[j] = inter[j] ^ pad
            tries = 0
            for guess in range(256):
                forged[pos] = guess
                tries += 1
                if not padding_ok(bytes(forged), target):
                    continue
                if pos == 15:
                    # "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
                    forged[14] ^= 0xFF
                    tries += 1
                    still_ok = padding_ok(bytes(forged), target)
                    forged[14] ^= 0xFF
                    if not still_ok:
                        continue
                break
            queries += tries
            inter[pos] = guess ^ pad
            steps.append({"block": b - 1, "pos": pos, "pad": pad, "guess": guess, "tries": tries,
                          "inter": inter[pos], "prev": prev[pos], "byte": inter[pos] ^ prev[pos]})
        plain.append(bytes(i ^ p for i, p in zip(inter, prev)))

    padded = b"".join(plain)
    text = pkcs7_unpad(padded).decode()
    return text, {
        "picked": pick,
        "iv": iv.hex(),
        "blocks": [b.hex() for b in blocks(ct)],
        "steps": steps,
        "queries": queries,
        "padded": padded.hex(),
        "plaintext": text,
    }
