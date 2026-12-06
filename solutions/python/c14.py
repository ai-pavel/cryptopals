"""Challenge 14 — Byte-at-a-time ECB decryption (Harder).

Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
We first find how many bytes align our input to a block boundary, then attack as before.
"""
from aes import ecb_encrypt
from c12 import SECRET
from lib import Rng, blocks, pkcs7_pad

BLOCK = 16


def make_oracle():
    rng = Rng(14)
    key = rng.bytes(16)
    prefix = rng.bytes(rng.randint(5, 40))
    return (lambda data: ecb_encrypt(key, pkcs7_pad(prefix + data + SECRET))), len(prefix)


def first_double(ct: bytes) -> int:
    """Index of the first block that equals the next one, or -1."""
    bs = blocks(ct)
    for j in range(len(bs) - 1):
        if bs[j] == bs[j + 1]:
            return j
    return -1


def solve():
    oracle, true_prefix_len = make_oracle()

    # 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
    #    The extra bytes beyond 32 are exactly what completes the prefix's last block.
    probe = []
    for n in range(2 * BLOCK, 3 * BLOCK):
        start = first_double(oracle(b"A" * n))
        probe.append({"n": n, "double": start})
        if start >= 0:
            break
    align = n - 2 * BLOCK            # bytes needed to finish the prefix's last block
    prefix_len = start * BLOCK - align

    # 2. Secret length, as in challenge 12 but behind the aligned prefix.
    base = len(oracle(b"A" * align))
    k = 1
    while len(oracle(b"A" * (align + k))) == base:
        k += 1
    secret_len = base - start * BLOCK - k

    # 3. The challenge 12 attack, with every block index shifted by `start`.
    recovered = bytearray()
    steps = []
    for i in range(secret_len):
        pad = BLOCK - 1 - i % BLOCK
        tail = (b"A" * pad + recovered)[-(BLOCK - 1):]
        query = b"A" * align + b"".join(tail + bytes([c]) for c in range(256)) + b"A" * pad
        out = blocks(oracle(query))
        target = out[start + 256 + i // BLOCK]
        byte = out.index(target, start) - start
        recovered.append(byte)
        steps.append({"i": i, "pad": pad, "block": i // BLOCK,
                      "tail": tail.hex(), "target": target.hex(), "byte": byte})

    text = recovered.decode()
    return text.split("\n")[0], {
        "probe": probe,
        "align": align,
        "start_block": start,
        "prefix_len": prefix_len,
        "prefix_len_correct": prefix_len == true_prefix_len,
        "secret_len": secret_len,
        "steps": steps,
        "recovered": text,
    }
