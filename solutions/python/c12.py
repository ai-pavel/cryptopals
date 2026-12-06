"""Challenge 12 — Byte-at-a-time ECB decryption (Simple).

The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
"""
import base64

from aes import ecb_encrypt
from lib import Rng, blocks, count_repeats, pkcs7_pad

SECRET = base64.b64decode(
    "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
    "YnkK")


def make_oracle():
    key = Rng(12).bytes(16)
    return lambda data: ecb_encrypt(key, pkcs7_pad(data + SECRET))


def solve():
    oracle = make_oracle()

    # 1. Block size and secret length: grow the input until the ciphertext gets longer.
    base = len(oracle(b""))
    probe = [{"n": 0, "len": base}]
    n = 0
    while probe[-1]["len"] == base:
        n += 1
        probe.append({"n": n, "len": len(oracle(b"A" * n))})
    block_size = probe[-1]["len"] - base
    secret_len = base - n

    # 2. Confirm ECB: identical input blocks must give identical output blocks.
    is_ecb = count_repeats(oracle(b"A" * 3 * block_size)) > 0

    # 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
    #    followed by the padding that puts the unknown byte at the end of a block.
    recovered = bytearray()
    steps = []
    for i in range(secret_len):
        pad = block_size - 1 - i % block_size
        tail = (b"A" * pad + recovered)[-(block_size - 1):]  # the 15 known bytes before the unknown one
        query = b"".join(tail + bytes([c]) for c in range(256)) + b"A" * pad
        out = blocks(oracle(query))
        target = out[256 + i // block_size]
        byte = out.index(target)  # which candidate block equals the target block
        recovered.append(byte)
        steps.append({"i": i, "pad": pad, "block": i // block_size,
                      "tail": tail.hex(), "target": target.hex(), "byte": byte})

    text = recovered.decode()
    return text.split("\n")[0], {
        "probe": probe,
        "block_size": block_size,
        "secret_len": secret_len,
        "is_ecb": is_ecb,
        "steps": steps,
        "recovered": text,
    }
