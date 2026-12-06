"""Challenge 30 — Break an MD4 keyed MAC using length extension.

The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
"""
import struct

from hashes import md4, md_padding
from lib import Rng

MESSAGE = b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
EXTRA = b";admin=true"
_rng = Rng(30)
KEY = _rng.bytes(_rng.randint(4, 24))


def verify(message: bytes, tag: bytes) -> bool:
    return md4(KEY + message) == tag


def solve():
    tag = md4(KEY + MESSAGE)
    registers = struct.unpack("<4I", tag)

    steps, forged_message, forged_tag = [], b"", b""
    for key_len in range(33):
        glue = md_padding(key_len + len(MESSAGE), big_endian=False)
        candidate = MESSAGE + glue + EXTRA
        new_tag = md4(EXTRA, state=registers, prior_len=key_len + len(MESSAGE) + len(glue))
        ok = verify(candidate, new_tag)
        steps.append({"key_len": key_len, "glue_len": len(glue), "tag": new_tag.hex(), "valid": ok})
        if ok:
            forged_message, forged_tag = candidate, new_tag
            break

    return forged_tag.hex(), {
        "test_vector": {"input": "abc", "md4": md4(b"abc").hex(), "expected": "a448017aaf21d8525fc10ae87aa6729d"},
        "message": MESSAGE.decode(),
        "extra": EXTRA.decode(),
        "original_tag": tag.hex(),
        "registers": list(registers),
        "steps": steps,
        "key_len": steps[-1]["key_len"],
        "key_len_correct": steps[-1]["key_len"] == len(KEY),
        "forged_message": forged_message.hex(),
        "forged_tag": forged_tag.hex(),
        "accepted": verify(forged_message, forged_tag),
    }
