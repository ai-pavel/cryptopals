"""Challenge 29 — Break a SHA-1 keyed MAC using length extension.

A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
a valid MAC for key || message || padding || extra without ever knowing the key.
"""
import struct

from hashes import md_padding, sha1
from lib import Rng

MESSAGE = b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
EXTRA = b";admin=true"
_rng = Rng(29)
KEY = _rng.bytes(_rng.randint(4, 24))   # the attacker knows neither the key nor its length


def verify(message: bytes, tag: bytes) -> bool:
    return sha1(KEY + message) == tag


def solve():
    tag = sha1(KEY + MESSAGE)
    registers = struct.unpack(">5I", tag)   # the digest is the internal state a..e

    steps, forged_message, forged_tag = [], b"", b""
    for key_len in range(33):
        glue = md_padding(key_len + len(MESSAGE), big_endian=True)   # padding the server's hash already absorbed
        candidate = MESSAGE + glue + EXTRA
        new_tag = sha1(EXTRA, state=registers, prior_len=key_len + len(MESSAGE) + len(glue))
        ok = verify(candidate, new_tag)
        steps.append({"key_len": key_len, "glue_len": len(glue), "tag": new_tag.hex(), "valid": ok})
        if ok:
            forged_message, forged_tag = candidate, new_tag
            break

    return forged_tag.hex(), {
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
