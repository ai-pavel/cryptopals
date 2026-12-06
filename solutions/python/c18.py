"""Challenge 18 — Implement CTR, the stream cipher mode."""
import base64

from aes import ctr, encrypt_block, expand_key
from lib import blocks

KEY = b"YELLOW SUBMARINE"
CIPHERTEXT = base64.b64decode("L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==")


def solve():
    rk = expand_key(KEY)
    steps = []
    for i, block in enumerate(blocks(CIPHERTEXT)):
        counter = (0).to_bytes(8, "little") + i.to_bytes(8, "little")  # nonce || block number
        stream = encrypt_block(rk, counter)[:len(block)]
        steps.append({"counter": counter.hex(), "keystream": stream.hex(), "ct": block.hex(),
                      "pt": bytes(a ^ b for a, b in zip(block, stream)).hex()})
    text = b"".join(bytes.fromhex(s["pt"]) for s in steps).decode()
    return text, {
        "key": KEY.decode(),
        "nonce": 0,
        "steps": steps,
        "plaintext": text,
        "roundtrip": ctr(KEY, 0, text.encode()) == CIPHERTEXT,  # the library-style helper agrees
    }
