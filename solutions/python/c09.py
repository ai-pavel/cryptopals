"""Challenge 9 — Implement PKCS#7 padding."""
from lib import pkcs7_pad

MESSAGE = b"YELLOW SUBMARINE"


def solve():
    padded = pkcs7_pad(MESSAGE, 20)
    # For the player: the same message cut to every length, padded to 16-byte blocks.
    steps = []
    for n in range(len(MESSAGE) + 1):
        out = pkcs7_pad(MESSAGE[:n], 16)
        steps.append({"len": n, "pad": len(out) - n, "padded": out.hex()})
    return padded.hex(), {
        "message": MESSAGE.decode(),
        "block_size": 20,
        "padded": padded.hex(),
        "steps": steps,
    }
