"""Challenge 51 — Compression Ratio Side-Channel Attacks.

The request is compressed before it is encrypted, and encryption does not hide length. If our
injected text repeats part of the secret cookie, the request compresses better and gets shorter.
Guessing the cookie one character at a time and watching the length reveals it.
"""
from aes import cbc_encrypt, ctr
from deflate import compress
from lib import Rng, pkcs7_pad

SESSION_ID = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
# Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
# bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
SHIFTERS = "".join(chr(144 + (i * 37 % 112 if i < 112 else ((i - 112) * 41 + 3) % 112)) for i in range(128))
PROBE = "~"   # a character that cannot be the next cookie character: the size of a wrong guess
MAX_LEN = 64


def request(payload: str) -> bytes:
    return (f"POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid={SESSION_ID}\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n{payload}").encode("latin-1")


def make_oracle(rng: Rng, mode: str):
    calls = [0]

    def oracle(payload: str) -> int:
        calls[0] += 1
        packed = compress(request(payload))
        key = rng.bytes(16)                       # a fresh key and IV for every request
        if mode == "stream":
            return len(ctr(key, 0, packed))
        return len(cbc_encrypt(key, rng.bytes(16), pkcs7_pad(packed)))

    return oracle, calls


def recover(oracle) -> tuple[str, list[dict]]:
    """Recovers the cookie one character at a time; returns it with one trace entry per character."""
    known, steps = "", []
    while len(known) < MAX_LEN:
        base = "sessionid=" + known
        winner, previous = "", -1
        for shift in range(len(SHIFTERS)):
            pad = SHIFTERS[:shift]
            wrong = oracle(pad + base + PROBE)
            crossed, previous = wrong > previous, wrong
            if not crossed:
                continue          # a wrong guess still fits in the same number of blocks: no signal here
            # A wrong guess has just spilled into a new byte or block; the right one may still fit.
            sizes = [oracle(pad + base + c) for c in ALPHABET]
            low = min(sizes)
            if low < wrong and sizes.count(low) == 1:
                winner = ALPHABET[sizes.index(low)]
                break
        if not winner:
            break                                  # nothing stands out: the cookie has ended
        known += winner
        steps.append({"pos": len(known) - 1, "char": winner, "shift": shift, "size": low, "wrong_size": wrong})
        if winner == "=" and len(known) % 4 == 0:  # base64 padding marks the end
            break
    return known, steps


def solve():
    rng = Rng(51)
    results = {}
    for mode in ("stream", "cbc"):
        oracle, calls = make_oracle(rng, mode)
        found, steps = recover(oracle)
        results[mode] = {"recovered": found, "correct": found == SESSION_ID, "queries": calls[0], "steps": steps}

    return results["stream"]["recovered"], {
        "request_len": len(request("")),
        "compressed_len": len(compress(request(""))),
        "alphabet": len(ALPHABET),
        "stream": results["stream"],
        "cbc": results["cbc"],
    }
