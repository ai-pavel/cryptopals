"""Challenge 50 — Hashing with CBC-MAC.

With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
We write the new script, then add one "glue" block that steers the chain back into the state
the original script starts from, and append the original script after it.
"""
from aes import cbc_encrypt
from lib import blocks, pkcs7_pad

KEY = b"YELLOW SUBMARINE"
ORIGINAL = b"alert('MZA who was that?');\n"
TARGET = "296b8d7cb78a243dda4d0a61d33bbdd1"
PAYLOAD = b"alert('Ayo, the Wu is back!');//"
LINE_BREAKERS = {0x0A, 0x0D, 0xE2}   # LF, CR and the lead byte of U+2028/U+2029 would end the comment


def cbc_mac(message: bytes) -> bytes:
    return cbc_encrypt(KEY, bytes(16), pkcs7_pad(message))[-16:]


def solve():
    # The glue block lands inside a // comment, so it must not contain a line break.
    # Vary a counter in the comment until it does not.
    tries = 0
    while True:
        prefix = PAYLOAD + f"{tries:016d}".encode()          # exactly three blocks
        state = cbc_encrypt(KEY, bytes(16), prefix)[-16:]     # CBC state after the new script
        glue = bytes(a ^ b for a, b in zip(state, ORIGINAL[:16]))
        tries += 1
        if not LINE_BREAKERS & set(glue):
            break
    forged = prefix + glue + ORIGINAL[16:]

    mac = cbc_mac(forged)
    return mac.hex(), {
        "original": ORIGINAL.decode(),
        "original_mac": cbc_mac(ORIGINAL).hex(),
        "target": TARGET,
        "tries": tries,
        "forged_blocks": [b.hex() for b in blocks(forged)],
        "glue_block": len(prefix) // 16,
        "forged_mac": mac.hex(),
        "match": mac.hex() == TARGET,
    }
