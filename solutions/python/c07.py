"""Challenge 7 — AES in ECB mode: every block is decrypted independently."""
import base64

from aes import ecb_decrypt

KEY = "YELLOW SUBMARINE"


def solve():
    with open("data/7.txt") as f:
        ct = base64.b64decode(f.read())
    padded = ecb_decrypt(KEY.encode(), ct)
    plaintext = padded[:-padded[-1]].decode()  # strip PKCS#7
    blocks = [{"ciphertext": ct[i:i + 16].hex(), "plaintext": padded[i:i + 16].hex()}
              for i in range(0, len(ct), 16)]
    return plaintext.split("\n")[0], {"key": KEY, "blocks": blocks, "plaintext": plaintext}
