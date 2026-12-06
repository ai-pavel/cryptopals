"""Challenge 13 — ECB cut-and-paste.

ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
We build a block that decrypts to "admin" + padding and paste it after "...&role=".
"""
from aes import ecb_decrypt, ecb_encrypt
from lib import Rng, blocks, pkcs7_pad, pkcs7_unpad

KEY = Rng(13).bytes(16)


def parse_kv(text: str) -> dict:
    return dict(pair.split("=", 1) for pair in text.split("&"))


def profile_for(email: str) -> str:
    email = email.replace("&", "").replace("=", "")  # eat the metacharacters
    return f"email={email}&uid=10&role=user"


def oracle(email: str) -> bytes:
    return ecb_encrypt(KEY, pkcs7_pad(profile_for(email).encode()))


def step(title: str, email: str, take: list[int]) -> dict:
    """One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`."""
    padded = pkcs7_pad(profile_for(email).encode())
    return {"title": title, "email_hex": email.encode().hex(),
            "plain": [b.hex() for b in blocks(padded)],
            "cipher": [b.hex() for b in blocks(oracle(email))], "take": take}


def solve():
    # "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
    email_a = "foo12@bar.com"
    # 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
    email_b = "A" * 10 + pkcs7_pad(b"admin").decode()

    a, b = step("prefix", email_a, [0, 1]), step("admin", email_b, [1])
    forged = bytes.fromhex(a["cipher"][0] + a["cipher"][1] + b["cipher"][1])

    decrypted = pkcs7_unpad(ecb_decrypt(KEY, forged)).decode()
    profile = parse_kv(decrypted)
    return profile["role"], {
        "steps": [a, b],
        "forged": [x.hex() for x in blocks(forged)],
        "decrypted": decrypted,
        "profile": profile,
    }
