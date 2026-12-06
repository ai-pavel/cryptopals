"""Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message)."""
from hashes import sha1
from lib import Rng

KEY = Rng(28).bytes(16)
MESSAGE = b"transfer 100 coins to alice"


def mac(message: bytes) -> bytes:
    return sha1(KEY + message)


def verify(message: bytes, tag: bytes) -> bool:
    return mac(message) == tag


def solve():
    tag = mac(MESSAGE)
    tampered = MESSAGE.replace(b"100", b"900")
    checks = [
        {"case": "original", "message": MESSAGE.decode(), "tag": tag.hex(), "valid": verify(MESSAGE, tag)},
        {"case": "tampered_message", "message": tampered.decode(), "tag": tag.hex(), "valid": verify(tampered, tag)},
        # Without the key the best an outsider can do is hash the message alone.
        {"case": "tag_without_key", "message": tampered.decode(), "tag": sha1(tampered).hex(),
         "valid": verify(tampered, sha1(tampered))},
    ]
    return tag.hex(), {
        "test_vector": {"input": "abc", "sha1": sha1(b"abc").hex(),
                        "expected": "a9993e364706816aba3e25717850c26c9cd0d89d"},
        "key_len": len(KEY),
        "checks": checks,
    }
