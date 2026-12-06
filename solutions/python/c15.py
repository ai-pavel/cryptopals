"""Challenge 15 — PKCS#7 padding validation."""
from lib import pkcs7_unpad

CASES = [
    b"ICE ICE BABY\x04\x04\x04\x04",
    b"ICE ICE BABY\x05\x05\x05\x05",
    b"ICE ICE BABY\x01\x02\x03\x04",
    b"YELLOW SUBMARINE" + b"\x10" * 16,   # a whole block of padding is valid
    b"ICE ICE BABY!!!\x01",
    b"ICE ICE BABY\x00\x00\x00\x00",      # zero is never a valid padding byte
    b"ICE ICE BABY\x04\x04\x04",          # not a multiple of the block size
]


def solve():
    steps = []
    for case in CASES:
        try:
            stripped = pkcs7_unpad(case)
            steps.append({"input": case.hex(), "valid": True, "reason": "ok", "stripped": stripped.decode()})
        except ValueError as e:
            steps.append({"input": case.hex(), "valid": False, "reason": str(e), "stripped": ""})
    return steps[0]["stripped"], {"steps": steps}
