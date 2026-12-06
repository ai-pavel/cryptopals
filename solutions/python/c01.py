"""Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand)."""

INPUT = ("49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f"
         "6e6f7573206d757368726f6f6d")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def base64_encode(data: bytes) -> str:
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk + bytes(3 - len(chunk)), "big")  # 24 bits
        chars = [ALPHABET[(n >> shift) & 63] for shift in (18, 12, 6, 0)]
        for j in range(len(chunk) + 1, 4):  # '=' padding
            chars[j] = "="
        out += chars
    return "".join(out)


def solve():
    raw = bytes.fromhex(INPUT)
    b64 = base64_encode(raw)
    return b64, {"input_hex": INPUT, "base64": b64}
