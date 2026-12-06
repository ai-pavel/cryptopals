"""Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48."""
from bigmath import ceil_div, from_bytes, rsa_decrypt, to_bytes
from lib import Rng


def pkcs1_pad(rng: Rng, message: bytes, size: int) -> bytes:
    """00 02 <non-zero random bytes> 00 <message>, `size` bytes in total."""
    filler = bytearray()
    while len(filler) < size - 3 - len(message):
        b = rng.bytes(1)[0]
        if b:
            filler.append(b)
    return b"\x00\x02" + bytes(filler) + b"\x00" + message


def make_oracle(key: dict):
    """The server's leak: does the decryption start with 00 02? Also counts the queries."""
    size = (key["n"].bit_length() + 7) // 8
    low = 2 << (8 * (size - 2))        # 2B
    high = 3 << (8 * (size - 2))       # 3B
    calls = [0]

    def conforming(c: int) -> bool:
        calls[0] += 1
        return low <= rsa_decrypt(key, c) < high

    return conforming, calls


def attack(n: int, e: int, c: int, conforming) -> tuple[int, list[dict]]:
    """Returns the padded plaintext as a number and one trace entry per round."""
    size = (n.bit_length() + 7) // 8
    b = 1 << (8 * (size - 2))
    intervals = [(2 * b, 3 * b - 1)]
    steps = []
    s, i = 0, 1

    def works(s: int) -> bool:
        return conforming(c * pow(s, e, n) % n)

    while True:
        if i == 1:                                   # step 2a: the first multiplier, from n / 3B up
            phase, s = "2a", ceil_div(n, 3 * b)
            while not works(s):
                s += 1
        elif len(intervals) > 1:                     # step 2b: several intervals left, keep counting up
            phase, s = "2b", s + 1
            while not works(s):
                s += 1
        else:                                        # step 2c: one interval, jump straight to good candidates
            phase = "2c"
            lo, hi = intervals[0]
            r = ceil_div(2 * (hi * s - 2 * b), n)
            found = False
            while not found:
                s = ceil_div(2 * b + r * n, hi)
                while s <= (3 * b - 1 + r * n) // lo:
                    if works(s):
                        found = True
                        break
                    s += 1
                r += 1

        # Step 3: every interval is narrowed by what the new multiplier tells us.
        merged = []
        for lo, hi in intervals:
            for r in range(ceil_div(lo * s - 3 * b + 1, n), (hi * s - 2 * b) // n + 1):
                new_lo = max(lo, ceil_div(2 * b + r * n, s))
                new_hi = min(hi, (3 * b - 1 + r * n) // s)
                if new_lo <= new_hi:
                    merged.append((new_lo, new_hi))
        merged.sort()
        intervals = []
        for lo, hi in merged:                        # union of overlapping intervals
            if intervals and lo <= intervals[-1][1] + 1:
                intervals[-1] = (intervals[-1][0], max(intervals[-1][1], hi))
            else:
                intervals.append((lo, hi))

        width = sum(hi - lo for lo, hi in intervals)
        steps.append({"round": i, "phase": phase, "s_bits": s.bit_length(),
                      "intervals": len(intervals), "width_bits": width.bit_length()})
        if len(intervals) == 1 and intervals[0][0] == intervals[0][1]:
            return intervals[0][0], steps
        i += 1


def unpad(m: int, size: int) -> bytes:
    block = to_bytes(m).rjust(size, b"\x00")
    return block[block.index(b"\x00", 2) + 1:]


def run(seed: int, prime_bits: int, message: bytes) -> tuple[str, dict]:
    from bigmath import rsa_keygen
    rng = Rng(seed)
    key = rsa_keygen(rng, bits=prime_bits)
    n, e = key["n"], key["e"]
    size = (n.bit_length() + 7) // 8
    padded = pkcs1_pad(rng, message, size)
    c = pow(from_bytes(padded), e, n)

    conforming, calls = make_oracle(key)
    m, steps = attack(n, e, c, conforming)
    text = unpad(m, size).decode()
    return text, {
        "modulus_bits": n.bit_length(),
        "padded": padded.hex(),
        "steps": steps,
        "rounds": len(steps),
        "queries": calls[0],
        "max_intervals": max(s["intervals"] for s in steps),
        "recovered_block": to_bytes(m).rjust(size, b"\x00").hex(),
        "message": text,
        "correct": to_bytes(m).rjust(size, b"\x00") == padded,
    }
