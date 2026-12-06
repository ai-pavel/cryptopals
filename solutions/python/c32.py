"""Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.

With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
not enough. Repeating each measurement and comparing the totals averages the noise away.
"""
from timing import Server, attack

FILE = b"foo"
DELAY_US = 500
ROUNDS = 80


def solve():
    # First show that the challenge 31 method (a single measurement) now fails.
    naive_server = Server(32, DELAY_US, FILE)
    naive, _ = attack(naive_server, rounds=1)
    naive_ok, _ = naive_server.request(naive)
    naive_prefix = 0
    while naive_prefix < 20 and naive[naive_prefix] == naive_server.expected[naive_prefix]:
        naive_prefix += 1

    server = Server(32, DELAY_US, FILE)
    signature, steps = attack(server, rounds=ROUNDS)
    ok, _ = server.request(signature)
    return signature.hex(), {
        "file": FILE.decode(),
        "delay_us": DELAY_US,
        "jitter_us": 2000,
        "naive": {"rounds": 1, "accepted": naive_ok, "correct_bytes": naive_prefix},
        "rounds": ROUNDS,
        "steps": steps,
        "requests": server.requests,
        "real_time_s": server.clock_us // 1_000_000,
        "signature": signature.hex(),
        "accepted": ok,
    }
