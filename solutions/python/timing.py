"""A simulated server with a timing leak, shared by challenges 31 and 32.

Instead of a real web server and real sleeping, the server reports how long the request "took" on
a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
the same as against a real server, but the run is instant and identical in every language.
"""
from hashes import hmac_sha1
from lib import Rng

BASE_US = 1000       # fixed cost of a request, microseconds
JITTER_US = 2000     # network and scheduling noise: uniform 0..JITTER_US


class Server:
    def __init__(self, seed: int, delay_us: int, file: bytes):
        rng = Rng(seed)
        self.rng = rng
        self.delay_us = delay_us
        self.expected = hmac_sha1(rng.bytes(16), file)   # the valid signature, never sent to the client
        self.requests = 0
        self.clock_us = 0   # total virtual time spent waiting for answers

    def request(self, signature: bytes) -> tuple[bool, int]:
        """Returns (HTTP 200?, elapsed microseconds). The comparison stops at the first wrong byte."""
        self.requests += 1
        elapsed = BASE_US + self.rng.randint(0, JITTER_US)
        ok = True
        for a, b in zip(self.expected, signature):
            elapsed += self.delay_us          # the "sleep" after each byte comparison
            if a != b:
                ok = False
                break
        self.clock_us += elapsed
        return ok, elapsed


def attack(server: Server, rounds: int) -> tuple[bytes, list[dict]]:
    """Recovers the signature byte by byte: the right byte makes the request slower.

    Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
    says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
    """
    known = bytearray(20)
    steps = []
    for pos in range(20):
        totals, accepted = [], -1
        for guess in range(256):
            known[pos] = guess
            total = 0
            for _ in range(rounds):
                ok, elapsed = server.request(bytes(known))
                total += elapsed
                if ok and accepted < 0:
                    accepted = guess
            totals.append(total)
        best = max(range(256), key=lambda g: (totals[g], -g))   # slowest; ties go to the smaller byte
        if accepted >= 0:
            best = accepted
        runner_up = max(t for g, t in enumerate(totals) if g != best)
        known[pos] = best
        steps.append({"pos": pos, "byte": best, "total_us": totals[best],
                      "margin_us": totals[best] - runner_up, "totals": totals})
    return bytes(known), steps
