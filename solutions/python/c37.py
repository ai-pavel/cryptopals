"""Challenge 37 — Break SRP with a zero key.

The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
S is 0 no matter what the password is, so the client can compute the proof without knowing it.
"""
from bigmath import hexnum, hmac_sha256, sha256
from lib import Rng
from srp import N, Server, dec

PASSWORD = b"correct horse battery staple"


def solve():
    rng = Rng(37)
    server = Server(rng, PASSWORD)
    cases = []
    for name, big_a in (("0", 0), ("N", N), ("2N", 2 * N)):
        salt, _ = server.hello(big_a)
        proof = hmac_sha256(sha256(dec(0)), salt)   # we know S will be 0
        ok = server.check(proof)
        cases.append({"A": name, "server_s": hexnum(server.s), "proof": proof.hex(), "ok": ok})
    return f"{sum(c['ok'] for c in cases)}/{len(cases)}", {"cases": cases}
