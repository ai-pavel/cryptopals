"""Challenge 36 — Implement Secure Remote Password (SRP).

The server proves nothing about the password it does not already store, and an eavesdropper sees
only values that do not allow an offline guess. Both sides must arrive at the same secret S.
"""
from bigmath import hexnum, rand_below
from lib import Rng
from srp import G, N, Server, client_proof

EMAIL = "alice@example.com"
PASSWORD = b"correct horse battery staple"


def login(rng: Rng, server: Server, password: bytes) -> dict:
    a = rand_below(rng, N)
    big_a = pow(G, a, N)
    salt, big_b = server.hello(big_a)
    proof, s = client_proof(salt, password, a, big_a, big_b)
    ok = server.check(proof)
    return {"A": hexnum(big_a), "B": hexnum(big_b), "salt": salt.hex(), "proof": proof.hex(),
            "client_s": hexnum(s), "server_s": hexnum(server.s), "ok": ok}


def solve():
    rng = Rng(36)
    server = Server(rng, PASSWORD)
    good = login(rng, server, PASSWORD)
    bad = login(rng, server, b"wrong password")
    return "OK" if good["ok"] and not bad["ok"] else "FAIL", {
        "email": EMAIL,
        "verifier": hexnum(server.v),
        "good": good,
        "bad": bad,
    }
