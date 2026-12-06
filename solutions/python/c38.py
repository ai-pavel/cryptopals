"""Challenge 38 — Offline dictionary attack on simplified SRP.

Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
"""
from bigmath import NIST_G, NIST_P, from_bytes, hexnum, hmac_sha256, rand_below, sha256
from lib import Rng, read_lines
from srp import dec, hash_int

N, G = NIST_P, NIST_G


def solve():
    rng = Rng(38)
    words = read_lines("data/38.txt")
    password = words[rng.randint(0, len(words) - 1)].encode()   # the victim's secret

    # The client talks to what it believes is the server.
    a = rand_below(rng, N)
    big_a = pow(G, a, N)
    # The attacker answers with values of its own choosing.
    salt = rng.bytes(16)
    b = rand_below(rng, N)
    big_b = pow(G, b, N)
    u = from_bytes(rng.bytes(16))
    # The client computes its proof from the password.
    x = hash_int(salt, password)
    s_client = pow(big_b, a + u * x, N)
    proof = hmac_sha256(sha256(dec(s_client)), salt)

    # Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
    steps, found = [], ""
    for word in words:
        x_guess = hash_int(salt, word.encode())
        s = pow(big_a * pow(G, x_guess * u, N), b, N)
        hit = hmac_sha256(sha256(dec(s)), salt) == proof
        steps.append({"word": word, "match": hit})
        if hit:
            found = word
            break

    return found, {
        "dictionary_size": len(words),
        "A": hexnum(big_a),
        "B": hexnum(big_b),
        "u": hexnum(u),
        "salt": salt.hex(),
        "proof": proof.hex(),
        "steps": steps,
        "password": found,
        "correct": found.encode() == password,
    }
