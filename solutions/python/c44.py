"""Challenge 44 — DSA nonce recovery from repeated nonce.

r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
"""
from bigmath import hexnum, invmod
from dsa import G, P, Q, fingerprint, key_from_nonce

Y = int(
    "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519"
    "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d"
    "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821", 16)
EXPECTED_FINGERPRINT = "ca8f6f7c66fa362d40760d135b763eb8527d3d52"


def read_signatures(path: str) -> list[dict]:
    items, cur = [], {}
    with open(path) as f:
        for line in f:
            name, _, value = line.rstrip("\n").partition(": ")
            cur[name] = value
            if name == "m":
                items.append({"msg": cur["msg"], "s": int(cur["s"]), "r": int(cur["r"]), "m": int(cur["m"], 16)})
                cur = {}
    return items


def solve():
    sigs = read_signatures("data/44.txt")

    # Group signatures by r; any group with two members shares a nonce.
    first_with_r, pairs = {}, []
    for i, sig in enumerate(sigs):
        if sig["r"] in first_with_r:
            pairs.append([first_with_r[sig["r"]], i])
        else:
            first_with_r[sig["r"]] = i

    i, j = pairs[0]
    a, b = sigs[i], sigs[j]
    k = (a["m"] - b["m"]) * invmod((a["s"] - b["s"]) % Q, Q) % Q
    x = key_from_nonce(a["m"], a["r"], a["s"], k)

    return fingerprint(x), {
        "signatures": [{"msg": s["msg"], "r": hexnum(s["r"]), "s": hexnum(s["s"]), "m": hexnum(s["m"])} for s in sigs],
        "pairs": pairs,
        "used": [i, j],
        "k": hexnum(k),
        "x": hexnum(x),
        "public_key_matches": pow(G, x, P) == Y,
        "fingerprint": fingerprint(x),
        "fingerprint_ok": fingerprint(x) == EXPECTED_FINGERPRINT,
    }
