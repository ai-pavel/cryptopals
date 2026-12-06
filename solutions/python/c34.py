"""Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.

The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
so the "shared secret" is zero and the attacker can derive the same key.
"""
from bigmath import NIST_G, NIST_P
from dh import Party, open_sealed, seal
from lib import Rng

MESSAGE = b"Ice ice baby, too cold"


def solve():
    rng = Rng(34)
    p, g = NIST_P, NIST_G
    alice, bob = Party(rng), Party(rng)
    log = []

    # A -> M -> B: the attacker swaps A for p.
    big_a = alice.keygen(p, g)
    log.append({"from": "A", "to": "M", "what": "p, g, A", "note": "real_public"})
    log.append({"from": "M", "to": "B", "what": "p, g, p", "note": "replaced"})
    big_b = bob.keygen(p, g)
    bob.finish(p)
    # B -> M -> A: the attacker swaps B for p.
    log.append({"from": "B", "to": "M", "what": "B", "note": "real_public"})
    log.append({"from": "M", "to": "A", "what": "p", "note": "replaced"})
    alice.finish(p)

    # Both sides now hold s = 0; the attacker knows that without knowing a or b.
    packet_a = seal(rng, alice.s, MESSAGE)
    log.append({"from": "A", "to": "B", "what": "AES-CBC(msg) + iv", "note": "relayed"})
    seen_a = open_sealed(0, packet_a)
    packet_b = seal(rng, bob.s, open_sealed(bob.s, packet_a))
    log.append({"from": "B", "to": "A", "what": "AES-CBC(msg) + iv", "note": "relayed"})
    seen_b = open_sealed(0, packet_b)

    return seen_a.decode(), {
        "log": log,
        "public_differ": big_a != big_b,
        "s_alice": alice.s,
        "s_bob": bob.s,
        "packet_a": packet_a.hex(),
        "packet_b": packet_b.hex(),
        "attacker_reads_a": seen_a.decode(),
        "attacker_reads_b": seen_b.decode(),
        "echo_received": open_sealed(alice.s, packet_b).decode(),
    }
