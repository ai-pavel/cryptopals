"""Challenge 58 — Pollard's Method for Catching Kangaroos.

When a discrete logarithm is known to lie in an interval, it can be found in about the square
root of the interval's size. Combined with the residues from small-subgroup confinement, this
recovers a secret even when the small subgroups reveal only part of it.
"""
from bigmath import hexnum
from lib import Rng
from subgroup import Bob, confine, kangaroo, small_factors

P = 11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623
Q = 335062023296420808191071248367701059461
G = 622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357
Y_20 = 7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119
Y_40 = 9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733


def solve():
    # The two sample targets from the statement.
    samples = []
    for bits, y in ((20, Y_20), (40, Y_40)):
        run = kangaroo(P, G, y, 0, 1 << bits)
        run.update(range_bits=bits, correct=pow(G, run["index"], P) == y)
        samples.append(run)

    # Bob again: the small subgroups give only x mod r this time.
    rng = Rng(58)
    bob = Bob(rng, P, G, Q)
    n, r, steps = confine(rng, bob, P, small_factors((P - 1) // Q), enough=Q)
    # x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
    y_shifted = bob.public * pow(G, Q - n, P) % P
    run = kangaroo(P, pow(G, r, P), y_shifted, 0, (Q - 1) // r)
    x = n + run["index"] * r

    return hexnum(x), {
        "samples": samples,
        "steps": steps,
        "known_bits": r.bit_length(),
        "q_bits": Q.bit_length(),
        "residue": hexnum(n),
        "range_bits": ((Q - 1) // r).bit_length(),
        "kangaroo": {"k": run["k"], "tame_steps": run["tame_steps"], "wild_steps": run["wild_steps"],
                     "m": hexnum(run["index"])},
        "secret": hexnum(x),
        "correct": x == bob.secret,
    }
