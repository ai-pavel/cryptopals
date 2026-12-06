/**
 * Challenge 58 — Pollard's Method for Catching Kangaroos.
 *
 * When a discrete logarithm is known to lie in an interval, it can be found in about the square
 * root of the interval's size. Combined with the residues from small-subgroup confinement, this
 * recovers a secret even when the small subgroups reveal only part of it.
 */
import { bitLength, Bob, confine, hexnum, kangaroo, modpow, Rng, smallFactors, type Solution } from "./lib.ts";

const P = 11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623n;
const Q = 335062023296420808191071248367701059461n;
const G = 622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357n;
const Y_20 = 7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119n;
const Y_40 = 9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733n;

export function solve(): Solution {
  // The two sample targets from the statement.
  const samples = ([[20, Y_20], [40, Y_40]] as const).map(([bits, y]) => {
    const run = kangaroo(P, G, y, 0n, 1n << BigInt(bits));
    return { ...run, index: Number(run.index), range_bits: bits, correct: modpow(G, run.index, P) === y };
  });

  // Bob again: the small subgroups give only x mod r this time.
  const rng = new Rng(58);
  const bob = new Bob(rng, P, G, Q);
  const [n, r, steps] = confine(rng, bob, P, smallFactors((P - 1n) / Q), Q);
  // x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
  const yShifted = (bob.public * modpow(G, Q - n, P)) % P;
  const run = kangaroo(P, modpow(G, r, P), yShifted, 0n, (Q - 1n) / r);
  const x = n + run.index * r;

  return [hexnum(x), {
    samples,
    steps,
    known_bits: bitLength(r),
    q_bits: bitLength(Q),
    residue: hexnum(n),
    range_bits: bitLength((Q - 1n) / r),
    kangaroo: { k: run.k, tame_steps: run.tame_steps, wild_steps: run.wild_steps, m: hexnum(run.index) },
    secret: hexnum(x),
    correct: x === bob.secret,
  }];
}
