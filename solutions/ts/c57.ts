/**
 * Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
 *
 * The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
 * "public key" of small order r, his answer depends only on his secret modulo r, which we can find
 * by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
 */
import { bitLength, Bob, confine, hexnum, Rng, smallFactors, type Solution } from "./lib.ts";

const P = 7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771n;
const G = 4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143n;
const Q = 236234353446506858198510045061214171961n;

export function solve(): Solution {
  const rng = new Rng(57);
  const bob = new Bob(rng, P, G, Q);
  const factors = smallFactors((P - 1n) / Q);
  const [x, modulus, steps] = confine(rng, bob, P, factors, Q);
  return [hexnum(x), {
    q_bits: bitLength(Q),
    factors,
    steps,
    modulus_bits: bitLength(modulus),
    queries: bob.queries,
    mac_checks: steps.reduce((sum, s) => sum + s.tries, 0),
    secret: hexnum(x),
    correct: x === bob.secret,
  }];
}
