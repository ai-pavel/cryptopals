/**
 * Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
 *
 * The point addition formulas never use the curve's b. If Alice does not check that the point she
 * receives is on her curve, we can send points from other curves (same a, different b) that have
 * small-order subgroups, learn her secret modulo each small order, and combine the residues.
 */
import {
  bitLength, crt, EC_B as B, EC_G as G, EC_N as N, ecAdd, ecMul, equal, fromUtf8, hexnum, hmacSha256, onCurve,
  randBelow, randomPoint, Rng, samePoint, smallFactors, type Point, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("crazy flamboyant for the rap enjoyment");
// Curves that differ from ours only in b, with the number of points on each (given in the statement).
const WEAK_CURVES: [b: bigint, order: bigint][] = [
  [210n, 233970423115425145550826547352470124412n],
  [504n, 233970423115425145544350131142039591210n],
  [727n, 233970423115425145545378039958152057148n],
];

/** HMAC-SHA256 keyed by the point written as decimal text. */
const mac = (point: Point, message: Uint8Array): Uint8Array =>
  hmacSha256(fromUtf8(point === null ? "O" : `${point[0]},${point[1]}`), message);

export function solve(): Solution {
  const rng = new Rng(59);

  // A normal handshake works: both sides derive the same point.
  const aSecret = 1n + randBelow(rng, N - 1n);
  const bSecret = 1n + randBelow(rng, N - 1n);
  const handshakeOk = samePoint(ecMul(aSecret, ecMul(bSecret, G)), ecMul(bSecret, ecMul(aSecret, G)));

  // Alice answers any point with a MAC keyed by secret * point; she never validates the point.
  const secret = 1n + randBelow(rng, N - 1n);
  let queries = 0;
  const alice = (point: Point): Uint8Array => {
    queries++;
    return mac(ecMul(secret, point), MESSAGE);
  };

  const residues: bigint[] = [];
  const moduli: bigint[] = [];
  const steps: Record<string, unknown>[] = [];
  let product = 1n;
  for (const [b, order] of WEAK_CURVES) {
    for (const r of smallFactors(order)) {
      if (r === 2 || moduli.includes(BigInt(r)) || product > N) continue;
      let h: Point = null;
      while (h === null) h = ecMul(order / BigInt(r), randomPoint(rng, b)); // a point of order r on the weak curve
      const tag = alice(h);
      let k: Point = null;
      let residue = 0;
      for (; !equal(mac(k, MESSAGE), tag); residue++) k = ecAdd(k, h); // k runs through 0*h, 1*h, 2*h, ...
      residues.push(BigInt(residue));
      moduli.push(BigInt(r));
      product *= BigInt(r);
      steps.push({
        b: Number(b), r, x: hexnum(h[0]), on_real_curve: onCurve(h), on_weak_curve: onCurve(h, b), residue,
      });
    }
  }

  const [x, modulus] = crt(residues, moduli);
  return [hexnum(x), {
    base_order_is_n: ecMul(N, G) === null,
    handshake_ok: handshakeOk,
    real_b: Number(B),
    steps,
    queries,
    modulus_bits: bitLength(modulus),
    n_bits: bitLength(N),
    secret: hexnum(x),
    correct: x === secret,
  }];
}
