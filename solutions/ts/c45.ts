/**
 * Challenge 45 — DSA parameter tampering.
 *
 * If an attacker may choose the generator g, signatures stop meaning anything:
 * g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
 * g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
 */
import {
  DSA_P as P, DSA_Q as Q, dsaDigest, dsaSign, dsaVerify, fromUtf8, hexnum, invmod, modpow, randBelow, Rng,
  type Solution,
} from "./lib.ts";

const MESSAGES = ["Hello, world", "Goodbye, world"];
const DIGESTS = MESSAGES.map((m) => dsaDigest(fromUtf8(m)));

export function solve(): Solution {
  const rng = new Rng(45);
  const x = 1n + randBelow(rng, Q - 1n);
  const k = 1n + randBelow(rng, Q - 1n);

  // g = 0: the public key and every r collapse to 0.
  const g0 = 0n;
  const y0 = modpow(g0, x, P);
  const [r0, s0] = dsaSign(x, DIGESTS[0], k, g0, false);
  const zero = {
    y: hexnum(y0), r: hexnum(r0), s: hexnum(s0),
    accepts: DIGESTS.map((h) => dsaVerify(y0, h, r0, s0, g0, false)),
    strict_accepts: DIGESTS.map((h) => dsaVerify(y0, h, r0, s0, g0)),
  };

  // g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
  const g1 = P + 1n;
  const y1 = modpow(g1, x, P);
  const z = 1n + randBelow(rng, Q - 1n);
  const r1 = modpow(y1, z, P) % Q;
  const s1 = (r1 * invmod(z, Q)) % Q;
  const one = {
    y: hexnum(y1), z: hexnum(z), r: hexnum(r1), s: hexnum(s1),
    accepts: DIGESTS.map((h) => dsaVerify(y1, h, r1, s1, g1)),
  };

  const forged = [...zero.accepts, ...one.accepts].filter(Boolean).length;
  return [`${forged}/4`, { messages: MESSAGES, g_zero: zero, g_p_plus_1: one }];
}
