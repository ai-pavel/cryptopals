/**
 * Challenge 39 — Implement RSA.
 *
 * Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
 * decryption are a single modular exponentiation each.
 */
import {
  fromBytes, fromUtf8, hexnum, invmod, modpow, Rng, rsaKeygen, toBytes, toUtf8, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("RSA is just modular exponentiation");

/** The rows of extended Euclid, for the visualization. */
function egcdSteps(a: bigint, b: bigint): { a: number; b: number; q: number; x: number }[] {
  const rows: { a: number; b: number; q: number; x: number }[] = [];
  let [x0, x1] = [1n, 0n];
  while (b) {
    const q = a / b;
    rows.push({ a: Number(a), b: Number(b), q: Number(q), x: Number(x0) });
    [a, b] = [b, a - q * b];
    [x0, x1] = [x1, x0 - q * x1];
  }
  rows.push({ a: Number(a), b: 0, q: 0, x: Number(x0) });
  return rows;
}

export function solve(): Solution {
  // A toy key from a prime table, small enough to follow by hand.
  const [p, q, e] = [71n, 89n, 3n];
  const [n, et] = [p * q, (p - 1n) * (q - 1n)];
  const d = invmod(e, et);
  const toy = { p, q, n, et, e, d, m: 42n, c: modpow(42n, e, n), back: modpow(modpow(42n, e, n), d, n) };
  const small = Object.fromEntries(Object.entries(toy).map(([k, v]) => [k, Number(v)]));

  // A real-sized key: two 256-bit primes.
  const key = rsaKeygen(new Rng(39));
  const m = fromBytes(MESSAGE);
  const c = modpow(m, key.e, key.n);
  const back = toUtf8(toBytes(modpow(c, key.d, key.n)));

  return [back, {
    invmod_check: { a: 17, m: 3120, result: Number(invmod(17n, 3120n)), expected: 2753 },
    egcd: egcdSteps(17n, 3120n),
    small,
    big: {
      p: hexnum(key.p), q: hexnum(key.q), n: hexnum(key.n), e: 3,
      d: hexnum(key.d), m: hexnum(m), c: hexnum(c),
    },
    decrypted: back,
  }];
}
