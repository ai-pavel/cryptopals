/**
 * Challenge 40 — Implement an E=3 RSA Broadcast attack.
 *
 * The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
 * The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
 */
import {
  fromBytes, fromUtf8, hexnum, icbrt, invmod, modpow, Rng, rsaKeygen, toBytes, toUtf8, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("The same secret sent to three friends");

export function solve(): Solution {
  const rng = new Rng(40);
  const m = fromBytes(MESSAGE);
  const keys = [rsaKeygen(rng), rsaKeygen(rng), rsaKeygen(rng)];
  const captured = keys.map((k) => ({ n: k.n, c: modpow(m, 3n, k.n) })); // all the attacker sees

  // CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
  const bigN = captured[0].n * captured[1].n * captured[2].n;
  const terms: string[] = [];
  let total = 0n;
  for (const item of captured) {
    const ms = bigN / item.n;
    const term = item.c * ms * invmod(ms, item.n);
    terms.push(hexnum(term % bigN));
    total += term;
  }
  const cube = total % bigN; // equals m^3 exactly, because m^3 < n0 * n1 * n2
  const root = icbrt(cube);

  const text = toUtf8(toBytes(root));
  return [text, {
    captured: captured.map((i) => ({ n: hexnum(i.n), c: hexnum(i.c) })),
    terms,
    cube: hexnum(cube),
    root: hexnum(root),
    exact: root ** 3n === cube,
    message: text,
  }];
}
