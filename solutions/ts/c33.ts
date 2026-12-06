/**
 * Challenge 33 — Implement Diffie-Hellman.
 *
 * Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
 * value to your own secret gives the same number on both sides.
 */
import { hexnum, modpow, NIST_G, NIST_P, randBelow, Rng, sha1, toBytes, toHex, type Solution } from "./lib.ts";

type Exchange = Record<"p" | "g" | "a" | "b" | "A" | "B" | "s_alice" | "s_bob", bigint>;

function exchange(rng: Rng, p: bigint, g: bigint): Exchange {
  const a = randBelow(rng, p);
  const b = randBelow(rng, p);
  const bigA = modpow(g, a, p);
  const bigB = modpow(g, b, p);
  return { p, g, a, b, A: bigA, B: bigB, s_alice: modpow(bigB, a, p), s_bob: modpow(bigA, b, p) };
}

/** Converts every field for the trace: bigint is not valid JSON. */
function mapValues<T>(ex: Exchange, f: (v: bigint) => T): Record<string, T> {
  return Object.fromEntries(Object.entries(ex).map(([k, v]) => [k, f(v)]));
}

export function solve(): Solution {
  const rng = new Rng(33);
  const small = exchange(rng, 37n, 5n);
  const big = exchange(rng, NIST_P, NIST_G);
  const key = toHex(sha1(toBytes(big.s_alice)).subarray(0, 16)); // 128 bits of key material from the shared secret
  return [key, {
    small: mapValues(small, Number),
    big: mapValues(big, hexnum),
    match: small.s_alice === small.s_bob && big.s_alice === big.s_bob,
    key,
  }];
}
