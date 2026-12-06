/**
 * Challenge 46 — RSA parity oracle.
 *
 * The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
 * ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
 */
import {
  bitLength, equal, fromBytes, modpow, Rng, rsaDecrypt, rsaKeygen, toBytes, toHex, toUtf8, type Solution,
} from "./lib.ts";

const SECRET: Uint8Array = Buffer.from(
  "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==", "base64");
const KEEP_EVERY = 8; // the trace keeps every 8th of the 1024 steps

export function solve(): Solution {
  const key = rsaKeygen(new Rng(46), 512);
  const { n, e } = key;
  const isEven = (c: bigint): boolean => (rsaDecrypt(key, c) & 1n) === 0n;

  let c = modpow(fromBytes(SECRET), e, n);
  const double = modpow(2n, e, n);

  // The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
  let [lo, hi] = [0n, 1n];
  const bits = bitLength(n);
  const steps: { i: number; even: boolean; upper: string }[] = [];
  for (let i = 1; i <= bits; i++) {
    c = (c * double) % n;
    const even = isEven(c);
    [lo, hi] = [2n * lo, 2n * hi];
    if (even) hi -= 1n; // no wrap: the plaintext is in the lower half
    else lo += 1n;      // wrapped past n: the upper half
    if (i % KEEP_EVERY === 0 || i === bits) {
      steps.push({ i, even, upper: toHex(toBytes((n * hi) >> BigInt(i))) });
    }
  }

  const recovered = toBytes((n * hi) >> BigInt(bits));
  return [toUtf8(recovered), {
    bits,
    queries: bits,
    keep_every: KEEP_EVERY,
    steps,
    recovered: toUtf8(recovered),
    correct: equal(recovered, SECRET),
  }];
}
