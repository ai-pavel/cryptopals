/** Challenge 2 — Fixed XOR. */
import { fromHex, toHex, type Solution } from "./lib.ts";

const A = "1c0111001f010100061a024b53535009181c";
const B = "686974207468652062756c6c277320657965";

export function solve(): Solution {
  const a = fromHex(A);
  const b = fromHex(B);
  const out = toHex(a.map((x, i) => x ^ b[i]));
  return [out, { a: A, b: B, out }];
}
