/** Challenge 5 — Implement repeating-key XOR. */
import { fromUtf8, toHex, xorRepeat, type Solution } from "./lib.ts";

const PLAINTEXT =
  "Burning 'em, if you ain't quick and nimble\n" +
  "I go crazy when I hear a cymbal";
const KEY = "ICE";

export function solve(): Solution {
  const ct = toHex(xorRepeat(fromUtf8(PLAINTEXT), fromUtf8(KEY)));
  return [ct, { plaintext: PLAINTEXT, key: KEY, ciphertext: ct }];
}
