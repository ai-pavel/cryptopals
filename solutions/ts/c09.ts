/** Challenge 9 — Implement PKCS#7 padding. */
import { fromUtf8, pkcs7Pad, toHex, type Solution } from "./lib.ts";

const MESSAGE = "YELLOW SUBMARINE";

export function solve(): Solution {
  const message = fromUtf8(MESSAGE);
  const padded = toHex(pkcs7Pad(message, 20));
  // For the player: the same message cut to every length, padded to 16-byte blocks.
  const steps: { len: number; pad: number; padded: string }[] = [];
  for (let n = 0; n <= message.length; n++) {
    const out = pkcs7Pad(message.subarray(0, n), 16);
    steps.push({ len: n, pad: out.length - n, padded: toHex(out) });
  }
  return [padded, { message: MESSAGE, block_size: 20, padded, steps }];
}
