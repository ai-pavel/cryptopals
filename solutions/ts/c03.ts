/** Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text. */
import { fromHex, score, toHex, toUtf8, xorSingle, type Solution } from "./lib.ts";

const INPUT = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";

export function solve(): Solution {
  const ct = fromHex(INPUT);
  const candidates: { key: number; score: number; text_hex: string }[] = [];
  let best = 0;
  for (let key = 0; key < 256; key++) {
    const text = xorSingle(ct, key);
    candidates.push({ key, score: score(text), text_hex: toHex(text) });
    if (candidates[key].score > candidates[best].score) best = key;
  }
  const plaintext = toUtf8(xorSingle(ct, best));
  return [plaintext, { ciphertext: INPUT, candidates, best_key: best, plaintext }];
}
