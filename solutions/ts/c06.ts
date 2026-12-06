/**
 * Challenge 6 — Break repeating-key XOR (Vigenère).
 *
 * 1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
 * 2. Each column is a single-byte XOR and is broken as in challenge 3.
 */
import {
  bestSingle, fromUtf8, hamming, readBase64, toHex, toUtf8, xorRepeat, type Solution,
} from "./lib.ts";

/** Average Hamming distance per byte, multiplied by 1000 (an integer). */
function keysizeDistance(ct: Uint8Array, size: number): number {
  const blocks = Math.floor(ct.length / size);
  let total = 0;
  for (let i = 0; i < blocks - 1; i++) {
    total += hamming(ct.subarray(i * size, (i + 1) * size),
                     ct.subarray((i + 1) * size, (i + 2) * size));
  }
  return Math.floor((total * 1000) / ((blocks - 1) * size));
}

export function solve(): Solution {
  const ct = readBase64("data/6.txt");

  const keysizes: { size: number; distance: number }[] = [];
  for (let size = 2; size <= 40; size++) {
    keysizes.push({ size, distance: keysizeDistance(ct, size) });
  }
  // On equal distances the smaller length wins.
  const { size } = keysizes.reduce((min, k) => (k.distance < min.distance ? k : min));

  const key_bytes: { pos: number; key: number; score: number }[] = [];
  for (let pos = 0; pos < size; pos++) {
    const [key, score] = bestSingle(ct.filter((_, i) => i % size === pos));
    key_bytes.push({ pos, key, score });
  }
  const keyRaw = Uint8Array.from(key_bytes, (k) => k.key);
  const key = toUtf8(keyRaw);
  const plaintext = toUtf8(xorRepeat(ct, keyRaw));

  return [key, {
    hamming_test: hamming(fromUtf8("this is a test"), fromUtf8("wokka wokka!!!")),
    ciphertext: toHex(ct),
    keysizes,
    keysize: size,
    key_bytes,
    key,
    plaintext,
  }];
}
