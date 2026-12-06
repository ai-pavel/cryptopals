/**
 * Challenge 20 — Break fixed-nonce CTR statistically.
 *
 * Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
 * key is the keystream, and now every column has a sample from every line.
 */
import { bestColumnKey, ctr, readBase64Lines, Rng, toHex, toLatin1, type Solution } from "./lib.ts";

export function solve(): Solution {
  const key = new Rng(20).bytes(16);
  const plaintexts = readBase64Lines("data/20.txt");
  const ciphertexts = plaintexts.map((p) => ctr(key, 0, p));

  const width = Math.min(...ciphertexts.map((c) => c.length));
  const trueKeystream = ctr(key, 0, new Uint8Array(width)); // known only for scoring the result
  const keystream = new Uint8Array(width);
  const columns: { col: number; key: number; correct: boolean }[] = [];
  for (let col = 0; col < width; col++) {
    const k = bestColumnKey(Uint8Array.from(ciphertexts, (c) => c[col]), col === 0);
    keystream[col] = k;
    columns.push({ col, key: k, correct: k === trueKeystream[col] });
  }

  const recovered = ciphertexts.map((c) => c.subarray(0, width).map((b, i) => b ^ keystream[i]));
  return [toLatin1(recovered[0]), {
    lines: ciphertexts.length,
    width,
    longest: Math.max(...ciphertexts.map((c) => c.length)),
    columns,
    recovered: recovered.map(toHex),
    correct_columns: columns.filter((c) => c.correct).length,
  }];
}
