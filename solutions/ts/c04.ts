/** Challenge 4 — Detect single-character XOR: find the one encrypted line. */
import { bestSingle, fromHex, readLines, toUtf8, xorSingle, type Solution } from "./lib.ts";

export function solve(): Solution {
  const lines = readLines("data/4.txt");
  const per_line: { line: number; key: number; score: number }[] = [];
  let win = 0;
  lines.forEach((line, i) => {
    const [key, score] = bestSingle(fromHex(line));
    per_line.push({ line: i + 1, key, score });
    if (score > per_line[win].score) win = i;
  });
  const { key } = per_line[win];
  const plaintext = toUtf8(xorSingle(fromHex(lines[win]), key));
  return [plaintext, {
    per_line,
    winner: { line: win + 1, key, ciphertext: lines[win], plaintext },
  }];
}
