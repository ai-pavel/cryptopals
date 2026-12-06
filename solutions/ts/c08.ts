/** Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away. */
import { readLines, type Solution } from "./lib.ts";

/** Splits a hex string into 16-byte blocks (32 characters). */
const splitBlocks = (line: string): string[] => line.match(/.{1,32}/g) ?? [];

export function solve(): Solution {
  const lines = readLines("data/8.txt");
  const per_line: { line: number; repeats: number }[] = [];
  let win = 0;
  lines.forEach((line, i) => {
    const blocks = splitBlocks(line);
    const repeats = blocks.length - new Set(blocks).size;
    per_line.push({ line: i + 1, repeats });
    if (repeats > per_line[win].repeats) win = i;
  });
  return [String(win + 1), {
    per_line,
    winner: { line: win + 1, blocks: splitBlocks(lines[win]) },
  }];
}
