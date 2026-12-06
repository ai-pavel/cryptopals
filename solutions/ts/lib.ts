/** Shared primitives for the cryptopals solutions (TypeScript). */
import { readFileSync } from "node:fs";

/** A challenge result: the answer and the data for the visualization. */
export type Solution = [answer: string, data: Record<string, unknown>];

// English letter frequencies in per mille; the space is the most frequent character.
const FREQ: Record<string, number> = {
  a: 82, b: 15, c: 28, d: 43, e: 127, f: 22, g: 20, h: 61,
  i: 70, j: 2, k: 8, l: 40, m: 24, n: 67, o: 75, p: 19,
  q: 1, r: 60, s: 63, t: 91, u: 28, v: 10, w: 24, x: 2,
  y: 20, z: 1, " ": 130,
};
const PENALTY = -200; // non-printable byte

function byteScore(b: number): number {
  if (b === 10 || (b >= 32 && b <= 126)) {
    return FREQ[String.fromCharCode(b).toLowerCase()] ?? 0;
  }
  return PENALTY;
}

const BYTE_SCORE = Array.from({ length: 256 }, (_, b) => byteScore(b));

/** Integer measure of how English-like the data is, identical in every language. */
export function score(data: Uint8Array): number {
  let sum = 0;
  for (const b of data) sum += BYTE_SCORE[b];
  return sum;
}

export const fromHex = (hex: string): Uint8Array => Buffer.from(hex, "hex");
export const toHex = (data: Uint8Array): string => Buffer.from(data).toString("hex");
export const fromUtf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
export const toUtf8 = (data: Uint8Array): string => new TextDecoder().decode(data);

export function xorSingle(data: Uint8Array, key: number): Uint8Array {
  return data.map((b) => b ^ key);
}

export function xorRepeat(data: Uint8Array, key: Uint8Array): Uint8Array {
  return data.map((b, i) => b ^ key[i % key.length]);
}

/** Best single-byte key: [key, score]. On a tie the smaller key wins. */
export function bestSingle(data: Uint8Array): [key: number, score: number] {
  let bestKey = 0;
  let bestScore = score(data);
  for (let key = 1; key < 256; key++) {
    const s = score(xorSingle(data, key));
    if (s > bestScore) [bestKey, bestScore] = [key, s];
  }
  return [bestKey, bestScore];
}

function bitCount(x: number): number {
  let n = 0;
  for (; x; x &= x - 1) n++;
  return n;
}

export function hamming(a: Uint8Array, b: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < Math.min(a.length, b.length); i++) sum += bitCount(a[i] ^ b[i]);
  return sum;
}

export function readLines(path: string): string[] {
  return readFileSync(path, "utf8").split("\n").map((line) => line.trim()).filter(Boolean);
}

/** Reads a base64 file (newlines are ignored). */
export function readBase64(path: string): Uint8Array {
  return Buffer.from(readFileSync(path, "utf8"), "base64");
}
