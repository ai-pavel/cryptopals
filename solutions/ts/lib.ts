/** Shared primitives for the cryptopals solutions (TypeScript). */
import { createCipheriv, createDecipheriv } from "node:crypto";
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

export const concat = (...parts: Uint8Array[]): Uint8Array => Buffer.concat(parts);

/** Appends N bytes of value N so the length becomes a multiple of size (a full block if already aligned). */
export function pkcs7Pad(data: Uint8Array, size = 16): Uint8Array {
  const n = size - (data.length % size);
  return concat(data, new Uint8Array(n).fill(n));
}

/** Strips PKCS#7 padding; throws an Error if the padding is malformed. */
export function pkcs7Unpad(data: Uint8Array, size = 16): Uint8Array {
  if (data.length === 0 || data.length % size !== 0) throw new Error("bad_length");
  const n = data.at(-1)!;
  if (n === 0 || n > size) throw new Error("bad_value");
  if (!data.subarray(-n).every((b) => b === n)) throw new Error("mismatch");
  return data.subarray(0, -n);
}

export function blocks(data: Uint8Array, size = 16): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < data.length; i += size) out.push(data.subarray(i, i + size));
  return out;
}

/** The blocks of the data as hex strings, which (unlike byte arrays) compare by value. */
export const hexBlocks = (data: Uint8Array): string[] => blocks(data).map(toHex);

/** Number of 16-byte blocks that duplicate an earlier block. */
export function countRepeats(data: Uint8Array): number {
  const bs = hexBlocks(data);
  return bs.length - new Set(bs).size;
}

/** The AES transform of a single 16-byte block. */
export type BlockFn = (block: Uint8Array) => Uint8Array;

// node:crypto gives only the block transform (ECB on one block, no padding); the modes are ours.
export function blockEncryptor(key: Uint8Array): BlockFn {
  const aes = createCipheriv("aes-128-ecb", key, null).setAutoPadding(false);
  return (block) => aes.update(block);
}

export function blockDecryptor(key: Uint8Array): BlockFn {
  const aes = createDecipheriv("aes-128-ecb", key, null).setAutoPadding(false);
  return (block) => aes.update(block);
}

const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]);

export function ecbEncrypt(key: Uint8Array, data: Uint8Array): Uint8Array {
  return concat(...blocks(data).map(blockEncryptor(key)));
}

export function ecbDecrypt(key: Uint8Array, data: Uint8Array): Uint8Array {
  return concat(...blocks(data).map(blockDecryptor(key)));
}

/** CBC: each plaintext block is XORed with the previous ciphertext block before encryption. */
export function cbcEncrypt(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
  const encrypt = blockEncryptor(key);
  let prev = iv;
  return concat(...blocks(data).map((block) => (prev = encrypt(xor(block, prev)))));
}

export function cbcDecrypt(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Uint8Array {
  const decrypt = blockDecryptor(key);
  let prev = iv;
  return concat(...blocks(data).map((block) => {
    const pt = xor(decrypt(block), prev);
    prev = block;
    return pt;
  }));
}

/**
 * xorshift32: deterministic "randomness", so every language produces the same trace.
 *
 * The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
 */
export class Rng {
  private x: number;

  constructor(seed: number) {
    this.x = (seed ^ 0x9e3779b9) >>> 0 || 1;
  }

  u32(): number {
    let x = this.x;
    x ^= x << 13;
    x ^= x >>> 17; // an unsigned shift: bitwise operators work on signed 32-bit values
    x ^= x << 5;
    return (this.x = x >>> 0);
  }

  /** Uniform-ish integer in [lo, hi]. */
  randint(lo: number, hi: number): number {
    return lo + (this.u32() % (hi - lo + 1));
  }

  bytes(n: number): Uint8Array {
    return Uint8Array.from({ length: n }, () => (this.u32() >>> 16) & 0xff);
  }
}
