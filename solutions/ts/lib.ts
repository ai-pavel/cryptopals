/** Shared primitives for the cryptopals solutions (TypeScript). */
import { createCipheriv, createDecipheriv, createHash, createHmac } from "node:crypto";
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

export function bitCount(x: number): number {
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

export const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]);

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

export const equal = (a: Uint8Array, b: Uint8Array): boolean => Buffer.compare(a, b) === 0;
export const toLatin1 = (data: Uint8Array): string => Buffer.from(data).toString("latin1");

/** Decodes every non-empty line of a base64 file separately. */
export function readBase64Lines(path: string): Uint8Array[] {
  return readLines(path).map((line) => Buffer.from(line, "base64"));
}

/** CTR counter block = 64-bit little-endian nonce || 64-bit little-endian block number. */
export function counterBlock(nonce: number, block: number): Uint8Array {
  const out = Buffer.alloc(16);
  out.writeBigUInt64LE(BigInt(nonce), 0);
  out.writeBigUInt64LE(BigInt(block), 8);
  return out;
}

/** CTR: encrypt a running counter and XOR the result with the data. The same call decrypts. */
export function ctr(key: Uint8Array, nonce: number, data: Uint8Array): Uint8Array {
  const encrypt = blockEncryptor(key);
  return concat(...blocks(data).map((block, i) => xor(block, encrypt(counterBlock(nonce, i)))));
}

// How often each letter starts an English word, in per mille. Used for the first column of a text.
const FIRST_FREQ: Record<string, number> = {
  t: 160, a: 117, o: 76, i: 73, s: 67, w: 55, c: 52, b: 44, p: 43, h: 42,
  f: 40, m: 38, d: 32, r: 28, e: 28, l: 24, n: 23, g: 16, u: 12, k: 9,
  v: 8, y: 8, j: 5, q: 2, x: 1, z: 1,
};

/**
 * Score for bytes that each start a line: capital letters, weighted by word-initial frequency.
 *
 * XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
 * equally good keys under score(). Expecting capitals at the start of a line breaks the tie.
 */
export function scoreFirst(data: Uint8Array): number {
  let total = 0;
  for (const b of data) {
    if (b >= 65 && b <= 90) total += FIRST_FREQ[String.fromCharCode(b + 32)];
    else if (b >= 97 && b <= 122) total += FIRST_FREQ[String.fromCharCode(b)] >> 1;
    else total += BYTE_SCORE[b];
  }
  return total;
}

/** Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key. */
export function bestColumnKey(column: Uint8Array, first: boolean): number {
  const rate = first ? scoreFirst : score;
  let bestKey = 0;
  let bestScore = rate(column);
  for (let key = 1; key < 256; key++) {
    const s = rate(xorSingle(column, key));
    if (s > bestScore) [bestKey, bestScore] = [key, s];
  }
  return bestKey;
}

// MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.
// Bitwise operators give signed 32-bit results, so every value is made unsigned with `>>> 0`.
export const MT_N = 624;
const MT_M = 397;

/** The four tempering steps, returned one by one so they can be shown. */
export function temperStages(y: number): number[] {
  const y1 = (y ^ (y >>> 11)) >>> 0;
  const y2 = (y1 ^ ((y1 << 7) & 0x9d2c5680)) >>> 0;
  const y3 = (y2 ^ ((y2 << 15) & 0xefc60000)) >>> 0;
  const y4 = (y3 ^ (y3 >>> 18)) >>> 0;
  return [y1, y2, y3, y4];
}

export function temper(y: number): number {
  y ^= y >>> 11;
  y ^= (y << 7) & 0x9d2c5680;
  y ^= (y << 15) & 0xefc60000;
  return (y ^ (y >>> 18)) >>> 0;
}

/** Inverts the tempering steps in reverse order; returns each intermediate value. */
export function untemperStages(y: number): number[] {
  const y3 = (y ^ (y >>> 18)) >>> 0;                  // a shift by >= 16 undoes itself in one step
  const y2 = (y3 ^ ((y3 << 15) & 0xefc60000)) >>> 0;  // same for a left shift by 15 with this mask
  let y1 = y2;
  for (let i = 0; i < 4; i++) {                       // a 7-bit shift needs 32/7 rounds to propagate
    y1 = (y2 ^ ((y1 << 7) & 0x9d2c5680)) >>> 0;
  }
  let y0 = y1;
  for (let i = 0; i < 2; i++) y0 = (y1 ^ (y0 >>> 11)) >>> 0;  // an 11-bit shift needs 32/11 rounds
  return [y3, y2, y1, y0];
}

export const untemper = (y: number): number => untemperStages(y)[3];

export class MT19937 {
  readonly mt = new Uint32Array(MT_N); // the typed array keeps every word unsigned
  private index = MT_N;

  constructor(seed: number) {
    const mt = this.mt;
    mt[0] = seed;
    for (let i = 1; i < MT_N; i++) {
      const prev = mt[i - 1];
      mt[i] = Math.imul(1812433253, prev ^ (prev >>> 30)) + i; // imul: an exact 32-bit product
    }
  }

  /** A generator that continues from a full 624-word state (used to clone one). */
  static fromState(state: ArrayLike<number>): MT19937 {
    const gen = new MT19937(0);
    gen.mt.set(state);
    return gen;
  }

  private twist(): void {
    const mt = this.mt;
    for (let i = 0; i < MT_N; i++) {
      const y = (mt[i] & 0x80000000) | (mt[(i + 1) % MT_N] & 0x7fffffff);
      mt[i] = mt[(i + MT_M) % MT_N] ^ (y >>> 1) ^ (y & 1 ? 0x9908b0df : 0);
    }
    this.index = 0;
  }

  /** Next state word before tempering. */
  raw(): number {
    if (this.index >= MT_N) this.twist();
    return this.mt[this.index++];
  }

  next(): number {
    return temper(this.raw());
  }
}

/** n keystream bytes: each 32-bit output contributes 4 bytes, least significant first. */
export function mtKeystream(seed: number, n: number): Uint8Array {
  const gen = new MT19937(seed);
  const out = Buffer.alloc(Math.ceil(n / 4) * 4);
  for (let i = 0; i < n; i += 4) out.writeUInt32LE(gen.next(), i);
  return out.subarray(0, n);
}

export function mtCrypt(seed: number, data: Uint8Array): Uint8Array {
  return xor(data, mtKeystream(seed, data.length));
}

// SHA-1, MD4 and HMAC-SHA1, written from the specifications. Both hash functions can be resumed
// from a given internal state, which is what a length-extension attack needs.
// Bitwise operators give signed 32-bit results, so every word is made unsigned with `>>> 0`.
export const SHA1_INIT: readonly number[] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
export const MD4_INIT: readonly number[] = SHA1_INIT.slice(0, 4);

const rotl = (x: number, n: number): number => ((x << n) | (x >>> (32 - n))) >>> 0;

/** Splits bytes into 32-bit words: big-endian for SHA-1, little-endian for MD4. */
export function toWords(data: Uint8Array, bigEndian: boolean): number[] {
  const view = new DataView(data.buffer, data.byteOffset, data.length);
  return Array.from({ length: data.length >> 2 }, (_, i) => view.getUint32(i * 4, !bigEndian));
}

export function fromWords(words: readonly number[], bigEndian: boolean): Uint8Array {
  const out = new Uint8Array(words.length * 4);
  const view = new DataView(out.buffer);
  words.forEach((w, i) => view.setUint32(i * 4, w, !bigEndian));
  return out;
}

/** Merkle–Damgård padding for a message of totalLen bytes: 0x80, zeros, 64-bit bit length. */
export function mdPadding(totalLen: number, bigEndian: boolean): Uint8Array {
  const zeros = (55 - (totalLen % 64) + 64) % 64;
  // The bit length as two 32-bit halves: a 64-bit value does not fit bitwise arithmetic.
  const low = (totalLen * 8) >>> 0;
  const high = Math.floor(totalLen / 0x20000000);
  const length = fromWords(bigEndian ? [high, low] : [low, high], bigEndian);
  return concat(Uint8Array.of(0x80), new Uint8Array(zeros), length);
}

export function sha1Compress(state: readonly number[], block: Uint8Array): number[] {
  const w = toWords(block, true);
  for (let i = 16; i < 80; i++) w.push(rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1));
  let [a, b, c, d, e] = state;
  for (let i = 0; i < 80; i++) {
    let f: number;
    let k: number;
    if (i < 20) [f, k] = [(b & c) | (~b & d), 0x5a827999];
    else if (i < 40) [f, k] = [b ^ c ^ d, 0x6ed9eba1];
    else if (i < 60) [f, k] = [(b & c) | (b & d) | (c & d), 0x8f1bbcdc];
    else [f, k] = [b ^ c ^ d, 0xca62c1d6];
    [a, b, c, d, e] = [(rotl(a, 5) + f + e + k + w[i]) >>> 0, a, rotl(b, 30), c, d];
  }
  return [a, b, c, d, e].map((x, i) => (x + state[i]) >>> 0);
}

/** SHA-1 of data. With state/priorLen it continues a hash that already absorbed priorLen bytes. */
export function sha1(data: Uint8Array, state: readonly number[] = SHA1_INIT, priorLen = 0): Uint8Array {
  const padded = concat(data, mdPadding(priorLen + data.length, true));
  return fromWords(blocks(padded, 64).reduce(sha1Compress, state), true);
}

type Mix = (b: number, c: number, d: number) => number;

// The three MD4 rounds: mixing function, message word order, rotation amounts, additive constant.
const MD4_ROUNDS: [f: Mix, order: number[], shifts: number[], add: number][] = [
  [(b, c, d) => (b & c) | (~b & d),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [3, 7, 11, 19], 0],
  [(b, c, d) => (b & c) | (b & d) | (c & d),
    [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], [3, 5, 9, 13], 0x5a827999],
  [(b, c, d) => b ^ c ^ d,
    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15], [3, 9, 11, 15], 0x6ed9eba1],
];

export function md4Compress(state: readonly number[], block: Uint8Array): number[] {
  const x = toWords(block, false);
  let [a, b, c, d] = state;
  for (const [f, order, shifts, add] of MD4_ROUNDS) {
    const step = (a: number, b: number, c: number, d: number, i: number): number =>
      rotl((a + f(b, c, d) + x[order[i]] + add) >>> 0, shifts[i % 4]);
    for (let i = 0; i < 16; i += 4) {
      a = step(a, b, c, d, i);
      d = step(d, a, b, c, i + 1);
      c = step(c, d, a, b, i + 2);
      b = step(b, c, d, a, i + 3);
    }
  }
  return [a, b, c, d].map((v, i) => (v + state[i]) >>> 0);
}

export function md4(data: Uint8Array, state: readonly number[] = MD4_INIT, priorLen = 0): Uint8Array {
  const padded = concat(data, mdPadding(priorLen + data.length, false));
  return fromWords(blocks(padded, 64).reduce(md4Compress, state), false);
}

export function hmacSha1(key: Uint8Array, message: Uint8Array): Uint8Array {
  const padded = new Uint8Array(64);
  padded.set(key.length > 64 ? sha1(key) : key);
  const inner = sha1(concat(xorSingle(padded, 0x36), message));
  return sha1(concat(xorSingle(padded, 0x5c), inner));
}

// A simulated server with a timing leak, shared by challenges 31 and 32.
//
// Instead of a real web server and real sleeping, the server reports how long the request "took"
// on a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code
// is the same as against a real server, but the run is instant and identical in every language.
const BASE_US = 1000;          // fixed cost of a request, microseconds
export const JITTER_US = 2000; // network and scheduling noise: uniform 0..JITTER_US

export class TimingServer {
  private readonly rng: Rng;
  private readonly delayUs: number;
  /** The valid signature, never sent to the client. */
  readonly expected: Uint8Array;
  requests = 0;
  clockUs = 0; // total virtual time spent waiting for answers

  constructor(seed: number, delayUs: number, file: Uint8Array) {
    this.rng = new Rng(seed);
    this.delayUs = delayUs;
    this.expected = hmacSha1(this.rng.bytes(16), file);
  }

  /** Returns [HTTP 200?, elapsed microseconds]. The comparison stops at the first wrong byte. */
  request(signature: Uint8Array): [ok: boolean, elapsedUs: number] {
    this.requests++;
    let elapsed = BASE_US + this.rng.randint(0, JITTER_US);
    let ok = true;
    for (let i = 0; ok && i < Math.min(this.expected.length, signature.length); i++) {
      elapsed += this.delayUs; // the "sleep" after each byte comparison
      ok = this.expected[i] === signature[i];
    }
    this.clockUs += elapsed;
    return [ok, elapsed];
  }
}

/** One recovered signature byte: the winner, its lead, and the timing totals of all 256 guesses. */
export type TimingStep = {
  pos: number; byte: number; total_us: number; margin_us: number; totals: number[];
};

/**
 * Recovers the signature byte by byte: the right byte makes the request slower.
 *
 * Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
 * says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
 */
export function timingAttack(server: TimingServer, rounds: number): [Uint8Array, TimingStep[]] {
  const known = new Uint8Array(20);
  const steps: TimingStep[] = [];
  for (let pos = 0; pos < 20; pos++) {
    const totals: number[] = [];
    let accepted = -1;
    for (let guess = 0; guess < 256; guess++) {
      known[pos] = guess;
      let total = 0;
      for (let r = 0; r < rounds; r++) {
        const [ok, elapsed] = server.request(known);
        total += elapsed;
        if (ok && accepted < 0) accepted = guess;
      }
      totals.push(total);
    }
    let best = 0; // slowest; ties go to the smaller byte
    for (let g = 1; g < 256; g++) if (totals[g] > totals[best]) best = g;
    if (accepted >= 0) best = accepted;
    const runnerUp = Math.max(...totals.filter((_, g) => g !== best));
    known[pos] = best;
    steps.push({ pos, byte: best, total_us: totals[best], margin_us: totals[best] - runnerUp, totals });
  }
  return [known, steps];
}

// Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA.
// Everything runs on native bigint; numbers travel through the trace as hex strings.

/** The 1536-bit MODP group from RFC 3526, as given in challenge 33. */
export const NIST_P = BigInt("0x" +
  "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd" +
  "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" +
  "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f" +
  "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff");
export const NIST_G = 2n;
const SMALL_PRIMES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

/** a mod m in [0, m): the `%` operator keeps the sign of the dividend, so a negative a needs a fix. */
export const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

export const bitLength = (n: bigint): number => (n === 0n ? 0 : n.toString(2).length);

/** Minimal big-endian bytes (zero is the empty string), left-padded with zeros to `size` bytes if given. */
export function toBytes(n: bigint, size = 0): Uint8Array {
  const hex = n === 0n ? "" : n.toString(16);
  return fromHex(hex.padStart(Math.max(2 * size, hex.length + (hex.length & 1)), "0"));
}

export const fromBytes = (data: Uint8Array): bigint => (data.length ? BigInt("0x" + toHex(data)) : 0n);

/** Numbers travel through the trace as lowercase hex strings without a prefix. */
export const hexnum = (n: bigint): string => n.toString(16);

/**
 * base^exp mod m by square-and-multiply, from the top bit of the exponent down: one squaring per
 * bit, one multiplication per set bit. The bits are read from a string, which is cheaper than
 * shifting a bigint on every step.
 */
export function modpow(base: bigint, exp: bigint, m: bigint): bigint {
  base = mod(base, m);
  const bits = exp.toString(2);
  let result = 1n % m;
  for (let i = 0; i < bits.length; i++) {
    result = (result * result) % m;
    if (bits.charCodeAt(i) === 49) result = (result * base) % m; // "1"
  }
  return result;
}

/** A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n. */
export function randBelow(rng: Rng, n: bigint): bigint {
  return fromBytes(rng.bytes((bitLength(n) + 7) >> 3)) % n;
}

export const sha256 = (data: Uint8Array): Uint8Array => createHash("sha256").update(data).digest();

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return createHmac("sha256", key).update(message).digest();
}

/** Extended Euclid for non-negative a, b: returns [g, x, y] with a*x + b*y = g = gcd(a, b). */
export function egcd(a: bigint, b: bigint): [g: bigint, x: bigint, y: bigint] {
  let [x0, y0, x1, y1] = [1n, 0n, 0n, 1n];
  while (b) {
    const q = a / b;
    [a, b] = [b, a - q * b];
    [x0, x1] = [x1, x0 - q * x1];
    [y0, y1] = [y1, y0 - q * y1];
  }
  return [a, x0, y0];
}

/** The multiplicative inverse of a modulo m; throws if it does not exist. */
export function invmod(a: bigint, m: bigint): bigint {
  const [g, x] = egcd(mod(a, m), m);
  if (g !== 1n) throw new Error("no inverse");
  return mod(x, m); // the Bézout coefficient may be negative
}

/** Miller–Rabin with twelve fixed bases, so every language agrees on the answer. */
export function isProbablePrime(n: bigint): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) if (n % p === 0n) return n === p;
  let d = n - 1n;
  let r = 0;
  for (; d % 2n === 0n; d /= 2n) r++;
  witness: for (const a of SMALL_PRIMES) {
    let x = modpow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let i = 1; i < r; i++) {
      x = (x * x) % n;
      if (x === n - 1n) continue witness;
    }
    return false;
  }
  return true;
}

/** A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1. */
export function genPrime(rng: Rng, bits = 256): bigint {
  let n = fromBytes(rng.bytes(bits >> 3)) | (1n << BigInt(bits - 1)) | 1n;
  while (n % 3n !== 2n || !isProbablePrime(n)) n += 2n;
  return n;
}

export type RsaKey = { p: bigint; q: bigint; n: bigint; e: bigint; d: bigint };

/** RSA key with e = 3 from two `bits`-bit primes. */
export function rsaKeygen(rng: Rng, bits = 256): RsaKey {
  const p = genPrime(rng, bits);
  const q = genPrime(rng, bits);
  return { p, q, n: p * q, e: 3n, d: invmod(3n, (p - 1n) * (q - 1n)) };
}

/** Integer cube root (floor) by binary search. */
export function icbrt(n: bigint): bigint {
  let lo = 0n;
  let hi = 1n << BigInt(Math.floor((bitLength(n) + 2) / 3) + 1);
  while (lo < hi) {
    const mid = (lo + hi + 1n) / 2n;
    if (mid ** 3n <= n) lo = mid;
    else hi = mid - 1n;
  }
  return lo;
}

/** c^d mod n computed through the two prime factors (CRT), about four times faster. */
export function rsaDecrypt(key: RsaKey, c: bigint): bigint {
  const { p, q, d, n } = key;
  const mp = modpow(c % p, d % (p - 1n), p);
  const mq = modpow(c % q, d % (q - 1n), q);
  return (mq + q * mod((mp - mq) * invmod(q, p), p)) % n;
}

/** Floor division like Python's `//`: bigint `/` truncates toward zero, which differs for negative a. */
export function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  return a % b !== 0n && a < 0n !== b < 0n ? q - 1n : q;
}

export const ceilDiv = (a: bigint, b: bigint): bigint => -floorDiv(-a, b);

// A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
// Nothing goes over a network: the parties are objects and the attacker sits between their calls.
const sessionKey = (s: bigint): Uint8Array => sha1(toBytes(s)).subarray(0, 16);

/** AES-CBC under the key derived from s, with a fresh IV appended. */
export function seal(rng: Rng, s: bigint, message: Uint8Array): Uint8Array {
  const iv = rng.bytes(16);
  return concat(cbcEncrypt(sessionKey(s), iv, pkcs7Pad(message)), iv);
}

/** Decrypts a packet; throws an Error if the key is wrong (the padding will be invalid). */
export function openSealed(s: bigint, packet: Uint8Array): Uint8Array {
  return pkcs7Unpad(cbcDecrypt(sessionKey(s), packet.subarray(-16), packet.subarray(0, -16)));
}

export class Party {
  private readonly rng: Rng;
  private p = 0n;
  private secret = 0n;
  /** The shared secret, set by finish(). */
  s = 0n;

  constructor(rng: Rng) {
    this.rng = rng;
  }

  /** Picks a secret exponent and returns the public value g^secret mod p. */
  keygen(p: bigint, g: bigint): bigint {
    this.p = p;
    this.secret = randBelow(this.rng, p);
    return modpow(g, this.secret, p);
  }

  finish(otherPublic: bigint): void {
    this.s = modpow(otherPublic, this.secret, this.p);
  }
}

// Secure Remote Password (SRP), shared by challenges 36 and 37.
// Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
// digest as a big-endian number.
const [N, G, K] = [NIST_P, NIST_G, 3n];

export const hashInt = (...parts: Uint8Array[]): bigint => fromBytes(sha256(concat(...parts)));
export const dec = (n: bigint): Uint8Array => fromUtf8(n.toString());

/** Stores a salt and a verifier v = g^x, never the password. */
export class SrpServer {
  private readonly rng: Rng;
  readonly salt: Uint8Array;
  readonly v: bigint;
  private bigA = 0n;
  private b = 0n;
  private bigB = 0n;
  /** The secret S the server computed in check(). */
  s = 0n;

  constructor(rng: Rng, password: Uint8Array) {
    this.rng = rng;
    this.salt = rng.bytes(16);
    this.v = modpow(G, hashInt(this.salt, password), N);
  }

  /** Receives A, answers with the salt and B = k*v + g^b. */
  hello(bigA: bigint): [salt: Uint8Array, bigB: bigint] {
    this.bigA = bigA;
    this.b = randBelow(this.rng, N);
    this.bigB = (K * this.v + modpow(G, this.b, N)) % N;
    return [this.salt, this.bigB];
  }

  check(proof: Uint8Array): boolean {
    const u = hashInt(dec(this.bigA), dec(this.bigB));
    this.s = modpow(this.bigA * modpow(this.v, u, N), this.b, N);
    return equal(hmacSha256(sha256(dec(this.s)), this.salt), proof);
  }
}

/** The honest client's side: returns the HMAC it sends and the secret S it computed. */
export function srpClientProof(
  salt: Uint8Array, password: Uint8Array, a: bigint, bigA: bigint, bigB: bigint,
): [proof: Uint8Array, s: bigint] {
  const u = hashInt(dec(bigA), dec(bigB));
  const x = hashInt(salt, password);
  const base = mod(bigB - K * modpow(G, x, N), N); // the difference can be negative
  const s = modpow(base, a + u * x, N);
  return [hmacSha256(sha256(dec(s)), salt), s];
}

// DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43.
export const DSA_P = BigInt("0x" +
  "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76" +
  "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232" +
  "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1");
export const DSA_Q = 0xf4f47f05794b256174bba6e9b396a7707e563c5bn;
export const DSA_G = BigInt("0x" +
  "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389" +
  "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88" +
  "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291");

/** The SHA-1 of a message as a number: what DSA actually signs. */
export const dsaDigest = (message: Uint8Array): bigint => fromBytes(sha1(message));

/** Signs the hash h with private key x and nonce k. strict = false skips the r != 0 check. */
export function dsaSign(x: bigint, h: bigint, k: bigint, g = DSA_G, strict = true): [r: bigint, s: bigint] {
  const r = modpow(g, k, DSA_P) % DSA_Q;
  const s = (invmod(k, DSA_Q) * (h + x * r)) % DSA_Q;
  if (strict && (r === 0n || s === 0n)) throw new Error("unusable nonce");
  return [r, s];
}

/** strict = false models an implementation that forgets to check 0 < r < q. */
export function dsaVerify(y: bigint, h: bigint, r: bigint, s: bigint, g = DSA_G, strict = true): boolean {
  if (strict && !(0n < r && r < DSA_Q && 0n < s && s < DSA_Q)) return false;
  const w = invmod(s, DSA_Q);
  const v = (modpow(g, (h * w) % DSA_Q, DSA_P) * modpow(y, (r * w) % DSA_Q, DSA_P)) % DSA_P % DSA_Q;
  return v === r;
}

/** x = (s*k - h) / r mod q: knowing one nonce gives away the private key. */
export function keyFromNonce(h: bigint, r: bigint, s: bigint, k: bigint): bigint {
  return mod((s * k - h) * invmod(r, DSA_Q), DSA_Q); // s*k - h may be negative
}

/** SHA-1 of the key written as lowercase hex text, as the challenge defines it. */
export const fingerprint = (x: bigint): string => toHex(sha1(fromUtf8(hexnum(x))));

// Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48.

/** 00 02 <non-zero random bytes> 00 <message>, `size` bytes in total. */
export function pkcs1Pad(rng: Rng, message: Uint8Array, size: number): Uint8Array {
  const filler: number[] = [];
  while (filler.length < size - 3 - message.length) {
    const b = rng.bytes(1)[0];
    if (b) filler.push(b);
  }
  return concat(Uint8Array.of(0, 2, ...filler, 0), message);
}

/** The only thing the attacker may ask: is this ciphertext's plaintext PKCS#1 conforming? */
export type PaddingOracle = { conforming: (c: bigint) => boolean; calls: number };

/** The server's leak: does the decryption start with 00 02? Also counts the queries. */
export function makeOracle(key: RsaKey): PaddingOracle {
  const shift = BigInt(8 * (((bitLength(key.n) + 7) >> 3) - 2));
  const [low, high] = [2n << shift, 3n << shift]; // 2B and 3B
  const oracle: PaddingOracle = {
    calls: 0,
    conforming(c) {
      oracle.calls++;
      const m = rsaDecrypt(key, c);
      return low <= m && m < high;
    },
  };
  return oracle;
}

/** One round of the attack, for the visualization. */
export type Bb98Step = { round: number; phase: string; s_bits: number; intervals: number; width_bits: number };

/**
 * Returns the padded plaintext as a number and one trace entry per round.
 *
 * Every division goes through floorDiv/ceilDiv: intermediate values such as lo*s - 3B + 1 can be
 * negative, where bigint `/` would round the wrong way.
 */
export function bb98Attack(
  n: bigint, e: bigint, c: bigint, conforming: (c: bigint) => boolean,
): [m: bigint, steps: Bb98Step[]] {
  const b = 1n << BigInt(8 * (((bitLength(n) + 7) >> 3) - 2));
  const [b2, b3] = [2n * b, 3n * b];
  let intervals: [lo: bigint, hi: bigint][] = [[b2, b3 - 1n]];
  const steps: Bb98Step[] = [];
  const works = (s: bigint): boolean => conforming((c * modpow(s, e, n)) % n);
  let s = 0n;

  for (let i = 1; ; i++) {
    let phase: string;
    if (i === 1) { // step 2a: the first multiplier, from n / 3B up
      phase = "2a";
      for (s = ceilDiv(n, b3); !works(s);) s++;
    } else if (intervals.length > 1) { // step 2b: several intervals left, keep counting up
      phase = "2b";
      for (s++; !works(s);) s++;
    } else { // step 2c: one interval, jump straight to good candidates
      phase = "2c";
      const [lo, hi] = intervals[0];
      search: for (let r = ceilDiv(2n * (hi * s - b2), n); ; r++) {
        const last = floorDiv(b3 - 1n + r * n, lo);
        for (s = ceilDiv(b2 + r * n, hi); s <= last; s++) if (works(s)) break search;
      }
    }

    // Step 3: every interval is narrowed by what the new multiplier tells us.
    const merged: [bigint, bigint][] = [];
    for (const [lo, hi] of intervals) {
      const rMax = floorDiv(hi * s - b2, n);
      for (let r = ceilDiv(lo * s - b3 + 1n, n); r <= rMax; r++) {
        const newLo = ceilDiv(b2 + r * n, s);
        const newHi = floorDiv(b3 - 1n + r * n, s);
        const pair: [bigint, bigint] = [newLo > lo ? newLo : lo, newHi < hi ? newHi : hi];
        if (pair[0] <= pair[1]) merged.push(pair);
      }
    }
    merged.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : x[1] < y[1] ? -1 : x[1] > y[1] ? 1 : 0));
    intervals = [];
    for (const [lo, hi] of merged) { // union of overlapping intervals
      const prev = intervals.at(-1);
      if (prev && lo <= prev[1] + 1n) prev[1] = prev[1] > hi ? prev[1] : hi;
      else intervals.push([lo, hi]);
    }

    const width = intervals.reduce((sum, [lo, hi]) => sum + hi - lo, 0n);
    steps.push({
      round: i, phase, s_bits: bitLength(s), intervals: intervals.length, width_bits: bitLength(width),
    });
    if (intervals.length === 1 && intervals[0][0] === intervals[0][1]) return [intervals[0][0], steps];
  }
}

/** Strips the padding: everything after the first zero byte that follows 00 02. */
export function pkcs1Unpad(block: Uint8Array): Uint8Array {
  return block.subarray(block.indexOf(0, 2) + 1);
}

/** The whole experiment: a key from `primeBits`-bit primes, a padded message, the attack, the trace. */
export function bb98Run(seed: number, primeBits: number, message: Uint8Array): Solution {
  const rng = new Rng(seed);
  const key = rsaKeygen(rng, primeBits);
  const { n, e } = key;
  const size = (bitLength(n) + 7) >> 3;
  const padded = pkcs1Pad(rng, message, size);
  const c = modpow(fromBytes(padded), e, n);

  const oracle = makeOracle(key);
  const [m, steps] = bb98Attack(n, e, c, oracle.conforming);
  const block = toBytes(m, size);
  const text = toUtf8(pkcs1Unpad(block));
  return [text, {
    modulus_bits: bitLength(n),
    padded: toHex(padded),
    steps,
    rounds: steps.length,
    queries: oracle.calls,
    max_intervals: Math.max(...steps.map((step) => step.intervals)),
    recovered_block: toHex(block),
    message: text,
    correct: equal(block, padded),
  }];
}

// A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
// The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
// Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
const toyCiphers = new Map<number, BlockFn>(); // one cipher per key state: creating them is slow
export const toyCalls = { count: 0 };          // how many times the compression function ran

export function toyCompress(h: number, block: Uint8Array, bits: number): number {
  toyCalls.count++;
  let encrypt = toyCiphers.get(h);
  if (!encrypt) {
    const key = Buffer.alloc(16);
    key.writeUInt32BE(h);
    toyCiphers.set(h, (encrypt = blockEncryptor(key)));
  }
  return Buffer.from(encrypt(block)).readUInt32BE() >>> (32 - bits);
}

/** The i-th candidate message block: just the counter as 16 bytes. */
export function toyBlock(i: number): Uint8Array {
  const out = Buffer.alloc(16);
  out.writeUInt32BE(i, 12);
  return out;
}

/** Runs whole 16-byte blocks through the compression function, without the final padding. */
export function toyAbsorb(h: number, data: Uint8Array, bits: number): number {
  return blocks(data).reduce((state, block) => toyCompress(state, block, bits), h);
}

/** The padding block carries the message length — the Merkle–Damgård strengthening. */
export function toyFinish(h: number, totalLen: number, bits: number): number {
  return toyCompress(h, toyBlock(totalLen), bits);
}

export function toyHash(data: Uint8Array, h: number, bits: number): number {
  return toyFinish(toyAbsorb(h, data, bits), data.length, bits);
}

/**
 * Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).
 *
 * Returns [a, b, common output, candidates tried]. With h1 == h2 it finds two different blocks.
 */
export function toyCollide(
  h1: number, h2: number, bits: number,
): [a: number, b: number, out: number, tries: number] {
  const seen1 = new Map<number, number>();
  const seen2 = new Map<number, number>();
  for (let t = 0; ; t++) {
    const x = toyCompress(h1, toyBlock(t), bits);
    if (h1 === h2) {
      if (seen1.has(x)) return [seen1.get(x)!, t, x, t + 1];
      seen1.set(x, t);
      continue;
    }
    const y = toyCompress(h2, toyBlock(t), bits);
    if (!seen1.has(x)) seen1.set(x, t); // only the first block for each output is remembered
    if (!seen2.has(y)) seen2.set(y, t);
    if (seen2.has(x)) return [t, seen2.get(x)!, x, t + 1];
    if (seen1.has(y)) return [seen1.get(y)!, t, y, t + 1];
  }
}

// A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
// Every language's standard zlib produces slightly different output, so challenge 51 uses this
// implementation instead: the compressed length is then the same everywhere.
// Its output is a valid raw DEFLATE stream that any inflater can read.
const LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
  131, 163, 195, 227, 258];
const LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
  2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
  13, 13];

class BitWriter {
  private out: number[] = [];
  private acc = 0;
  private n = 0;

  /** Appends `count` bits, least significant first (how DEFLATE packs extra bits). */
  bits(value: number, count: number): void {
    this.acc |= value << this.n;
    this.n += count;
    for (; this.n >= 8; this.n -= 8) {
      this.out.push(this.acc & 0xff);
      this.acc >>>= 8;
    }
  }

  /** Appends a Huffman code, most significant bit first. */
  code(value: number, count: number): void {
    for (let i = count - 1; i >= 0; i--) this.bits((value >> i) & 1, 1);
  }

  /** A literal/length symbol in the fixed Huffman code. */
  symbol(sym: number): void {
    if (sym < 144) this.code(0x30 + sym, 8);
    else if (sym < 256) this.code(0x190 + sym - 144, 9);
    else if (sym < 280) this.code(sym - 256, 7);
    else this.code(0xc0 + sym - 280, 8);
  }

  finish(): Uint8Array {
    if (this.n) this.out.push(this.acc & 0xff);
    return Uint8Array.from(this.out);
  }
}

/** Index of the last entry of `base` that does not exceed `value`. */
const findBase = (base: number[], value: number): number => base.findLastIndex((b) => b <= value);

export function deflate(data: Uint8Array): Uint8Array {
  const w = new BitWriter();
  w.bits(1, 1); // last block
  w.bits(1, 2); // fixed Huffman codes
  const n = data.length;
  const key = (i: number): number => (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
  const seen = new Map<number, number[]>(); // 3-byte sequence -> positions where it occurred, oldest first
  for (let i = 0, step: number; i < n; i += step) {
    let [bestLen, bestDist] = [0, 0];
    const candidates = (i + 3 <= n && seen.get(key(i))) || [];
    for (const j of candidates.toReversed()) { // nearest candidates first
      let length = 3;
      while (length < 258 && i + length < n && data[j + length] === data[i + length]) length++;
      if (length > bestLen) [bestLen, bestDist] = [length, i - j]; // a tie keeps the nearer match
    }
    if (bestLen) {
      const li = findBase(LENGTH_BASE, bestLen);
      w.symbol(257 + li);
      w.bits(bestLen - LENGTH_BASE[li], LENGTH_EXTRA[li]);
      const di = findBase(DIST_BASE, bestDist);
      w.code(di, 5);
      w.bits(bestDist - DIST_BASE[di], DIST_EXTRA[di]);
      step = bestLen;
    } else {
      w.symbol(data[i]);
      step = 1;
    }
    for (let k = i; k < i + step && k + 3 <= n; k++) { // index every position we pass
      const list = seen.get(key(k));
      if (list) list.push(k);
      else seen.set(key(k), [k]);
    }
  }
  w.symbol(256); // end of block
  return w.finish();
}

// Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
// Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
const SUBGROUP_MESSAGE = fromUtf8("crazy flamboyant for the rap enjoyment");

/** Primes below `limit` that divide n exactly once (repeated factors are skipped). */
export function smallFactors(n: bigint, limit = 1 << 16): number[] {
  const out: number[] = [];
  for (let d = 2; d < limit; d++) {
    const big = BigInt(d);
    if (n % big !== 0n) continue;
    let count = 0;
    for (; n % big === 0n; n /= big) count++;
    if (count === 1) out.push(d);
  }
  return out;
}

/** Combines x = r_i (mod m_i) for pairwise coprime moduli into [x mod (product of m_i), the product]. */
export function crt(residues: bigint[], moduli: bigint[]): [x: bigint, m: bigint] {
  let [x, m] = [0n, 1n];
  moduli.forEach((modulus, i) => {
    x += m * mod((residues[i] - x) * invmod(m, modulus), modulus); // shift x by a multiple of m to fix it mod `modulus`
    m *= modulus;
  });
  return [mod(x, m), m];
}

/** HMAC-SHA256 keyed by the shared secret, a number. */
export const macInt = (key: bigint, message: Uint8Array): Uint8Array => hmacSha256(toBytes(key), message);

/** Completes a key agreement with whatever public key he is given — he never checks its order. */
export class Bob {
  readonly p: bigint;
  readonly secret: bigint;
  readonly public: bigint;
  queries = 0;

  constructor(rng: Rng, p: bigint, g: bigint, q: bigint) {
    this.p = p;
    this.secret = randBelow(rng, q);
    this.public = modpow(g, this.secret, p);
  }

  respond(h: bigint): [message: Uint8Array, tag: Uint8Array] {
    this.queries++;
    return [SUBGROUP_MESSAGE, macInt(modpow(h, this.secret, this.p), SUBGROUP_MESSAGE)];
  }
}

export type ConfineStep = { r: number; residue: number; tries: number };

/**
 * Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.
 *
 * Returns [secret mod product, product, trace]. If the factors run out first, the product is smaller.
 */
export function confine(
  rng: Rng, bob: Bob, p: bigint, factors: number[], enough: bigint,
): [x: bigint, m: bigint, steps: ConfineStep[]] {
  const residues: bigint[] = [];
  const moduli: bigint[] = [];
  const steps: ConfineStep[] = [];
  let product = 1n;
  for (const r of factors) {
    if (product > enough) break;
    let h = 1n;
    while (h === 1n) h = modpow(1n + randBelow(rng, p - 1n), (p - 1n) / BigInt(r), p); // an element of order r
    const [message, tag] = bob.respond(h);
    let [k, residue] = [1n, 0];
    while (!equal(macInt(k, message), tag)) { // only r values are possible for h^x
      k = (k * h) % p;
      residue++;
    }
    residues.push(BigInt(residue));
    moduli.push(BigInt(r));
    product *= BigInt(r);
    steps.push({ r, residue, tries: residue + 1 });
  }
  return [...crt(residues, moduli), steps];
}

/** Integer square root (floor) by Newton's method. */
export function isqrt(n: bigint): bigint {
  if (n < 2n) return n;
  let x = 1n << BigInt((bitLength(n) + 1) >> 1);
  for (;;) {
    const y = (x + n / x) / 2n;
    if (y >= x) return x;
    x = y;
  }
}

export type KangarooRun = { index: bigint; k: number; tame_steps: number; wild_steps: number };

/**
 * Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.
 *
 * A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
 * Both jump by 2^(position mod k), so once their paths meet they stay together.
 */
export function kangaroo(p: bigint, g: bigint, y: bigint, a: bigint, b: bigint): KangarooRun {
  const mean = isqrt(b - a) / 2n; // mean jump of about half the square root
  let k = 1;
  while (BigInt(Math.floor((2 ** k - 1) / k)) < mean) k++;
  for (;; k++) { // if the wild one jumps past the trap, change the jumps
    const kBig = BigInt(k);
    const jumps = Array.from({ length: k }, (_, i) => modpow(g, 1n << BigInt(i), p));
    const dist = jumps.map((_, i) => 1n << BigInt(i));
    const n = Math.floor((4 * (2 ** k - 1)) / k); // the tame kangaroo makes four times the mean jump size in steps
    let [xt, yt] = [0n, modpow(g, b, p)];
    for (let i = 0; i < n; i++) {
      const j = Number(yt % kBig);
      xt += dist[j];
      yt = (yt * jumps[j]) % p;
    }
    const limit = b - a + xt;
    let [xw, yw, wild] = [0n, y, 0];
    while (xw < limit) {
      const j = Number(yw % kBig);
      xw += dist[j];
      yw = (yw * jumps[j]) % p;
      wild++;
      if (yw === yt) return { index: b + xt - xw, k, tame_steps: n, wild_steps: wild };
    }
  }
}

// Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.

/** A point is a pair [x, y]; the point at infinity (the group identity) is null. */
export type Point = [x: bigint, y: bigint] | null;

export const EC_P = 233970423115425145524320034830162017933n;
export const EC_A = -95051n;
export const EC_B = 11279326n;
export const EC_G: Point = [182n, 85518893674295321206118380980485522083n];
export const EC_N = 29246302889428143187362802287225875743n; // the prime order of EC_G

export const samePoint = (p1: Point, p2: Point): boolean =>
  p1 === null || p2 === null ? p1 === p2 : p1[0] === p2[0] && p1[1] === p2[1];

/** Point addition. Note that the curve's b never appears: the formulas work on any curve with this a. */
export function ecAdd(p1: Point, p2: Point, a = EC_A, p = EC_P): Point {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && (y1 + y2) % p === 0n) return null;
  const m = x1 === x2 // the same point: the tangent; otherwise the chord
    ? mod((3n * x1 * x1 + a) * invmod(2n * y1, p), p)
    : mod((y2 - y1) * invmod(x2 - x1, p), p);
  const x3 = mod(m * m - x1 - x2, p);
  return [x3, mod(m * (x1 - x3) - y1, p)];
}

/** Scalar multiplication by double-and-add. */
export function ecMul(k: bigint, point: Point, a = EC_A, p = EC_P): Point {
  let result: Point = null;
  for (; k > 0n; k >>= 1n) {
    if (k & 1n) result = ecAdd(result, point, a, p);
    point = ecAdd(point, point, a, p);
  }
  return result;
}

export function onCurve(point: Point, b = EC_B, a = EC_A, p = EC_P): boolean {
  if (point === null) return true;
  const [x, y] = point;
  return (y * y - x * x * x - a * x - b) % p === 0n;
}

/** A square root of n modulo the prime p by Tonelli–Shanks, or null if n is not a square. */
export function sqrtMod(n: bigint, p: bigint): bigint | null {
  n = mod(n, p);
  if (n === 0n) return 0n;
  const half = (p - 1n) / 2n;
  if (modpow(n, half, p) !== 1n) return null;
  let [q, s] = [p - 1n, 0];
  for (; q % 2n === 0n; q /= 2n) s++;
  let z = 2n;
  while (modpow(z, half, p) !== p - 1n) z++; // the smallest non-residue
  let [m, c, t, r] = [s, modpow(z, q, p), modpow(n, q, p), modpow(n, (q + 1n) / 2n, p)];
  while (t !== 1n) {
    let i = 0;
    for (let t2 = t; t2 !== 1n; t2 = (t2 * t2) % p) i++;
    const b = modpow(c, 1n << BigInt(m - i - 1), p);
    [m, c, t, r] = [i, (b * b) % p, (t * b * b) % p, (r * b) % p];
  }
  return r;
}

/** A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a non-zero square. */
export function randomPoint(rng: Rng, b: bigint, a = EC_A, p = EC_P): Point {
  for (;;) {
    const x = randBelow(rng, p);
    const y = sqrtMod(x * x * x + a * x + b, p);
    if (y) return [x, y];
  }
}
