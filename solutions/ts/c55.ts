/**
 * Challenge 55 — MD4 Collisions (Wang's attack).
 *
 * Wang et al. found a pair of message differences that cancel out inside MD4, provided the
 * intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
 * forced by adjusting message words; the rest must hold by chance, so we try many messages.
 */
import { bitCount, fromWords, md4, MD4_INIT, md4Compress, Rng, toHex, type Solution } from "./lib.ts";

// Where the search starts. The offset was picked in advance so that the run is short; see TYPICAL_TRIALS.
const BASE = 2_792_404;
const TYPICAL_TRIALS = 1 << 22;

const SHIFTS = [3, 7, 11, 19];
// First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
// steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
// equal the same bit of the previous step's value.
const ROUND1: [zeros: number[], ones: number[], equal: number[]][] = [
  [[], [], [7]],                                       // a1
  [[7], [], [8, 11]],                                  // d1
  [[11], [7, 8], [26]],                                // c1
  [[8, 11, 26], [7], []],                              // b1
  [[26], [8, 11], [14]],                               // a2
  [[14], [26], [19, 20, 21, 22]],                      // d2
  [[14, 19, 20, 22], [21], [13, 15]],                  // c2
  [[15, 19, 20, 21, 22], [13, 14], [17]],              // b2
  [[17, 19, 20, 21], [13, 14, 15, 22], [23, 26]],      // a3
  [[17, 20, 23], [13, 14, 15, 21, 22, 26], [30]],      // d3
  [[20, 21, 22, 23, 26], [17, 30], [32]],              // c3
  [[20, 30, 32], [21, 22, 26], [23]],                  // b3
  [[23, 26, 32], [30], [27, 29]],                      // a4
  [[23, 26, 30], [27, 29, 32], []],                    // d4
  [[27, 29, 30], [23, 26], [19]],                      // c4
  [[19, 30], [26, 27, 29], []],                        // b4
];
// Conditions on a5, the first step of round two: [bit, required value or null for "equal to c4"].
const A5: [bit: number, required: number | null][] = [[19, null], [26, 1], [27, 0], [29, 1], [32, 1]];

// Bitwise operators give signed 32-bit results, so every word is made unsigned with `>>> 0`.
const rotl = (x: number, n: number): number => ((x << n) | (x >>> (32 - n))) >>> 0;
const rotr = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;
const f = (x: number, y: number, z: number): number => ((x & y) | (~x & z)) >>> 0;
const g = (x: number, y: number, z: number): number => ((x & y) | (x & z) | (y & z)) >>> 0;

/**
 * Adjusts the message so every first-round condition and the a5 conditions hold.
 *
 * Returns the new message words and how many first-round conditions had to be corrected.
 */
function massage(words: number[]): [m: number[], fixed: number] {
  const m = [...words];
  const q = [MD4_INIT[0], MD4_INIT[3], MD4_INIT[2], MD4_INIT[1]]; // a0, d0, c0, b0: the chain in step order
  let fixed = 0;
  ROUND1.forEach(([zeros, ones, equal], i) => {
    const [a, d, c, b] = q.slice(-4);
    const value = rotl((a + f(b, c, d) + m[i]) >>> 0, SHIFTS[i % 4]);
    let want = value;
    for (const bit of zeros) want &= ~(1 << (bit - 1));
    for (const bit of ones) want |= 1 << (bit - 1);
    for (const bit of equal) want = (want & ~(1 << (bit - 1))) | (b & (1 << (bit - 1)));
    want >>>= 0;
    fixed += bitCount(value ^ want);
    m[i] = (rotr(want, SHIFTS[i % 4]) - a - f(b, c, d)) >>> 0; // the word that produces `want`
    q.push(want);
  });

  // a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
  // bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
  let a1 = q[4];
  const [d1, c1, b1, a2] = q.slice(5, 9);
  const [a4, d4, c4, b4] = q.slice(16, 20);
  for (const [bit, required] of A5) {
    const a5 = rotl((a4 + g(b4, c4, d4) + m[0] + 0x5a827999) >>> 0, 3);
    const target = required ?? (c4 >>> (bit - 1)) & 1;
    if (((a5 >>> (bit - 1)) & 1) !== target) {
      a1 = (a1 ^ (1 << (bit - 1))) >>> 0;
      m[0] = (rotr(a1, 3) - q[0] - f(q[3], q[2], q[1])) >>> 0;
      m[1] = (rotr(d1, 7) - q[1] - f(a1, q[3], q[2])) >>> 0;
      m[2] = (rotr(c1, 11) - q[2] - f(d1, a1, q[3])) >>> 0;
      m[3] = (rotr(b1, 19) - q[3] - f(c1, d1, a1)) >>> 0;
      m[4] = (rotr(a2, 3) - a1 - f(b1, c1, d1)) >>> 0;
    }
  }
  return [m, fixed];
}

/** Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16. */
function sister(m: number[]): number[] {
  const out = [...m];
  out[1] = (out[1] + 2 ** 31) >>> 0;
  out[2] = (out[2] + 2 ** 31 - 2 ** 28) >>> 0;
  out[12] = (out[12] - 2 ** 16) >>> 0;
  return out;
}

/** Trial number t: a pseudo-random block, massaged; returns the pair if it collides. */
function attempt(t: number): [m: number[], m2: number[], fixed: number] | null {
  const rng = new Rng(BASE + t);
  const [m, fixed] = massage(Array.from({ length: 16 }, () => rng.u32()));
  const m2 = sister(m);
  const [h, h2] = [m, m2].map((words) => md4Compress(MD4_INIT, fromWords(words, false)));
  return h.every((word, i) => word === h2[i]) ? [m, m2, fixed] : null;
}

export function solve(): Solution {
  let t = 0;
  let hit = attempt(t);
  while (!hit) hit = attempt(++t);
  const [m, m2, fixed] = hit;
  const [blockA, blockB] = [fromWords(m, false), fromWords(m2, false)];
  const [hashA, hashB] = [toHex(md4(blockA)), toHex(md4(blockB))];
  return [hashA, {
    trials: t + 1,
    typical_trials: TYPICAL_TRIALS,
    conditions_round1: ROUND1.flat(2).length,
    conditions_fixed: fixed,
    message_a: toHex(blockA),
    message_b: toHex(blockB),
    words_a: m,
    words_b: m2,
    differing_words: m.flatMap((word, i) => (word !== m2[i] ? [i] : [])),
    hash_a: hashA,
    hash_b: hashB,
    collision: toHex(blockA) !== toHex(blockB) && hashA === hashB,
  }];
}
