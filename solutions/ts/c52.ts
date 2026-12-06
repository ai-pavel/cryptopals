/**
 * Challenge 52 — Iterated Hash Function Multicollisions.
 *
 * In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
 * each position can use either block of its pair. That makes concatenating two hashes far weaker
 * than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
 */
import {
  concat, equal, toHex, toyBlock, toyCalls, toyCollide, toyCompress, type Solution,
} from "./lib.ts";

const [F_BITS, G_BITS] = [16, 20];
const [F_INIT, G_INIT] = [0x5eed, 0xc0ffe];

export function solve(): Solution {
  toyCalls.count = 0;
  const pairs: [number, number][] = [];
  const steps: { n: number; state: number; a: number; b: number; next: number; tries: number }[] = [];
  let h = F_INIT;
  let gStates = [G_INIT]; // g's state after every combination of the pairs so far
  let found: [i: number, j: number, gHash: number] | undefined;
  let [fCalls, gCalls] = [0, 0];

  while (!found) {
    // One more collision in the cheap hash f doubles the pool of colliding messages.
    let before = toyCalls.count;
    const [a, b, next, tries] = toyCollide(h, h, F_BITS);
    fCalls += toyCalls.count - before;
    pairs.push([a, b]);
    steps.push({ n: pairs.length, state: h, a, b, next, tries });
    h = next;

    // Extend every message in the pool by either block and hash it with g.
    before = toyCalls.count;
    gStates = gStates.flatMap((s) => [a, b].map((choice) => toyCompress(s, toyBlock(choice), G_BITS)));
    gCalls += toyCalls.count - before;

    if (pairs.length >= G_BITS / 2) { // the pool is big enough for a birthday collision in g
      const first = new Map<number, number>();
      for (const [index, s] of gStates.entries()) {
        if (first.has(s)) {
          found = [first.get(s)!, index, s];
          break;
        }
        first.set(s, index);
      }
    }
  }

  const [i, j, gHash] = found;
  const n = pairs.length;
  /** Message number `index`: bit k (from the top) picks block a or b of pair k. */
  const message = (index: number): Uint8Array =>
    concat(...pairs.map((pair, k) => toyBlock(pair[(index >> (n - 1 - k)) & 1])));
  const hex = (value: number, width: number): string => value.toString(16).padStart(width, "0");

  return [hex(h, 4) + hex(gHash, 5), {
    f_bits: F_BITS, g_bits: G_BITS,
    steps,
    pool: 2 ** n,
    f_calls: fCalls, g_calls: gCalls,
    naive_cost: 2 ** ((F_BITS + G_BITS) / 2),
    pick_a: i, pick_b: j,
    message_a: toHex(message(i)), message_b: toHex(message(j)),
    f_hash: h, g_hash: gHash,
    differ: !equal(message(i), message(j)),
  }];
}
