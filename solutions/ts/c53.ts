/**
 * Challenge 53 — Kelsey and Schneier's Expandable Messages.
 *
 * A long message passes through many intermediate hash states. Hitting any one of them is far
 * easier than hitting the final hash. The length in the padding would give the trick away, so we
 * first build an "expandable message": a prefix that can be made any length without changing its hash.
 */
import {
  blocks, concat, equal, Rng, toyAbsorb, toyBlock, toyCalls, toyCollide, toyCompress, toyHash,
  type Solution,
} from "./lib.ts";

const [BITS, INIT, K] = [16, 0x5eed, 8];

export function solve(): Solution {
  toyCalls.count = 0;
  const original = new Rng(53).bytes(16 << K); // 2^K blocks
  const target = toyHash(original, INIT, BITS);

  // 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
  const pairs: { extra: number; short: number; long_last: number; state: number; tries: number }[] = [];
  let h = INIT;
  const dummies = (count: number): Uint8Array => new Uint8Array(16 * count); // block 0, repeated
  for (let i = K - 1; i >= 0; i--) {
    const longStart = toyAbsorb(h, dummies(1 << i), BITS);
    const [a, b, next, tries] = toyCollide(h, longStart, BITS);
    pairs.push({ extra: 1 << i, short: a, long_last: b, state: next, tries });
    h = next;
  }

  // 2. Every intermediate state of the original, by the number of blocks consumed.
  const where = new Map<number, number>();
  let s = INIT;
  for (const [i, block] of blocks(original).entries()) {
    s = toyCompress(s, block, BITS);
    // The prefix needs at least K blocks plus the bridge.
    if (i + 1 > K && !where.has(s)) where.set(s, i + 1);
  }

  // 3. A bridge block from the expandable message's end into one of those states.
  let t = 0;
  while (!where.has(toyCompress(h, toyBlock(t), BITS))) t++;
  const index = where.get(toyCompress(h, toyBlock(t), BITS))!;

  // 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
  const extra = index - 1 - K;
  const chosen = pairs.map((p) => (extra & p.extra) !== 0);
  const prefix = concat(...pairs.map((p, i) =>
    chosen[i] ? concat(dummies(p.extra), toyBlock(p.long_last)) : toyBlock(p.short)));
  const forged = concat(prefix, toyBlock(t), original.subarray(16 * index));

  const forgedHash = toyHash(forged, INIT, BITS);
  return [forgedHash.toString(16).padStart(4, "0"), {
    bits: BITS, blocks: 1 << K,
    pairs,
    bridge: { block: t, tries: t + 1, index },
    chosen,
    prefix_blocks: prefix.length / 16,
    target, forged_hash: forgedHash,
    same_length: forged.length === original.length,
    differ: !equal(forged, original),
    match: forgedHash === target,
    calls: toyCalls.count,
    brute_force_cost: 1 << BITS,
  }];
}
