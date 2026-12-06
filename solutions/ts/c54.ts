/**
 * Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
 *
 * Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
 * funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
 * final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
 */
import {
  concat, fromUtf8, Rng, toyAbsorb, toyBlock, toyCalls, toyCollide, toyCompress, toyFinish,
  type Solution,
} from "./lib.ts";

const [BITS, INIT, K] = [16, 0x5eed, 5];
const MESSAGE_BLOCKS = 4;
const RESULT = "Final score: Boston 5, New York 3. I knew it all along.";

type Node = { state: number; block: number };

export function solve(): Solution {
  toyCalls.count = 0;
  const rng = new Rng(54);

  // 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
  const leaves: number[] = [];
  while (leaves.length < 1 << K) {
    const s = rng.randint(0, (1 << BITS) - 1);
    if (!leaves.includes(s)) leaves.push(s);
  }
  const levels: Node[][] = [];
  let states = leaves;
  while (states.length > 1) {
    const nodes: Node[] = [];
    const next: number[] = [];
    for (let j = 0; j < states.length; j += 2) {
      const [a, b, out] = toyCollide(states[j], states[j + 1], BITS);
      nodes.push({ state: states[j], block: a }, { state: states[j + 1], block: b });
      next.push(out);
    }
    levels.push(nodes);
    states = next;
  }
  const root = states[0];
  const totalLen = 16 * (MESSAGE_BLOCKS + 1 + K); // message + glue block + K blocks down the funnel
  const commitment = toyFinish(root, totalLen, BITS);
  const buildCalls = toyCalls.count;

  // 2. After the event: write the real result, then find a glue block into any leaf.
  const message = RESULT.padEnd(16 * MESSAGE_BLOCKS);
  const h = toyAbsorb(INIT, fromUtf8(message), BITS);
  let t = 0;
  while (!leaves.includes(toyCompress(h, toyBlock(t), BITS))) t++;
  const leaf = leaves.indexOf(toyCompress(h, toyBlock(t), BITS));

  // 3. Follow the funnel from that leaf to the root.
  const path = levels.map((_, level) => leaf >> level); // the position halves at every level
  const suffix = levels.map((nodes, level) => toyBlock(nodes[path[level]].block));
  const forged = concat(fromUtf8(message), toyBlock(t), ...suffix);

  const final = toyFinish(toyAbsorb(INIT, forged, BITS), forged.length, BITS);
  return [commitment.toString(16).padStart(4, "0"), {
    bits: BITS, k: K,
    levels,
    root,
    commitment,
    build_calls: buildCalls,
    message,
    glue: { block: t, tries: t + 1, leaf },
    path,
    forged_blocks: forged.length / 16,
    final,
    match: final === commitment && forged.length === totalLen,
    expected_glue_cost: 1 << (BITS - K),
  }];
}
