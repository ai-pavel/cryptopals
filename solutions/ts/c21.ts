/** Challenge 21 — Implement the MT19937 Mersenne Twister RNG. */
import { MT19937, temperStages, type Solution } from "./lib.ts";

const SEED = 5489;              // the reference implementation's default seed
const KNOWN_FIRST = 3499211612; // its well-known first output

export function solve(): Solution {
  const gen = new MT19937(SEED);
  const steps: { index: number; raw: number; stages: number[] }[] = [];
  for (let index = 0; index < 10; index++) {
    const raw = gen.raw();
    steps.push({ index, raw, stages: temperStages(raw) });
  }
  const first = steps[0].stages[3];
  return [String(first), {
    seed: SEED,
    state_head: [...new MT19937(SEED).mt.subarray(0, 6)], // state right after seeding, before the first twist
    steps,
    known_first: KNOWN_FIRST,
    matches: first === KNOWN_FIRST,
  }];
}
