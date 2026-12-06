/**
 * Challenge 23 — Clone an MT19937 RNG from its output.
 *
 * Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
 * and from then on our copy produces the same numbers as the original.
 */
import { MT19937, MT_N, Rng, untemper, untemperStages, type Solution } from "./lib.ts";

const PREDICT = 1000;

export function solve(): Solution {
  const victim = new MT19937(new Rng(23).u32());
  const outputs = Array.from({ length: MT_N }, () => victim.next());

  const clone = MT19937.fromState(outputs.map(untemper));
  let hits = 0;
  const sample: { real: number; predicted: number }[] = [];
  for (let i = 0; i < PREDICT; i++) {
    const real = victim.next();
    const ours = clone.next();
    if (real === ours) hits++;
    if (i < 8) sample.push({ real, predicted: ours });
  }

  const steps = outputs.slice(0, 8).map((out, index) => ({ index, out, stages: untemperStages(out) }));
  return [`${hits}/${PREDICT}`, {
    observed: MT_N,
    steps,
    sample,
    hits,
    predict: PREDICT,
  }];
}
