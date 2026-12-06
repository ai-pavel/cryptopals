/**
 * Challenge 22 — Crack an MT19937 seed.
 *
 * A generator seeded with the current time has only as many possible seeds as there were seconds
 * recently. We replay the clock backwards until the first output matches.
 * The waiting is simulated with a virtual clock, so the run is instant and reproducible.
 */
import { MT19937, Rng, type Solution } from "./lib.ts";

const START = 1_700_000_000; // virtual "now" at the beginning, Unix seconds

/** Waits, seeds with the timestamp, waits again. Returns [first output, time now, secret seed]. */
function routine(rng: Rng): [output: number, now: number, seed: number] {
  const seed = START + rng.randint(40, 1000);
  const now = seed + rng.randint(40, 1000);
  return [new MT19937(seed).next(), now, seed];
}

export function solve(): Solution {
  const [output, now, trueSeed] = routine(new Rng(22));

  let tried = 0;
  let found: number | null = null;
  const recent: { t: number; out: number; match: boolean }[] = [];
  for (let t = now; t > now - 3600 && found === null; t--) {
    const value = new MT19937(t).next();
    tried++;
    recent.push({ t, out: value, match: value === output });
    if (value === output) found = t;
  }

  return [String(found), {
    output,
    now,
    tried,
    steps: recent.slice(-12), // the last candidates before the hit
    seed: found,
    correct: found === trueSeed,
  }];
}
