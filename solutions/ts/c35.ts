/**
 * Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
 *
 * If the attacker controls g, the shared secret collapses to a value the attacker can name:
 * g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
 */
import { fromUtf8, hexnum, NIST_P, openSealed, Party, Rng, seal, toUtf8, type Solution } from "./lib.ts";

const TEXT = "Ice ice baby, too cold";
const MESSAGE = fromUtf8(TEXT);

type Case = { g: string; A: string; B: string; s_guess: string; s_correct: boolean; attacker_reads: string };

function run(rng: Rng, name: string, g: bigint): Case {
  const p = NIST_P;
  const alice = new Party(rng);
  const bob = new Party(rng);
  // The attacker rewrites g during the negotiation, so both sides accept the bad group.
  const bigA = alice.keygen(p, g);
  const bigB = bob.keygen(p, g);
  alice.finish(bigB);
  bob.finish(bigA);
  const packet = seal(rng, alice.s, MESSAGE);

  // What the attacker deduces from g and the public values alone.
  let guess: bigint;
  if (name === "1") guess = 1n;
  else if (name === "p") guess = 0n;
  // g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd
  else guess = bigA === p - 1n && bigB === p - 1n ? p - 1n : 1n;

  return {
    g: name, A: hexnum(bigA), B: hexnum(bigB), s_guess: hexnum(guess),
    s_correct: guess === alice.s && guess === bob.s,
    attacker_reads: toUtf8(openSealed(guess, packet)),
  };
}

export function solve(): Solution {
  const rng = new Rng(35);
  const cases = [run(rng, "1", 1n), run(rng, "p", NIST_P), run(rng, "p-1", NIST_P - 1n)];
  const broken = cases.filter((c) => c.s_correct && c.attacker_reads === TEXT).length;
  return [`${broken}/${cases.length}`, { message: TEXT, cases }];
}
