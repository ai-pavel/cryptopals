/**
 * Challenge 24 — Create the MT19937 stream cipher and break it.
 *
 * The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
 * enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
 */
import {
  concat, equal, fromUtf8, mtCrypt, mtKeystream, Rng, toHex, type Solution,
} from "./lib.ts";

const KNOWN = "A".repeat(14);
const START = 1_700_000_000; // virtual clock, as in challenge 22

/** Is this token just MT19937 output seeded with a recent timestamp? Returns the seed or -1. */
function timeSeedOf(token: Uint8Array, now: number, window = 3600): number {
  for (let t = now; t > now - window; t--) {
    if (equal(mtKeystream(t, token.length), token)) return t;
  }
  return -1;
}

export function solve(): Solution {
  const rng = new Rng(24);
  const seed = rng.randint(0, 0xffff);
  const prefix = rng.bytes(rng.randint(4, 20));
  const known = fromUtf8(KNOWN);
  const ct = mtCrypt(seed, concat(prefix, known));

  // Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
  const tail = ct.subarray(-known.length);
  const want = tail.map((b, i) => b ^ known[i]); // the keystream those bytes must have had
  let found = -1;
  for (let guess = 0; guess < 0x10000 && found < 0; guess++) {
    if (equal(mtKeystream(guess, ct.length).subarray(-known.length), want)) found = guess;
  }
  const plaintext = mtCrypt(found, ct);

  // Part 2: is this password-reset token just MT19937 seeded with a recent timestamp?
  const issued = START + rng.randint(0, 600);
  const now = issued + rng.randint(1, 600);
  const weakToken = mtKeystream(issued, 16);
  const strongToken = rng.bytes(16); // stands in for a token from a real random source

  return [String(found), {
    ciphertext: toHex(ct),
    prefix_len: prefix.length,
    known: KNOWN,
    seed: found,
    seeds_tried: found + 1,
    correct: found === seed,
    plaintext: toHex(plaintext),
    tokens: [
      { token: toHex(weakToken), seed: timeSeedOf(weakToken, now), now },
      { token: toHex(strongToken), seed: timeSeedOf(strongToken, now), now },
    ],
  }];
}
