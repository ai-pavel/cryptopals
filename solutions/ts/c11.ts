/**
 * Challenge 11 — An ECB/CBC detection oracle.
 *
 * The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
 * identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
 */
import {
  cbcEncrypt, concat, countRepeats, ecbEncrypt, fromUtf8, hexBlocks, pkcs7Pad, Rng,
  type Solution,
} from "./lib.ts";

const TRIALS = 16;
const PROBE = fromUtf8("A".repeat(48)); // long enough to give two identical blocks after any 5-10 byte prefix

type Mode = "ECB" | "CBC";
type Secret = { mode: Mode; prefix_len: number; suffix_len: number };

/** Returns the ciphertext and, for checking only, what the oracle secretly did. */
function oracle(rng: Rng, data: Uint8Array): [ct: Uint8Array, secret: Secret] {
  const key = rng.bytes(16);
  const prefix = rng.bytes(rng.randint(5, 10));
  const suffix = rng.bytes(rng.randint(5, 10));
  const padded = pkcs7Pad(concat(prefix, data, suffix));
  const lens = { prefix_len: prefix.length, suffix_len: suffix.length };
  if (rng.randint(0, 1) === 0) {
    return [ecbEncrypt(key, padded), { mode: "ECB", ...lens }];
  }
  const iv = rng.bytes(16);
  return [cbcEncrypt(key, iv, padded), { mode: "CBC", ...lens }];
}

const detect = (ct: Uint8Array): Mode => (countRepeats(ct) > 0 ? "ECB" : "CBC");

export function solve(): Solution {
  const rng = new Rng(11);
  const steps: (Secret & { trial: number; blocks: string[]; repeats: number; guess: Mode })[] = [];
  let correct = 0;
  for (let trial = 1; trial <= TRIALS; trial++) {
    const [ct, secret] = oracle(rng, PROBE);
    const guess = detect(ct);
    if (guess === secret.mode) correct++;
    steps.push({ trial, ...secret, blocks: hexBlocks(ct), repeats: countRepeats(ct), guess });
  }
  return [`${correct}/${TRIALS}`, { probe_len: PROBE.length, steps, correct }];
}
