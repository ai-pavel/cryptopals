/**
 * Challenge 38 — Offline dictionary attack on simplified SRP.
 *
 * Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
 * b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
 */
import {
  dec, equal, fromBytes, fromUtf8, hashInt, hexnum, hmacSha256, modpow, NIST_G as G, NIST_P as N,
  randBelow, readLines, Rng, sha256, toHex, type Solution,
} from "./lib.ts";

export function solve(): Solution {
  const rng = new Rng(38);
  const words = readLines("data/38.txt");
  const password = words[rng.randint(0, words.length - 1)]; // the victim's secret

  // The client talks to what it believes is the server.
  const a = randBelow(rng, N);
  const bigA = modpow(G, a, N);
  // The attacker answers with values of its own choosing.
  const salt = rng.bytes(16);
  const b = randBelow(rng, N);
  const bigB = modpow(G, b, N);
  const u = fromBytes(rng.bytes(16));
  // The client computes its proof from the password.
  const x = hashInt(salt, fromUtf8(password));
  const sClient = modpow(bigB, a + u * x, N);
  const proof = hmacSha256(sha256(dec(sClient)), salt);

  // Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
  const steps: { word: string; match: boolean }[] = [];
  let found = "";
  for (const word of words) {
    const xGuess = hashInt(salt, fromUtf8(word));
    const s = modpow(bigA * modpow(G, xGuess * u, N), b, N);
    const hit = equal(hmacSha256(sha256(dec(s)), salt), proof);
    steps.push({ word, match: hit });
    if (hit) {
      found = word;
      break;
    }
  }

  return [found, {
    dictionary_size: words.length,
    A: hexnum(bigA),
    B: hexnum(bigB),
    u: hexnum(u),
    salt: toHex(salt),
    proof: toHex(proof),
    steps,
    password: found,
    correct: found === password,
  }];
}
