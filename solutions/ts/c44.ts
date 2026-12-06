/**
 * Challenge 44 — DSA nonce recovery from repeated nonce.
 *
 * r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
 * two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
 */
import { readFileSync } from "node:fs";
import {
  DSA_G as G, DSA_P as P, DSA_Q as Q, fingerprint, hexnum, invmod, keyFromNonce, mod, modpow, type Solution,
} from "./lib.ts";

const Y = BigInt("0x" +
  "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519" +
  "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d" +
  "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821");
const EXPECTED_FINGERPRINT = "ca8f6f7c66fa362d40760d135b763eb8527d3d52";

type Signature = { msg: string; s: bigint; r: bigint; m: bigint };

/** Records of four "name: value" lines; s and r are decimal, m is hex. Trailing spaces of msg are kept. */
function readSignatures(path: string): Signature[] {
  const items: Signature[] = [];
  let cur: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const at = line.indexOf(": ");
    if (at < 0) continue;
    const name = line.slice(0, at);
    cur[name] = line.slice(at + 2);
    if (name === "m") {
      items.push({ msg: cur.msg, s: BigInt(cur.s), r: BigInt(cur.r), m: BigInt("0x" + cur.m) });
      cur = {};
    }
  }
  return items;
}

export function solve(): Solution {
  const sigs = readSignatures("data/44.txt");

  // Group signatures by r; any group with two members shares a nonce.
  const firstWithR = new Map<bigint, number>();
  const pairs: [number, number][] = [];
  sigs.forEach((sig, i) => {
    const first = firstWithR.get(sig.r);
    if (first === undefined) firstWithR.set(sig.r, i);
    else pairs.push([first, i]);
  });

  const [i, j] = pairs[0];
  const [a, b] = [sigs[i], sigs[j]];
  const k = mod((a.m - b.m) * invmod(mod(a.s - b.s, Q), Q), Q); // both differences may be negative
  const x = keyFromNonce(a.m, a.r, a.s, k);

  return [fingerprint(x), {
    signatures: sigs.map((s) => ({ msg: s.msg, r: hexnum(s.r), s: hexnum(s.s), m: hexnum(s.m) })),
    pairs,
    used: [i, j],
    k: hexnum(k),
    x: hexnum(x),
    public_key_matches: modpow(G, x, P) === Y,
    fingerprint: fingerprint(x),
    fingerprint_ok: fingerprint(x) === EXPECTED_FINGERPRINT,
  }];
}
