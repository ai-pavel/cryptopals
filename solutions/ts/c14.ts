/**
 * Challenge 14 — Byte-at-a-time ECB decryption (Harder).
 *
 * Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
 * We first find how many bytes align our input to a block boundary, then attack as before.
 */
import { dictionary, fill, SECRET, type Oracle, type Step } from "./c12.ts";
import {
  concat, ecbEncrypt, hexBlocks, pkcs7Pad, Rng, toHex, toUtf8, type Solution,
} from "./lib.ts";

const BLOCK = 16;

function makeOracle(): [oracle: Oracle, prefixLen: number] {
  const rng = new Rng(14);
  const key = rng.bytes(16);
  const prefix = rng.bytes(rng.randint(5, 40));
  return [(data) => ecbEncrypt(key, pkcs7Pad(concat(prefix, data, SECRET))), prefix.length];
}

/** Index of the first block that equals the next one, or -1. */
function firstDouble(ct: Uint8Array): number {
  const bs = hexBlocks(ct);
  return bs.findIndex((b, j) => j + 1 < bs.length && b === bs[j + 1]);
}

export function solve(): Solution {
  const [oracle, truePrefixLen] = makeOracle();

  // 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
  //    The extra bytes beyond 32 are exactly what completes the prefix's last block.
  const probe: { n: number; double: number }[] = [];
  let n = 2 * BLOCK;
  let start = -1;
  for (; n < 3 * BLOCK; n++) {
    start = firstDouble(oracle(fill(n)));
    probe.push({ n, double: start });
    if (start >= 0) break;
  }
  const align = n - 2 * BLOCK; // bytes needed to finish the prefix's last block
  const prefixLen = start * BLOCK - align;

  // 2. Secret length, as in challenge 12 but behind the aligned prefix.
  const base = oracle(fill(align)).length;
  let k = 1;
  while (oracle(fill(align + k)).length === base) k++;
  const secretLen = base - start * BLOCK - k;

  // 3. The challenge 12 attack, with every block index shifted by `start`.
  const recovered = new Uint8Array(secretLen);
  const steps: Step[] = [];
  for (let i = 0; i < secretLen; i++) {
    const pad = BLOCK - 1 - (i % BLOCK);
    const block = Math.floor(i / BLOCK);
    const tail = concat(fill(pad), recovered.subarray(0, i)).subarray(1 - BLOCK);
    const out = hexBlocks(oracle(concat(fill(align), dictionary(tail), fill(pad))));
    const target = out[start + 256 + block];
    const byte = out.indexOf(target, start) - start;
    recovered[i] = byte;
    steps.push({ i, pad, block, tail: toHex(tail), target, byte });
  }

  const text = toUtf8(recovered);
  return [text.split("\n")[0], {
    probe,
    align,
    start_block: start,
    prefix_len: prefixLen,
    prefix_len_correct: prefixLen === truePrefixLen,
    secret_len: secretLen,
    steps,
    recovered: text,
  }];
}
