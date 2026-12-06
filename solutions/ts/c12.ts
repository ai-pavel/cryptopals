/**
 * Challenge 12 — Byte-at-a-time ECB decryption (Simple).
 *
 * The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
 * byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
 */
import {
  concat, countRepeats, ecbEncrypt, fromUtf8, hexBlocks, pkcs7Pad, Rng, toHex, toUtf8,
  type Solution,
} from "./lib.ts";

export const SECRET: Uint8Array = Buffer.from(
  "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" +
  "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" +
  "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" +
  "YnkK", "base64");

export type Oracle = (data: Uint8Array) => Uint8Array;
export type Step = { i: number; pad: number; block: number; tail: string; target: string; byte: number };

/** A run of n filler bytes. */
export const fill = (n: number): Uint8Array => fromUtf8("A".repeat(n));

/** All 256 candidate blocks: the known tail followed by every possible last byte. */
export function dictionary(tail: Uint8Array): Uint8Array {
  return concat(...Array.from({ length: 256 }, (_, c) => concat(tail, Uint8Array.of(c))));
}

function makeOracle(): Oracle {
  const key = new Rng(12).bytes(16);
  return (data) => ecbEncrypt(key, pkcs7Pad(concat(data, SECRET)));
}

export function solve(): Solution {
  const oracle = makeOracle();

  // 1. Block size and secret length: grow the input until the ciphertext gets longer.
  const base = oracle(fill(0)).length;
  const probe = [{ n: 0, len: base }];
  let n = 0;
  while (probe.at(-1)!.len === base) {
    n++;
    probe.push({ n, len: oracle(fill(n)).length });
  }
  const blockSize = probe.at(-1)!.len - base;
  const secretLen = base - n;

  // 2. Confirm ECB: identical input blocks must give identical output blocks.
  const is_ecb = countRepeats(oracle(fill(3 * blockSize))) > 0;

  // 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
  //    followed by the padding that puts the unknown byte at the end of a block.
  const recovered = new Uint8Array(secretLen);
  const steps: Step[] = [];
  for (let i = 0; i < secretLen; i++) {
    const pad = blockSize - 1 - (i % blockSize);
    const block = Math.floor(i / blockSize);
    // The 15 known bytes before the unknown one.
    const tail = concat(fill(pad), recovered.subarray(0, i)).subarray(1 - blockSize);
    const out = hexBlocks(oracle(concat(dictionary(tail), fill(pad))));
    const target = out[256 + block];
    const byte = out.indexOf(target); // which candidate block equals the target block
    recovered[i] = byte;
    steps.push({ i, pad, block, tail: toHex(tail), target, byte });
  }

  const text = toUtf8(recovered);
  return [text.split("\n")[0], {
    probe,
    block_size: blockSize,
    secret_len: secretLen,
    is_ecb,
    steps,
    recovered: text,
  }];
}
