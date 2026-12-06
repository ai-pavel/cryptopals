/** Challenge 18 — Implement CTR, the stream cipher mode. */
import {
  blockEncryptor, blocks, concat, counterBlock, ctr, equal, fromUtf8, toHex, toUtf8,
  type Solution,
} from "./lib.ts";

const KEY = "YELLOW SUBMARINE";
const CIPHERTEXT: Uint8Array = Buffer.from(
  "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==", "base64");

export function solve(): Solution {
  const encrypt = blockEncryptor(fromUtf8(KEY));
  const plain: Uint8Array[] = [];
  const steps = blocks(CIPHERTEXT).map((block, i) => {
    const counter = counterBlock(0, i); // nonce || block number
    const stream = encrypt(counter).subarray(0, block.length);
    const pt = block.map((b, j) => b ^ stream[j]);
    plain.push(pt);
    return { counter: toHex(counter), keystream: toHex(stream), ct: toHex(block), pt: toHex(pt) };
  });
  const text = toUtf8(concat(...plain));
  return [text, {
    key: KEY,
    nonce: 0,
    steps,
    plaintext: text,
    roundtrip: equal(ctr(fromUtf8(KEY), 0, fromUtf8(text)), CIPHERTEXT), // the library-style helper agrees
  }];
}
