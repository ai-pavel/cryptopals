/** Challenge 7 — AES in ECB mode: every block is decrypted independently. */
import { createDecipheriv } from "node:crypto";

import { readBase64, toHex, toUtf8, type Solution } from "./lib.ts";

const KEY = "YELLOW SUBMARINE";

/** The block transform comes from node:crypto, the ECB loop is ours. */
function ecbDecrypt(key: string, data: Uint8Array): Uint8Array {
  const aes = createDecipheriv("aes-128-ecb", key, null).setAutoPadding(false);
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += 16) {
    out.set(aes.update(data.subarray(i, i + 16)), i);
  }
  return out;
}

export function solve(): Solution {
  const ct = readBase64("data/7.txt");
  const padded = ecbDecrypt(KEY, ct);
  const plaintext = toUtf8(padded.subarray(0, -padded.at(-1)!)); // strip PKCS#7
  const blocks: { ciphertext: string; plaintext: string }[] = [];
  for (let i = 0; i < ct.length; i += 16) {
    blocks.push({
      ciphertext: toHex(ct.subarray(i, i + 16)),
      plaintext: toHex(padded.subarray(i, i + 16)),
    });
  }
  return [plaintext.split("\n")[0], { key: KEY, blocks, plaintext }];
}
