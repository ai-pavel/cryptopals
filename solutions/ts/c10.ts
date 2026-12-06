/** Challenge 10 — Implement CBC mode on top of the single-block AES primitive. */
import {
  blockDecryptor, blocks, cbcEncrypt, concat, fromUtf8, pkcs7Unpad, readBase64, toHex, toUtf8,
  type Solution,
} from "./lib.ts";

const KEY = "YELLOW SUBMARINE";
const IV = new Uint8Array(16);

export function solve(): Solution {
  const ct = readBase64("data/10.txt");
  const key = fromUtf8(KEY);

  const decrypt = blockDecryptor(key);
  const steps: { ct: string; dec: string; prev: string; pt: string }[] = [];
  const plain: Uint8Array[] = [];
  let prev = IV;
  for (const block of blocks(ct)) {
    const dec = decrypt(block);                // AES^-1 of the ciphertext block
    const pt = dec.map((b, i) => b ^ prev[i]); // XOR with the previous ciphertext block
    steps.push({ ct: toHex(block), dec: toHex(dec), prev: toHex(prev), pt: toHex(pt) });
    plain.push(pt);
    prev = block;
  }
  const padded = concat(...plain);
  const plaintext = toUtf8(pkcs7Unpad(padded));

  return [plaintext.split("\n")[0], {
    key: KEY,
    iv: toHex(IV),
    steps,
    plaintext,
    roundtrip: toHex(cbcEncrypt(key, IV, padded)) === toHex(ct), // encrypting again gives the file back
  }];
}
