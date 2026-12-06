/**
 * Challenge 25 — Break "random access read/write" AES CTR.
 *
 * An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
 * ciphertext makes it return the keystream itself.
 */
import {
  ctr, ecbDecrypt, equal, fromUtf8, pkcs7Unpad, readBase64, Rng, toHex, toUtf8, type Solution,
} from "./lib.ts";

const KEY = new Rng(25).bytes(16);
const NONCE = 0;

/** The exposed API: replace plaintext bytes at offset and return the new ciphertext. */
function edit(ct: Uint8Array, offset: number, newText: Uint8Array): Uint8Array {
  const plain = ctr(KEY, NONCE, ct);
  plain.set(newText, offset);
  return ctr(KEY, NONCE, plain);
}

export function solve(): Solution {
  const secret = pkcs7Unpad(ecbDecrypt(fromUtf8("YELLOW SUBMARINE"), readBase64("data/25.txt")));
  const ct = ctr(KEY, NONCE, secret);

  const keystream = edit(ct, 0, new Uint8Array(ct.length)); // zeros XOR keystream = keystream
  const recovered = ct.map((b, i) => b ^ keystream[i]);

  const text = toUtf8(recovered);
  return [text.split("\n")[0], {
    length: ct.length,
    ciphertext_head: toHex(ct.subarray(0, 32)),
    keystream_head: toHex(keystream.subarray(0, 32)),
    plaintext_head: toHex(recovered.subarray(0, 32)),
    edits: 1,
    plaintext: text,
    correct: equal(recovered, secret),
  }];
}
