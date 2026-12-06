/**
 * Challenge 30 — Break an MD4 keyed MAC using length extension.
 *
 * The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
 */
import {
  concat, equal, fromUtf8, md4, mdPadding, Rng, toHex, toUtf8, toWords, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8(
  "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon");
const EXTRA = fromUtf8(";admin=true");
const rng = new Rng(30);
const KEY = rng.bytes(rng.randint(4, 24));

function verify(message: Uint8Array, tag: Uint8Array): boolean {
  return equal(md4(concat(KEY, message)), tag);
}

export function solve(): Solution {
  const tag = md4(concat(KEY, MESSAGE));
  const registers = toWords(tag, false);

  const steps: { key_len: number; glue_len: number; tag: string; valid: boolean }[] = [];
  let forgedMessage: Uint8Array = new Uint8Array(0);
  let forgedTag: Uint8Array = new Uint8Array(0);
  for (let keyLen = 0; keyLen <= 32; keyLen++) {
    const glue = mdPadding(keyLen + MESSAGE.length, false);
    const candidate = concat(MESSAGE, glue, EXTRA);
    const newTag = md4(EXTRA, registers, keyLen + MESSAGE.length + glue.length);
    const ok = verify(candidate, newTag);
    steps.push({ key_len: keyLen, glue_len: glue.length, tag: toHex(newTag), valid: ok });
    if (ok) {
      [forgedMessage, forgedTag] = [candidate, newTag];
      break;
    }
  }

  const keyLen = steps.at(-1)!.key_len;
  return [toHex(forgedTag), {
    test_vector: {
      input: "abc", md4: toHex(md4(fromUtf8("abc"))), expected: "a448017aaf21d8525fc10ae87aa6729d",
    },
    message: toUtf8(MESSAGE),
    extra: toUtf8(EXTRA),
    original_tag: toHex(tag),
    registers,
    steps,
    key_len: keyLen,
    key_len_correct: keyLen === KEY.length,
    forged_message: toHex(forgedMessage),
    forged_tag: toHex(forgedTag),
    accepted: verify(forgedMessage, forgedTag),
  }];
}
