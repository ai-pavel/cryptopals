/**
 * Challenge 29 — Break a SHA-1 keyed MAC using length extension.
 *
 * A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
 * a valid MAC for key || message || padding || extra without ever knowing the key.
 */
import {
  concat, equal, fromUtf8, mdPadding, Rng, sha1, toHex, toUtf8, toWords, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8(
  "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon");
const EXTRA = fromUtf8(";admin=true");
const rng = new Rng(29);
const KEY = rng.bytes(rng.randint(4, 24)); // the attacker knows neither the key nor its length

function verify(message: Uint8Array, tag: Uint8Array): boolean {
  return equal(sha1(concat(KEY, message)), tag);
}

export function solve(): Solution {
  const tag = sha1(concat(KEY, MESSAGE));
  const registers = toWords(tag, true); // the digest is the internal state a..e

  const steps: { key_len: number; glue_len: number; tag: string; valid: boolean }[] = [];
  let forgedMessage: Uint8Array = new Uint8Array(0);
  let forgedTag: Uint8Array = new Uint8Array(0);
  for (let keyLen = 0; keyLen <= 32; keyLen++) {
    const glue = mdPadding(keyLen + MESSAGE.length, true); // padding the server's hash already absorbed
    const candidate = concat(MESSAGE, glue, EXTRA);
    const newTag = sha1(EXTRA, registers, keyLen + MESSAGE.length + glue.length);
    const ok = verify(candidate, newTag);
    steps.push({ key_len: keyLen, glue_len: glue.length, tag: toHex(newTag), valid: ok });
    if (ok) {
      [forgedMessage, forgedTag] = [candidate, newTag];
      break;
    }
  }

  const keyLen = steps.at(-1)!.key_len;
  return [toHex(forgedTag), {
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
