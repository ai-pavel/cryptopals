/** Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message). */
import { concat, equal, fromUtf8, Rng, sha1, toHex, type Solution } from "./lib.ts";

const KEY = new Rng(28).bytes(16);
const MESSAGE = "transfer 100 coins to alice";

function mac(message: string): Uint8Array {
  return sha1(concat(KEY, fromUtf8(message)));
}

function verify(message: string, tag: Uint8Array): boolean {
  return equal(mac(message), tag);
}

export function solve(): Solution {
  const tag = mac(MESSAGE);
  const tampered = MESSAGE.replace("100", "900");
  const keyless = sha1(fromUtf8(tampered));
  const checks = [
    { case: "original", message: MESSAGE, tag: toHex(tag), valid: verify(MESSAGE, tag) },
    { case: "tampered_message", message: tampered, tag: toHex(tag), valid: verify(tampered, tag) },
    // Without the key the best an outsider can do is hash the message alone.
    { case: "tag_without_key", message: tampered, tag: toHex(keyless), valid: verify(tampered, keyless) },
  ];
  return [toHex(tag), {
    test_vector: {
      input: "abc", sha1: toHex(sha1(fromUtf8("abc"))),
      expected: "a9993e364706816aba3e25717850c26c9cd0d89d",
    },
    key_len: KEY.length,
    checks,
  }];
}
