/**
 * Challenge 27 — Recover the key from CBC with IV=Key.
 *
 * If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
 * P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
 */
import {
  blocks, cbcDecrypt, cbcEncrypt, concat, equal, fromUtf8, hexBlocks, pkcs7Pad, Rng, toHex,
  toLatin1, type Solution,
} from "./lib.ts";

const KEY = new Rng(27).bytes(16);
const MESSAGE = fromUtf8(
  "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon");

/** The receiver's error; it carries the decrypted bytes, as real systems often do. */
class NotAscii extends Error {
  readonly plain: Uint8Array;

  constructor(plain: Uint8Array) {
    super("not ASCII");
    this.plain = plain;
  }
}

function receive(ct: Uint8Array): void {
  const plain = cbcDecrypt(KEY, KEY, ct); // the bug: the key doubles as the IV
  if (plain.some((b) => b > 127)) throw new NotAscii(plain);
}

export function solve(): Solution {
  const ct = cbcEncrypt(KEY, KEY, pkcs7Pad(MESSAGE));
  const c = blocks(ct);
  const forged = concat(c[0], new Uint8Array(16), c[0], ...c.slice(3));

  let leaked: Uint8Array = new Uint8Array(0);
  try {
    receive(forged);
  } catch (e) {
    if (!(e instanceof NotAscii)) throw e;
    leaked = e.plain;
  }
  const p = blocks(leaked);
  const key = p[0].map((b, i) => b ^ p[2][i]);

  return [toHex(key), {
    cipher: hexBlocks(ct),
    forged: hexBlocks(forged),
    error_plain: hexBlocks(leaked),
    key: toHex(key),
    correct: equal(key, KEY),
    decrypted_with_key: toLatin1(cbcDecrypt(key, key, ct).subarray(0, MESSAGE.length)),
  }];
}
