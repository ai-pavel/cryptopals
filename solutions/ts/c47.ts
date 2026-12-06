/**
 * Challenge 47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case).
 *
 * The server reveals whether a decrypted block starts with 00 02. Multiplying the ciphertext by
 * chosen numbers and watching that one bit narrows the plaintext down to a single value.
 */
import { bb98Run, fromUtf8, type Solution } from "./lib.ts";

export function solve(): Solution {
  return bb98Run(4743, 128, fromUtf8("kick it, CC"));
}
