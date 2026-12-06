/**
 * Challenge 50 — Hashing with CBC-MAC.
 *
 * With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
 * We write the new script, then add one "glue" block that steers the chain back into the state
 * the original script starts from, and append the original script after it.
 */
import {
  cbcEncrypt, concat, fromUtf8, hexBlocks, pkcs7Pad, toHex, toUtf8, xor, type Solution,
} from "./lib.ts";

const KEY = fromUtf8("YELLOW SUBMARINE");
const ORIGINAL = fromUtf8("alert('MZA who was that?');\n");
const TARGET = "296b8d7cb78a243dda4d0a61d33bbdd1";
const PAYLOAD = "alert('Ayo, the Wu is back!');//";
const LINE_BREAKERS = [0x0a, 0x0d, 0xe2]; // LF, CR and the lead byte of U+2028/U+2029 would end the comment
const ZERO_IV = new Uint8Array(16);

function cbcMac(message: Uint8Array): Uint8Array {
  return cbcEncrypt(KEY, ZERO_IV, pkcs7Pad(message)).subarray(-16);
}

export function solve(): Solution {
  // The glue block lands inside a // comment, so it must not contain a line break.
  // Vary a counter in the comment until it does not.
  let tries = 0;
  let prefix: Uint8Array;
  let glue: Uint8Array;
  do {
    prefix = fromUtf8(PAYLOAD + String(tries).padStart(16, "0"));  // exactly three blocks
    const state = cbcEncrypt(KEY, ZERO_IV, prefix).subarray(-16);  // CBC state after the new script
    glue = xor(state, ORIGINAL.subarray(0, 16));
    tries++;
  } while (LINE_BREAKERS.some((b) => glue.includes(b)));
  const forged = concat(prefix, glue, ORIGINAL.subarray(16));

  const mac = toHex(cbcMac(forged));
  return [mac, {
    original: toUtf8(ORIGINAL),
    original_mac: toHex(cbcMac(ORIGINAL)),
    target: TARGET,
    tries,
    forged_blocks: hexBlocks(forged),
    glue_block: prefix.length / 16,
    forged_mac: mac,
    match: mac === TARGET,
  }];
}
