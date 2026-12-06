/**
 * Challenge 42 — Bleichenbacher's e=3 RSA Attack.
 *
 * A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
 * that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
 * take an ordinary cube root: no private key is involved.
 */
import {
  concat, equal, fromBytes, fromHex, fromUtf8, hexnum, icbrt, modpow, Rng, rsaKeygen, sha1, toBytes, toHex,
  toUtf8, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("hi mom");
const ASN1_SHA1 = fromHex("3021300906052b0e03021a05000414");
const SIZE = 128; // bytes in a 1024-bit modulus

/** 00 ASN.1 HASH: what must follow the FF bytes. */
const tail = (message: Uint8Array): Uint8Array => concat(Uint8Array.of(0), ASN1_SHA1, sha1(message));

function sloppyVerify(n: bigint, message: Uint8Array, signature: bigint): boolean {
  const block = toBytes(modpow(signature, 3n, n), SIZE);
  if (block[0] !== 0 || block[1] !== 1) return false;
  let i = 2;
  while (i < SIZE && block[i] === 0xff) i++;
  if (i === 2) return false;
  const expected = tail(message);
  return equal(block.subarray(i, i + expected.length), expected); // the bug: ignores what follows
}

function strictVerify(n: bigint, message: Uint8Array, signature: bigint): boolean {
  const block = toBytes(modpow(signature, 3n, n), SIZE);
  const expected = tail(message);
  const ff = new Uint8Array(SIZE - 2 - expected.length).fill(0xff);
  return equal(block, concat(Uint8Array.of(0, 1), ff, expected));
}

export function solve(): Solution {
  const key = rsaKeygen(new Rng(42), 512);
  const { n } = key;

  const prefix = concat(Uint8Array.of(0, 1, 0xff), tail(MESSAGE));
  const target = fromBytes(concat(prefix, new Uint8Array(SIZE - prefix.length)));
  const forged = icbrt(target) + 1n; // the next integer up: its cube keeps the prefix intact
  const cubed = toBytes(forged ** 3n, SIZE);

  const padded = concat(Uint8Array.of(0, 1), new Uint8Array(SIZE - 38).fill(0xff), tail(MESSAGE));
  const real = modpow(fromBytes(padded), key.d, n);
  const accepted = sloppyVerify(n, MESSAGE, forged);
  return [String(accepted), {
    message: toUtf8(MESSAGE),
    digest: toHex(sha1(MESSAGE)),
    prefix: toHex(prefix),
    forged: hexnum(forged),
    cubed: toHex(cubed),
    garbage_len: SIZE - prefix.length,
    wraps_modulus: forged ** 3n >= n,
    sloppy_accepts_forged: accepted,
    strict_accepts_forged: strictVerify(n, MESSAGE, forged),
    strict_accepts_real: strictVerify(n, MESSAGE, real),
  }];
}
