/**
 * Challenge 26 — CTR bitflipping.
 *
 * In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
 * plaintext bit — and, unlike CBC, nothing else is damaged.
 */
import { concat, ctr, fromUtf8, Rng, toHex, type Solution } from "./lib.ts";

const PREFIX = fromUtf8("comment1=cooking%20MCs;userdata=");
const SUFFIX = fromUtf8(";comment2=%20like%20a%20pound%20of%20bacon");
const KEY = new Rng(26).bytes(16);
const NONCE = 0;

function encrypt(userdata: string): Uint8Array {
  const quoted = userdata.replaceAll(";", "%3B").replaceAll("=", "%3D");
  return ctr(KEY, NONCE, concat(PREFIX, fromUtf8(quoted), SUFFIX));
}

function decrypt(ct: Uint8Array): Uint8Array {
  return ctr(KEY, NONCE, ct);
}

function isAdmin(ct: Uint8Array): boolean {
  return Buffer.from(decrypt(ct)).includes(";admin=true;");
}

export function solve(): Solution {
  const userdata = ":admin<true:"; // one bit away from ";admin=true;" and not quoted
  const original = encrypt(userdata);
  const ct = Uint8Array.from(original);
  const before = decrypt(original);

  const steps: Record<string, number | string>[] = [];
  for (const offset of [0, 6, 11]) {
    const pos = PREFIX.length + offset; // our data sits right after the known prefix
    const old = ct[pos];
    ct[pos] ^= 1;
    const now = decrypt(ct);
    steps.push({
      pos, offset, ct_before: old, ct_after: ct[pos],
      pt_before: before[pos], pt_after: now[pos], plain: toHex(now),
    });
  }

  const admin = isAdmin(ct);
  return [String(admin), {
    userdata,
    start: PREFIX.length,
    cipher: toHex(original),
    plain: toHex(before),
    admin_before: isAdmin(original),
    steps,
    cipher_after: toHex(ct),
    admin_after: admin,
  }];
}
