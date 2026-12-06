/**
 * Challenge 16 — CBC bitflipping attacks.
 *
 * In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
 * Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
 * (and scrambles plaintext block i-1, which we do not care about).
 */
import {
  cbcDecrypt, cbcEncrypt, concat, fromUtf8, hexBlocks, pkcs7Pad, pkcs7Unpad, Rng,
  type Solution,
} from "./lib.ts";

const PREFIX = fromUtf8("comment1=cooking%20MCs;userdata=");
const SUFFIX = fromUtf8(";comment2=%20like%20a%20pound%20of%20bacon");
const rng = new Rng(16);
const KEY = rng.bytes(16);
const IV = rng.bytes(16);

function encrypt(userdata: string): Uint8Array {
  const quoted = userdata.replaceAll(";", "%3B").replaceAll("=", "%3D");
  return cbcEncrypt(KEY, IV, pkcs7Pad(concat(PREFIX, fromUtf8(quoted), SUFFIX)));
}

function decrypt(ct: Uint8Array): Uint8Array {
  return pkcs7Unpad(cbcDecrypt(KEY, IV, ct));
}

function isAdmin(ct: Uint8Array): boolean {
  return Buffer.from(decrypt(ct)).includes(";admin=true;");
}

export function solve(): Solution {
  // ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
  const userdata = ":admin<true:";
  const original = encrypt(userdata);
  const ct = Uint8Array.from(original);
  const before = decrypt(original);

  // The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
  const targetBlock = PREFIX.length / 16;
  const steps: Record<string, number | string[]>[] = [];
  for (const offset of [0, 6, 11]) {
    const pos = (targetBlock - 1) * 16 + offset;
    const old = ct[pos];
    ct[pos] ^= 1;
    const now = decrypt(ct);
    steps.push({
      block: targetBlock - 1,
      offset,
      ct_before: old,
      ct_after: ct[pos],
      pt_before: before[targetBlock * 16 + offset],
      pt_after: now[targetBlock * 16 + offset],
      cipher: hexBlocks(ct),
      plain: hexBlocks(now),
    });
  }

  const admin = isAdmin(ct);
  return [String(admin), {
    userdata,
    target_block: targetBlock,
    cipher: hexBlocks(original),
    plain: hexBlocks(before),
    admin_before: isAdmin(original),
    steps,
    admin_after: admin,
  }];
}
