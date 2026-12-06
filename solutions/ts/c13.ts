/**
 * Challenge 13 — ECB cut-and-paste.
 *
 * ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
 * We build a block that decrypts to "admin" + padding and paste it after "...&role=".
 */
import {
  ecbDecrypt, ecbEncrypt, fromHex, fromUtf8, hexBlocks, pkcs7Pad, pkcs7Unpad, Rng, toHex, toUtf8,
  type Solution,
} from "./lib.ts";

const KEY = new Rng(13).bytes(16);

type Step = { title: string; email_hex: string; plain: string[]; cipher: string[]; take: number[] };

function parseKv(text: string): Record<string, string> {
  return Object.fromEntries(text.split("&").map((pair) => {
    const eq = pair.indexOf("=");
    return [pair.slice(0, eq), pair.slice(eq + 1)];
  }));
}

function profileFor(email: string): string {
  email = email.replace(/[&=]/g, ""); // eat the metacharacters
  return `email=${email}&uid=10&role=user`;
}

function oracle(email: string): Uint8Array {
  return ecbEncrypt(KEY, pkcs7Pad(fromUtf8(profileFor(email))));
}

/** One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`. */
function step(title: string, email: string, take: number[]): Step {
  const padded = pkcs7Pad(fromUtf8(profileFor(email)));
  return {
    title,
    email_hex: toHex(fromUtf8(email)),
    plain: hexBlocks(padded),
    cipher: hexBlocks(oracle(email)),
    take,
  };
}

export function solve(): Solution {
  // "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
  const emailA = "foo12@bar.com";
  // 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
  const emailB = "A".repeat(10) + toUtf8(pkcs7Pad(fromUtf8("admin")));

  const a = step("prefix", emailA, [0, 1]);
  const b = step("admin", emailB, [1]);
  const forged = fromHex(a.cipher[0] + a.cipher[1] + b.cipher[1]);

  const decrypted = toUtf8(pkcs7Unpad(ecbDecrypt(KEY, forged)));
  const profile = parseKv(decrypted);
  return [profile.role, { steps: [a, b], forged: hexBlocks(forged), decrypted, profile }];
}
