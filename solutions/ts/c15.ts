/** Challenge 15 — PKCS#7 padding validation. */
import { pkcs7Unpad, toHex, toUtf8, type Solution } from "./lib.ts";

const bytes = (text: string): Uint8Array => Buffer.from(text, "latin1");

const CASES = [
  bytes("ICE ICE BABY\x04\x04\x04\x04"),
  bytes("ICE ICE BABY\x05\x05\x05\x05"),
  bytes("ICE ICE BABY\x01\x02\x03\x04"),
  bytes("YELLOW SUBMARINE" + "\x10".repeat(16)), // a whole block of padding is valid
  bytes("ICE ICE BABY!!!\x01"),
  bytes("ICE ICE BABY\x00\x00\x00\x00"),          // zero is never a valid padding byte
  bytes("ICE ICE BABY\x04\x04\x04"),              // not a multiple of the block size
];

export function solve(): Solution {
  const steps: { input: string; valid: boolean; reason: string; stripped: string }[] = [];
  for (const input of CASES) {
    try {
      const stripped = toUtf8(pkcs7Unpad(input));
      steps.push({ input: toHex(input), valid: true, reason: "ok", stripped });
    } catch (e) {
      steps.push({ input: toHex(input), valid: false, reason: (e as Error).message, stripped: "" });
    }
  }
  return [steps[0].stripped, { steps }];
}
