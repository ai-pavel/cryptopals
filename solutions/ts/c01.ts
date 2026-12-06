/** Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand). */
import { fromHex, type Solution } from "./lib.ts";

const INPUT =
  "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f" +
  "6e6f7573206d757368726f6f6d";
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function base64Encode(data: Uint8Array): string {
  let out = "";
  for (let i = 0; i < data.length; i += 3) {
    const chunk = data.subarray(i, i + 3);
    const n = (chunk[0] << 16) | ((chunk[1] ?? 0) << 8) | (chunk[2] ?? 0); // 24 bits
    const chars = [18, 12, 6, 0].map((shift) => ALPHABET[(n >> shift) & 63]);
    chars.fill("=", chunk.length + 1); // '=' padding
    out += chars.join("");
  }
  return out;
}

export function solve(): Solution {
  const raw = fromHex(INPUT);
  const b64 = base64Encode(raw);
  return [b64, { input_hex: INPUT, base64: b64 }];
}
