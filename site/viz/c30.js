// Challenge 30: the same length extension against MD4 — four registers, little-endian.
import { lengthExtension } from "./length_ext.js";

export function render(el, d) {
  const v = d.test_vector;
  lengthExtension(el, d, { name: "MD4", regs: ["a", "b", "c", "d"], bigEndian: false,
    vector: v && { input: v.input, value: v.md4, expected: v.expected } });
}
