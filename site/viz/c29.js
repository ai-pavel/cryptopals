// Challenge 29: length extension of the SHA-1 secret-prefix MAC.
import { lengthExtension } from "./length_ext.js";

export function render(el, d) {
  lengthExtension(el, d, { name: "SHA-1", regs: ["a", "b", "c", "d", "e"], bigEndian: true });
}
