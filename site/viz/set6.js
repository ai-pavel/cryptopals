// Shared by the Set 6 visualizations: BigInt arithmetic for checks redone in the browser, and small widgets.
import { h, hexBytes } from "./common.js";

/** The remainder in the range 0 … m − 1, also for a negative a. */
export const mod = (a, m) => ((a % m) + m) % m;

/** The multiplicative inverse of a modulo m (extended Euclid); null if there is none. */
export function invmod(a, m) {
  let [r0, r1, x0, x1] = [mod(a, m), m, 1n, 0n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [x0, x1] = [x1, x0 - q * x1];
  }
  return r0 === 1n ? mod(x0, m) : null;
}

/** base^exp mod m by square-and-multiply. */
export function modpow(base, exp, m) {
  let result = 1n, b = mod(base, m);
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

/** The DSA subgroup order q given in the statement of challenge 43 and reused in 44 and 45. */
export const DSA_Q = BigInt("0xf4f47f05794b256174bba6e9b396a7707e563c5b");

/** A hex string of whole bytes: a number printed without leading zeros may have an odd length. */
export const evenHex = (hex) => (hex.length % 2 ? `0${hex}` : hex);

/** Bytes of a number given as hex. */
export const numBytes = (hex) => hexBytes(evenHex(hex));

/** A byte cell that shows only the hex value; cls is k1..k8 for a colour mark, "pad" for a placeholder. */
export const hexCell = (b, cls = "") =>
  h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, b.toString(16).padStart(2, "0")));
export const unknownCell = () => h("span", { class: "cell pad" }, h("span", { class: "x", style: "font-size:12px" }, "??"));

/** A progress meter; the caption next to it carries the numbers, the bar is only an illustration. */
export function meter(part, whole, caption) {
  const pct = Math.max(0, Math.min(100, (100 * part) / whole));
  return h("div", { class: "meter" }, h("div", { class: "track" }, h("i", { style: `width:${pct.toFixed(2)}%` })),
    h("span", { class: "cap" }, caption));
}
