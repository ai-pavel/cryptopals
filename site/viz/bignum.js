// Big numbers of the public-key challenges: they arrive as long hex strings and are shown shortened,
// with the bit length next to them and the full value one click (or one hover) away.
import { tr, h } from "./common.js";

/** Bit length of a hex string; zero has no bits. */
export const bitLen = (hex) => {
  const s = hex.replace(/^0+/, "");
  return s ? (s.length - 1) * 4 + parseInt(s[0], 16).toString(2).length : 0;
};
const FULL = 20; // up to this many hex digits a value is printed whole
const isShort = (hex) => hex.length <= FULL;
/** Tiny values are printed in decimal, medium ones as full hex, long ones as "head…tail". */
export const shortHex = (hex, keep = 8) =>
  hex.length <= 8 ? String(parseInt(hex, 16)) : isShort(hex) ? `0x${hex}` : `0x${hex.slice(0, keep)}…${hex.slice(-keep)}`;
// A plain space first, so a narrow box may break the line between the value and its length.
const lenNote = (hex) => [" ", h("span", { class: "len" }, `· ${bitLen(hex)} ${tr("бит", "bits")}`)];

/** Inline form: the shortened value, the full one in the tooltip. */
export function big(hex) {
  if (isShort(hex)) return h("span", { class: "mono" }, shortHex(hex));
  return h("span", { class: "mono", title: hex }, shortHex(hex), lenNote(hex));
}

/**
 * One labelled number on its own line. A long value becomes a <details>: the summary shows the
 * shortened form, opening it shows every digit in a box that wraps and scrolls.
 * extra is an optional node or string appended after the value (a remark, a marker).
 */
export function bigRow(label, hex, extra = null) {
  const lab = h("span", { class: "lab" }, `${label} = `);
  const val = h("span", { class: "val" }, shortHex(hex)); // never broken in the middle
  if (isShort(hex)) return h("div", { class: "bignum" }, lab, val, extra);
  return h("details", { class: "bignum" },
    h("summary", { title: tr("Показать число целиком", "Show the whole number") }, lab, val, lenNote(hex), extra),
    h("div", { class: "full" }, hex));
}

/** Converts a hex string from the trace to a BigInt, for checks done in the browser. */
export const toBig = (hex) => BigInt(`0x${hex || "0"}`);
