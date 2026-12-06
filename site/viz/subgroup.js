// Shared by challenges 57–59: a secret collected residue by residue (x mod r for small primes r),
// with a bar that shows how many bits of it are pinned down so far.
import { tr, h } from "./common.js";
import { stepTable } from "./parties.js";

/** log2 of a positive BigInt, precise enough for a progress bar and one decimal place. */
export function log2big(n) {
  const s = n.toString(2), head = s.slice(0, 53);
  return s.length - head.length + Math.log2(parseInt(head, 2));
}

/** An integer with thin spaces between groups of three digits. */
export const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
export const dec1 = (v) => v.toFixed(1);

/** Running totals of log2(r): after step i the secret is known modulo a product of that many bits. */
export function knownBits(steps) {
  let acc = 0;
  return steps.map((s) => (acc += Math.log2(s.r)));
}

/**
 * A bar of bits. parts: [{bits, alt}] drawn one after another (alt = hatched), need: where the vertical
 * mark stands, scale: the bit count of the full width. The caption carries the numbers in words.
 */
export function bitsBar({ parts, need, scale, caption }) {
  const pct = (v) => `${Math.max(0, Math.min(100, (100 * v) / scale)).toFixed(2)}%`;
  return h("div", { class: "bitsbar" },
    h("div", { class: "wrap" },
      h("div", { class: "track" }, parts.map((p) => h("i", { class: p.alt ? "alt" : "", style: `width:${pct(p.bits)}` }))),
      h("div", { class: "need", style: `left:${pct(need)}`, title: tr("Столько бит нужно", "This many bits are needed") })),
    h("div", { class: "cap" }, caption));
}

/** The standard caption: known so far against what is needed. */
export const bitsCaption = (known, need) => known >= need
  ? tr(`известно ${dec1(known)} бит — больше нужных ${dec1(need)} (черта)`, `${dec1(known)} bits known — more than the ${dec1(need)} needed (the mark)`)
  : tr(`известно ${dec1(known)} бит из ${dec1(need)} нужных (черта)`, `${dec1(known)} bits known of the ${dec1(need)} needed (the mark)`);

/**
 * The table of all residues; row `current` is marked, later rows are dimmed and their results hidden.
 * first: optional leading column {title, cell(step)}.
 */
export function residueTable(steps, current, first = null) {
  const cum = knownBits(steps);
  const head = [first?.title, "r", "x mod r", tr("проверок MAC", "MAC checks"), tr("+ бит", "+ bits"), tr("всего бит", "bits in all")]
    .filter((t) => t !== undefined);
  const rows = steps.map((s, i) => {
    const seen = current < 0 || i <= current;
    const cells = [num(s.r), seen ? num(s.residue) : "?", seen ? num(s.tries ?? s.residue + 1) : "?",
      dec1(Math.log2(s.r)), seen ? dec1(cum[i]) : "?"];
    return first ? [first.cell(s), ...cells] : cells;
  });
  const table = stepTable(head, rows, current, "num");
  table.style.maxHeight = "none"; // at most 17 rows: show them all, keep only the sideways scroll
  return table;
}
