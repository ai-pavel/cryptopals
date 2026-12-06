// Shared by challenges 21 and 23: a 32-bit word going through the four tempering (or untempering) steps.
import { tr, h, bits } from "./common.js";

const hex8 = (v) => `0x${v.toString(16).padStart(8, "0")}`;

/** The four tempering operations in the order MT19937 applies them. */
export const TEMPER_OPS = ["y ^= y >> 11", "y ^= (y << 7) & 0x9D2C5680", "y ^= (y << 15) & 0xEFC60000", "y ^= y >> 18"];

/** The same transform in JavaScript, used to cross-check an untempered word. */
export function temper(y) {
  y ^= y >>> 11;
  y ^= (y << 7) & 0x9D2C5680;
  y ^= (y << 15) & 0xEFC60000;
  y ^= y >>> 18;
  return y >>> 0;
}

// 32 bits in groups of 8; the bits that differ from prev are wrapped in <mark>.
function bitRow(v, prev) {
  const cur = bits(v, 32), old = prev === null ? cur : bits(prev, 32);
  const out = [];
  for (let i = 0; i < 32; i++) {
    if (i && i % 8 === 0) out.push(" ");
    out.push(cur[i] === old[i] ? cur[i] : h("mark", {}, cur[i]));
  }
  return out;
}

/** start is the input word, stages the value after each operation, ops their captions. */
export function stageCards(start, startLabel, stages, ops) {
  const values = [start, ...stages], labels = [startLabel, ...ops];
  return [
    h("div", { class: "cards" }, values.map((v, k) => {
      const prev = k ? values[k - 1] : null;
      const changed = k ? bits((v ^ prev) >>> 0, 32).replaceAll("0", "").length : 0;
      return h("div", { class: "card" },
        h("div", { style: "color:var(--text-secondary);margin-bottom:4px" }, `${k}. ${labels[k]}`),
        h("div", {}, bitRow(v, prev)),
        h("div", { style: "color:var(--text-muted);margin-top:4px" },
          `${hex8(v)} · ${v}${k ? ` · ${tr("изменилось бит", "bits changed")}: ${changed}` : ""}`));
    })),
    h("div", { class: "legend" }, h("span", {}, h("i", { style: "background:var(--series-4)" }),
      tr("биты, изменившиеся на этом шаге", "bits changed by this step"))),
  ];
}
