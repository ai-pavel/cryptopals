// Shared by challenges 19 and 20: ciphertexts under one keystream laid out as a grid, one column per keystream byte.
import { tr, h, chr, hex2, kv, verdict } from "./common.js";

/**
 * lines: recovered texts as byte arrays; raw: the ciphertexts as byte arrays, or null when the trace has none;
 * columns: [{key, correct}] per keystream byte. Returns the nodes of the grid and of the recovered lines.
 */
export function columnGrid({ lines, raw, columns }) {
  const width = columns.length;
  const samples = columns.map((_, c) => lines.filter((l) => l.length > c).length);
  const L_SHOW = tr("Показать шифртекст", "Show ciphertext"), L_HIDE = tr("Показать расшифровку", "Show decryption");
  const tableBox = h("div", { class: "scroll" });
  const colInfo = h("div");
  let showRaw = false, sel = 0;

  const info = () => {
    const c = columns[sel];
    colInfo.replaceChildren(kv({ [tr("столбец", "column")]: sel, [tr("строк в столбце", "lines in column")]: samples[sel],
      [tr("подобранный байт гаммы", "keystream byte guessed")]: `0x${hex2(c.key)}` }),
      verdict(c.correct, tr("совпал с настоящей гаммой", "equals the real keystream byte"), tr("не совпал с настоящей гаммой", "differs from the real keystream byte")));
  };
  const draw = () => {
    const cls = (c) => `${columns[c].correct ? "" : "miss"} ${c === sel ? "hl" : ""}`;
    const pick = (node, c) => {
      node.onmouseenter = node.onclick = () => { if (sel !== c) { sel = c; draw(); } };
      return node;
    };
    const t = h("table", { class: "grid tight" });
    t.append(
      h("tr", {}, h("th", {}, tr("столбец", "column")), columns.map((_, c) => pick(h("th", { class: cls(c) }, String(c)), c))),
      h("tr", {}, h("th", {}, tr("строк", "lines")), columns.map((_, c) => pick(h("th", { class: cls(c) }, String(samples[c])), c))),
      h("tr", {}, h("th", {}, tr("угадан", "guessed")), columns.map((k, c) => pick(h("th", { class: cls(c) }, k.correct ? "✓" : "✗"), c))),
      h("tr", { class: "key" }, h("th", {}, tr("гамма", "keystream")), columns.map((k, c) => pick(h("td", { class: cls(c) }, hex2(k.key)), c))));
    lines.forEach((line, r) => {
      t.append(h("tr", {}, h("th", {}, String(r)), columns.map((_, c) => {
        if (c >= line.length) return h("td", {}, "");
        return pick(h("td", { class: cls(c) }, showRaw ? hex2(raw[r][c]) : chr(line[c])), c);
      })));
    });
    const left = tableBox.scrollLeft, top = tableBox.scrollTop;
    tableBox.replaceChildren(t);
    tableBox.scrollLeft = left;
    tableBox.scrollTop = top;
    info();
  };
  const toggle = raw ? h("button", { type: "button", style: "font:inherit;margin-bottom:8px", onclick: () => {
    showRaw = !showRaw; toggle.textContent = showRaw ? L_HIDE : L_SHOW; draw();
  } }, L_SHOW) : null;
  draw();

  const anyMiss = columns.some((c) => !c.correct);
  const pre = h("pre", { class: "text" }, lines.flatMap((line, r) => {
    const out = [];
    for (let c = 0; c < line.length; c++) {
      const ch = line[c] >= 32 && line[c] < 127 ? String.fromCharCode(line[c]) : "·";
      out.push(c < width && !columns[c].correct ? h("mark", {}, ch) : ch);
    }
    if (r < lines.length - 1) out.push("\n");
    return out;
  }));
  return {
    // Callers spread these into append(), which would print a null as text.
    grid: [toggle, tableBox,
      h("div", { class: "legend" },
        h("span", {}, "✓ / ✗ — ", tr("байт гаммы в столбце угадан верно / неверно", "the keystream byte of the column was guessed right / wrong")),
        anyMiss ? h("span", {}, h("i", { class: "miss-swatch" }), tr("столбец с ошибкой", "a column guessed wrong")) : null),
      colInfo].filter(Boolean),
    text: [pre, anyMiss ? h("div", { class: "legend" }, h("span", {}, h("i", { style: "background:var(--series-4)" }),
      tr("символы из неверно угаданных столбцов", "characters from the columns guessed wrong"))) : null].filter(Boolean),
    samples,
  };
}
