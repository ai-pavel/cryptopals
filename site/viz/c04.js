// Challenge 4: only one of 327 lines is encrypted with single-byte XOR.
import { tr, h, hexBytes, keyLabel, kv, barChart, cell } from "./common.js";

export function render(el, d) {
  const w = d.winner, wi = w.line - 1;
  const info = h("div");
  const show = (i) => {
    const r = d.per_line[i];
    info.replaceChildren(kv({ [tr("строка", "line")]: r.line, [tr("лучший ключ", "best key")]: keyLabel(r.key), [tr("оценка", "score")]: r.score,
      [tr("вывод", "verdict")]: i === wi ? tr("осмысленный текст", "meaningful text") : tr("шум — даже лучший ключ даёт мусор", "noise — even the best key yields garbage") }));
  };
  const ct = hexBytes(w.ciphertext);
  el.append(
    h("p", {}, tr("Для каждой строки подбирается лучший однобайтовый ключ (как в челлендже 3). У случайных данных даже лучшая оценка остаётся низкой, а у настоящего шифртекста резко выделяется.",
      "For every line we find the best single-byte key (as in challenge 3). For random data even the best score stays low, while the real ciphertext stands out sharply.")),
    barChart({
      title: tr("Лучшая оценка по строкам файла 4.txt", "Best score per line of 4.txt"),
      items: d.per_line.map((r) => ({ value: r.score, tip: `${tr("строка", "line")} ${r.line}\n${tr("ключ", "key")} ${keyLabel(r.key)}\n${tr("оценка", "score")} ${r.score}` })),
      mark: wi, markNote: `${tr("строка", "line")} ${w.line}, ${tr("ключ", "key")} ${keyLabel(w.key)}`, selected: wi, onSelect: show,
      xLabels: ["1", String(Math.round(d.per_line.length / 2)), String(d.per_line.length)],
    }),
    info,
    h("h3", {}, tr(`Строка ${w.line}: шифртекст → открытый текст`, `Line ${w.line}: ciphertext → plaintext`)),
    h("div", { class: "rows" },
      h("div", { class: "lab" }, tr("шифртекст", "ciphertext")), h("div", { class: "cells" }, ct.map((b) => cell(b))),
      h("div", { class: "lab" }, `⊕ ${keyLabel(w.key)}`), h("div", { class: "cells" }, ct.map((b) => cell(b ^ w.key, "k2")))),
  );
  show(wi);
}
