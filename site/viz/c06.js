// Challenge 6: breaking repeating-key XOR — first the key length, then each column separately.
import { tr, h, hexBytes, chr, keyLabel, kv, barChart } from "./common.js";

export function render(el, d) {
  const ct = hexBytes(d.ciphertext), n = d.keysize, key = d.key_bytes.map((k) => k.key);
  const ROWS = 12;
  const L_SHOW = tr("Расшифровать ключом", "Decrypt with the key"), L_HIDE = tr("Показать шифртекст", "Show ciphertext");
  const tableBox = h("div", { class: "scroll" });
  const colInfo = h("div");
  let decrypted = false, sel = 0;

  const draw = () => {
    const t = h("table", { class: "grid" });
    t.append(h("tr", {}, h("th", {}, ""), key.map((_, c) => h("th", { class: c === sel ? "hl" : "" }, String(c)))));
    t.append(h("tr", { class: "key" }, h("th", {}, tr("ключ", "key")), key.map((k, c) => h("td", { class: c === sel ? "hl" : "" }, chr(k)))));
    for (let r = 0; r < ROWS; r++) {
      t.append(h("tr", {}, h("th", {}, String(r * n)), key.map((k, c) => {
        const b = ct[r * n + c];
        const td = h("td", { class: c === sel ? "hl" : "" }, decrypted ? chr(b ^ k) : b.toString(16).padStart(2, "0"));
        td.onmouseenter = () => { if (sel !== c) { sel = c; draw(); } };
        return td;
      })));
    }
    tableBox.replaceChildren(t);
    const kb = d.key_bytes[sel];
    colInfo.replaceChildren(kv({ [tr("столбец", "column")]: sel, [tr("байт ключа", "key byte")]: keyLabel(kb.key), [tr("оценка столбца", "column score")]: kb.score,
      [tr("байтов в столбце", "bytes in column")]: Math.ceil((ct.length - sel) / n) }));
  };
  const toggle = h("button", { style: "font:inherit;margin-bottom:8px", onclick: () => {
    decrypted = !decrypted; toggle.textContent = decrypted ? L_HIDE : L_SHOW; draw();
  } }, L_SHOW);

  el.append(
    h("h3", {}, tr("Шаг 1. Длина ключа", "Step 1. Key length")),
    h("p", {}, tr(`Если разрезать шифртекст на блоки правильной длины, соседние блоки зашифрованы одним и тем же ключом и отличаются меньшим числом бит. Проверка функции расстояния: hamming("this is a test", "wokka wokka!!!") = ${d.hamming_test}.`,
      `When the ciphertext is cut into blocks of the right length, neighbouring blocks are encrypted with the same key and differ in fewer bits. Distance function check: hamming("this is a test", "wokka wokka!!!") = ${d.hamming_test}.`)),
    barChart({
      title: tr("Среднее расстояние Хэмминга на байт × 1000 (меньше — лучше)", "Average Hamming distance per byte × 1000 (lower is better)"),
      items: d.keysizes.map((k) => ({ value: k.distance, tip: `${tr("длина", "length")} ${k.size}\n${(k.distance / 1000).toFixed(3)} ${tr("бит/байт", "bits/byte")}` })),
      mark: d.keysizes.findIndex((k) => k.size === n), markNote: tr(`минимум при длине ${n}`, `minimum at length ${n}`),
      xLabels: [d.keysizes[0].size, 10, 20, 30, d.keysizes.at(-1).size].map(String), height: 160,
    }),
    h("h3", {}, tr("Шаг 2. Столбцы — это однобайтовый XOR", "Step 2. Columns are single-byte XOR")),
    h("p", {}, tr(`Шифртекст выписан строками по ${n} байт. Все байты одного столбца зашифрованы одним байтом ключа, поэтому каждый столбец ломается как челлендж 3. Наведите на столбец.`,
      `The ciphertext is laid out in rows of ${n} bytes. All bytes in a column are encrypted with the same key byte, so each column breaks like challenge 3. Hover a column.`)),
    toggle, tableBox, colInfo,
    h("h3", {}, tr("Результат", "Result")),
    kv({ [tr("ключ", "key")]: d.key, [tr("длина шифртекста", "ciphertext length")]: `${ct.length} ${tr("байт", "bytes")}` }),
    h("pre", { class: "text" }, d.plaintext),
  );
  draw();
}
