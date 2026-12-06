// Challenge 20: fixed-nonce CTR, statistically — truncate to the shortest line so every column has a sample from every line.
import { tr, h, hexBytes, kv, verdict } from "./common.js";
import { columnGrid } from "./ctr_columns.js";

export function render(el, d) {
  const view = columnGrid({ lines: d.recovered.map(hexBytes), raw: null, columns: d.columns });
  el.append(
    h("p", {}, tr(`Тот же приём, что в челлендже 19, но все шифртексты обрезаны до длины самого короткого — ${d.width} байт. Теперь это XOR с повторяющимся ключом длины ${d.width}, где ключ — гамма, и в каждом столбце есть байт от каждой из ${d.lines} строк.`,
      `The same trick as in challenge 19, but every ciphertext is cut to the length of the shortest one — ${d.width} bytes. It is now a repeating-key XOR with a key of length ${d.width}, the key being the keystream, and every column has a byte from each of the ${d.lines} lines.`)),
    kv({ [tr("строк", "lines")]: d.lines, [tr("самая короткая", "shortest")]: `${d.width} ${tr("байт", "bytes")}`,
      [tr("самая длинная", "longest")]: `${d.longest} ${tr("байт", "bytes")}`,
      [tr("образцов в каждом столбце", "samples in every column")]: Math.min(...view.samples),
      [tr("столбцов угадано верно", "columns guessed right")]: `${d.correct_columns} / ${d.width}` }),
    verdict(d.correct_columns === d.width, tr("вся гамма восстановлена без ошибок", "the whole keystream is recovered without errors"),
      tr("часть столбцов угадана неверно", "some columns are guessed wrong")),
    h("p", { style: "margin-top:10px" }, tr(`Цена: всё, что дальше байта ${d.width}, остаётся нерасшифрованным — у самой длинной строки это ${d.longest - d.width} байт.`,
      `The price: everything past byte ${d.width} stays encrypted — for the longest line that is ${d.longest - d.width} bytes.`)),
    h("h3", {}, tr("Обрезанные шифртексты по столбцам (расшифровка)", "The truncated ciphertexts by column (decrypted)")),
    h("p", {}, tr("Наведите на столбец или нажмите на него. Таблица прокручивается.", "Hover a column or tap it. The table scrolls.")),
    ...view.grid,
    h("h3", {}, tr(`Восстановленные строки (первые ${d.width} байт каждой)`, `Recovered lines (the first ${d.width} bytes of each)`)),
    ...view.text,
  );
}
