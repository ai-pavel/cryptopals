// Challenge 19: fixed-nonce CTR — every column of the ciphertexts is a single-byte XOR; long tails have too few samples.
import { tr, h, hexBytes, hex2, kv, barChart } from "./common.js";
import { columnGrid } from "./ctr_columns.js";

export function render(el, d) {
  const cols = d.columns;
  const wrong = cols.filter((c) => !c.correct);
  const firstWrong = wrong.length ? wrong[0].col : cols.length;
  const tail = cols.slice(firstWrong); // from the first wrong column to the end
  const minHead = Math.min(...cols.slice(0, firstWrong).map((c) => c.samples));
  const view = columnGrid({ lines: d.recovered.map(hexBytes), raw: d.ciphertexts.map(hexBytes), columns: cols });
  const chart = barChart({
    title: tr("Сколько строк доходит до каждого столбца", "How many lines reach each column"),
    items: cols.map((c) => ({ value: c.samples, tip: `${tr("столбец", "column")} ${c.col}\n${tr("строк", "lines")}: ${c.samples}\n${tr("байт гаммы", "keystream byte")} 0x${hex2(c.key)} ${c.correct ? "✓" : "✗"}` })),
    markNote: wrong.length ? tr(`столбцы, угаданные неверно: ${wrong.map((c) => c.col).join(", ")}`, `columns guessed wrong: ${wrong.map((c) => c.col).join(", ")}`) : undefined,
    height: 120, xLabels: ["0", String(Math.floor((cols.length - 1) / 2)), String(cols.length - 1)],
  });
  // barChart highlights a single bar; here every wrongly guessed column gets the highlight.
  chart.querySelectorAll(".col").forEach((node, i) => { if (!cols[i].correct) node.classList.add("mark"); });

  el.append(
    h("p", {}, tr("Все строки зашифрованы одной и той же гаммой, поэтому байт i каждой строки скрыт одним и тем же байтом гаммы. Выписываем шифртексты друг под другом: каждый столбец — это шифр XOR с одним байтом, как в челлендже 3.",
      "Every line is encrypted with the same keystream, so byte i of every line is hidden by the same keystream byte. Write the ciphertexts one under another: each column is a single-byte XOR cipher, as in challenge 3.")),
    kv({ [tr("строк", "lines")]: d.ciphertexts.length, [tr("столбцов (самая длинная строка)", "columns (the longest line)")]: cols.length,
      [tr("столбцов угадано верно", "columns guessed right")]: `${d.correct_columns} / ${cols.length}`,
      [tr("строк восстановлено без ошибок", "lines recovered without errors")]: `${d.exact_lines} / ${d.ciphertexts.length}` }),
    h("h3", {}, tr("Почему хвост не получается", "Why the tail fails")),
    chart,
    h("p", { style: "margin-top:10px" }, tail.length
      ? tr(`Статистике нужны образцы. Первые ${firstWrong} столбцов угаданы верно: в каждом не меньше ${minHead} байтов. Дальше доходят только самые длинные строки: начиная со столбца ${firstWrong} образцов от ${tail[0].samples} до ${tail.at(-1).samples}, и самый «английский» вариант оказался неверным в ${wrong.length} столбцах из ${tail.length}.`,
        `Statistics need samples. The first ${firstWrong} columns are guessed right: each has at least ${minHead} bytes. Only the longest lines go further: from column ${firstWrong} on there are between ${tail[0].samples} and ${tail.at(-1).samples} samples, and the most “English-looking” choice turned out wrong in ${wrong.length} of those ${tail.length} columns.`)
      : tr("Все столбцы угаданы верно.", "Every column is guessed right.")),
    h("h3", {}, tr("Шифртексты по столбцам", "The ciphertexts by column")),
    h("p", {}, tr("Наведите на столбец или нажмите на него. Таблица прокручивается.", "Hover a column or tap it. The table scrolls.")),
    ...view.grid,
    h("h3", {}, tr("Восстановленные строки", "Recovered lines")),
    ...view.text,
  );
}
