// Challenge 55: Wang's MD4 collision — two blocks that differ in three words and hash to the same value.
import { tr, h, kv, verdict } from "./common.js";

const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const hex8 = (v) => v.toString(16).padStart(8, "0");
const bitCount = (v) => v.toString(2).replace(/0/g, "").length;
// The differences prescribed by the paper, as signed numbers, with a readable form.
const KNOWN = new Map([[2 ** 31, "+2³¹"], [2 ** 31 - 2 ** 28, "+2³¹ − 2²⁸"], [-(2 ** 16), "−2¹⁶"]]);

export function render(el, d) {
  const a = d.words_a, b = d.words_b, diff = new Set(d.differing_words);
  const words = (w) => h("div", { class: "words" }, w.map((v, i) => h("span", { class: `word ${diff.has(i) ? "diff" : ""}` },
    h("span", { class: "i" }, `m${i}${diff.has(i) ? " ≠" : ""}`), hex8(v))));
  const delta = (i) => {
    const signed = b[i] - a[i];
    return KNOWN.get(signed) ?? KNOWN.get(signed + 2 ** 32) ?? KNOWN.get(signed - 2 ** 32) ?? `${signed > 0 ? "+" : "−"}0x${Math.abs(signed).toString(16)}`;
  };
  const share = Math.round(d.typical_trials / d.trials);
  el.append(
    h("p", {}, tr("MD4 выдаёт 128 бит, и честный поиск двух сообщений с одним хешем потребовал бы около 2⁶⁴ попыток. Ван Сяоюнь с соавторами нашли разницу между двумя блоками, которая внутри MD4 гасит сама себя, — если промежуточные значения удовлетворяют списку условий на отдельные биты. Блок M подгоняется под условия, блок M′ получается из него прибавлением фиксированных чисел к трём словам.",
      "MD4 outputs 128 bits, and an honest search for two messages with the same hash would take about 2⁶⁴ tries. Wang Xiaoyun and her co-authors found a difference between two blocks that cancels itself out inside MD4 — provided the intermediate values satisfy a list of conditions on single bits. Block M is adjusted to meet the conditions; block M′ is made from it by adding fixed numbers to three words.")),
    h("h3", {}, tr("Блок M: 16 слов по 32 бита", "Block M: 16 words of 32 bits")),
    words(a),
    h("h3", {}, tr("Блок M′", "Block M′")),
    words(b),
    h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("слова, которые различаются: в рамке и с пометкой ≠", "the words that differ: outlined and marked ≠"))),
    h("h3", {}, tr("Чем отличаются блоки", "How the blocks differ")),
    h("div", { class: "xscroll" }, h("table", { class: "tbl" },
      h("tr", {}, [tr("слово", "word"), "M", "M′", "M′ − M", tr("изменено бит", "bits changed")].map((c) => h("th", {}, c))),
      d.differing_words.map((i) => h("tr", {}, [`m${i}`, hex8(a[i]), hex8(b[i]), delta(i), bitCount((a[i] ^ b[i]) >>> 0)].map((c) => h("td", {}, String(c))))))),
    h("p", { class: "gap" }, tr("Остальные 13 слов одинаковы. Разницы заданы статьёй и не зависят от сообщения; вычитание 2¹⁶ меняет несколько соседних бит из-за заёма.",
      "The other 13 words are identical. The differences are prescribed by the paper and do not depend on the message; subtracting 2¹⁶ changes several neighbouring bits because of the borrow.")),
    h("h3", {}, tr("Хеши", "The hashes")),
    kv({ "MD4(M)": d.hash_a, "MD4(M′)": d.hash_b }),
    verdict(d.collision, tr("блоки разные, хеши одинаковые — коллизия", "the blocks differ, the hashes are equal — a collision"), tr("коллизии нет", "no collision")),
    h("h3", {}, tr("Сколько блоков пришлось перебрать", "How many blocks had to be tried")),
    kv({ [tr("условий первого раунда", "first-round conditions")]: d.conditions_round1,
      [tr("из них пришлось исправить в этом блоке", "of them corrected in this block")]: d.conditions_fixed,
      [tr("попыток в этом запуске", "trials in this run")]: num(d.trials),
      [tr("попыток в среднем", "trials on average")]: `≈ ${num(d.typical_trials)} (2²²)` }),
    h("p", {}, tr(`Все ${d.conditions_round1} условий первого раунда и пять условий на первый шаг второго выполняются принудительно: слова сообщения подправляются так, чтобы нужные биты встали на место. В случайном блоке ${d.conditions_fixed} из ${d.conditions_round1} условий первого раунда были нарушены и исправлены. Остальные условия второго и третьего раундов не трогаются — они должны сойтись случайно, и это случается примерно для одного блока из четырёх миллионов.`,
      `All ${d.conditions_round1} first-round conditions and five conditions on the first step of round two are forced: the message words are adjusted until the required bits fall into place. In the random block, ${d.conditions_fixed} of the ${d.conditions_round1} first-round conditions were violated and were corrected. The remaining conditions of rounds two and three are left alone — they have to hold by chance, and that happens for roughly one block in four million.`)),
    h("p", {}, tr(`Этот запуск нашёл коллизию с попытки № ${num(d.trials)} — в ${num(share)} раз быстрее среднего. Это не везение: точка, с которой начинается перебор, была найдена заранее долгим поиском и записана в код, чтобы решение работало доли секунды. Без этой подсказки тот же код перебрал бы около четырёх миллионов блоков.`,
      `This run found its collision on trial no. ${num(d.trials)} — ${num(share)} times faster than average. That is not luck: the point where the search starts was found beforehand by a long search and written into the code so that the solution runs in a fraction of a second. Without that hint the same code would go through about four million blocks.`)),
  );
}
