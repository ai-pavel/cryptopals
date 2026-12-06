// Challenge 23: cloning MT19937 — undo the tempering of 624 outputs to get the state, then predict what comes next.
import { tr, h, kv, player, verdict } from "./common.js";
import { stageCards, TEMPER_OPS, temper } from "./mt_stages.js";

export function render(el, d) {
  // Untempering undoes the four operations in reverse order.
  const ops = [...TEMPER_OPS].reverse().map((op) => tr(`отменяем ${op}`, `undo ${op}`));
  const n = d.steps.length;
  el.append(
    h("p", {}, tr(`Каждый выход — это одно слово состояния после обратимого преобразования. Отменяем его шаги в обратном порядке и получаем слово состояния. ${d.observed} выходов подряд дают всё состояние, и копия генератора дальше выдаёт те же числа, что и оригинал.`,
      `Every output is one state word after an invertible transform. Undo its steps in reverse order and you have the state word. ${d.observed} outputs in a row give the whole state, and from then on a copy of the generator produces the same numbers as the original.`)),
    kv({ [tr("подсмотрено выходов", "outputs observed")]: d.observed, [tr("предсказано следующих", "next outputs predicted")]: `${d.hits} / ${d.predict}` }),
    h("p", {}, tr(`Первые ${n} шагов показывают восстановление первых ${n} слов из ${d.observed}; последний шаг — сравнение предсказаний с оригиналом.`,
      `The first ${n} steps show the recovery of the first ${n} of the ${d.observed} words; the last step compares the predictions with the original.`)),
    player({
      count: n + 1,
      delay: 2500,
      label: (i) => (i < n ? tr(`выход №${d.steps[i].index} → слово состояния`, `output #${d.steps[i].index} → state word`) : tr("предсказание", "prediction")),
      render: (i) => {
        if (i < n) {
          const s = d.steps[i], word = s.stages.at(-1);
          return [
            kv({ [tr("выход генератора", "generator output")]: s.out, [tr("слово состояния", "state word")]: word }),
            ...stageCards(s.out, tr("выход генератора", "generator output"), s.stages, ops),
            h("div", { style: "margin-top:8px" }, verdict(temper(word) === s.out, tr("проверка: закалка этого слова снова даёт исходный выход", "check: tempering this word gives the original output again"),
              tr("проверка не прошла: закалка даёт другое число", "check failed: tempering gives a different number"))),
          ];
        }
        return [
          h("p", {}, tr(`Копия собрана из ${d.observed} восстановленных слов. Ниже первые ${d.sample.length} чисел, которые после этого выдали оригинал и копия.`,
            `The copy is assembled from the ${d.observed} recovered words. Below are the first ${d.sample.length} numbers the original and the copy produced after that.`)),
          h("div", { class: "scroll" }, h("table", { class: "blocks", style: "width:auto" },
            h("tr", {}, ["#", tr("оригинал", "original"), tr("копия", "copy"), ""].map((x) => h("td", { class: "i" }, x))),
            d.sample.map((x, k) => h("tr", {}, h("td", { class: "i" }, String(d.observed + k)), h("td", {}, String(x.real)), h("td", {}, String(x.predicted)),
              h("td", {}, verdict(x.real === x.predicted, tr("совпало", "equal"), tr("не совпало", "differs"))))))),
          h("div", { style: "margin-top:12px" }, verdict(d.hits === d.predict, tr(`совпали все ${d.predict} следующих выходов`, `all ${d.predict} following outputs are equal`),
            tr(`совпало только ${d.hits} из ${d.predict}`, `only ${d.hits} of ${d.predict} are equal`))),
        ];
      },
    }),
  );
}
