// Challenge 22: cracking a time-based MT19937 seed — try every recent second, newest first, until the first output matches.
import { tr, h, kv, player, verdict } from "./common.js";

export function render(el, d) {
  const hidden = d.tried - d.steps.length; // candidates tried before the ones kept in the trace
  el.append(
    h("p", {}, tr("Генератор инициализирован текущим временем в секундах. Значит, возможных значений seed столько же, сколько секунд прошло с тех пор. Идём от «сейчас» назад и для каждой секунды сравниваем первый выход генератора с тем, что видели.",
      "The generator was seeded with the current time in seconds. So there are only as many possible seeds as seconds have passed since. We walk back from “now” and, for every second, compare the generator's first output with the one we saw.")),
    kv({ [tr("увиденный выход", "output observed")]: d.output, [tr("«сейчас» (виртуальные часы)", "“now” (virtual clock)")]: d.now,
      [tr("проверено кандидатов", "candidates tried")]: d.tried, [tr("найденный seed", "seed found")]: d.seed,
      [tr("секунд назад", "seconds ago")]: d.now - d.seed }),
    verdict(d.correct, tr("найденный seed совпал с настоящим", "the seed found equals the real one"), tr("найденный seed не совпал с настоящим", "the seed found differs from the real one")),
    h("p", { style: "margin-top:10px" }, tr(`Проигрыватель показывает последние ${d.steps.length} кандидатов из ${d.tried}; первые ${hidden} не совпали и в трассу не записаны.`,
      `The player shows the last ${d.steps.length} of the ${d.tried} candidates; the first ${hidden} did not match and are not kept in the trace.`)),
    player({
      count: d.steps.length,
      delay: 900,
      label: (i) => tr(`кандидат ${hidden + i + 1} из ${d.tried}`, `candidate ${hidden + i + 1} of ${d.tried}`),
      render: (i) => {
        const s = d.steps[i];
        const table = h("table", { class: "blocks", style: "width:auto" },
          h("tr", {}, ["seed", tr("сек. назад", "sec. ago"), tr("первый выход", "first output"), ""].map((x) => h("td", { class: "i" }, x))),
          d.steps.slice(0, i + 1).map((x, k) => h("tr", {},
            h("td", {}, k === i ? h("b", {}, String(x.t)) : String(x.t)), h("td", {}, String(d.now - x.t)), h("td", {}, String(x.out)),
            h("td", {}, verdict(x.match, tr("совпал", "match"), tr("нет", "no"))))));
        return [
          kv({ [tr("кандидат (seed)", "candidate seed")]: s.t, [tr("секунд назад", "seconds ago")]: d.now - s.t,
            [tr("его первый выход", "its first output")]: s.out, [tr("нужный выход", "output wanted")]: d.output }),
          h("div", { style: "margin-bottom:12px" }, verdict(s.match, tr("выходы равны — это seed", "the outputs are equal — this is the seed"),
            tr("выходы разные — на секунду назад", "the outputs differ — one second back"))),
          h("div", { class: "scroll" }, table),
        ];
      },
    }),
  );
}
