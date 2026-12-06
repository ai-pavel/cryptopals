// Challenge 21: MT19937 — a state word is taken from the array and "tempered" in four steps to make an output.
import { tr, h, kv, player, verdict } from "./common.js";
import { stageCards, TEMPER_OPS } from "./mt_stages.js";

export function render(el, d) {
  el.append(
    h("p", {}, tr("Состояние генератора — 624 числа по 32 бита, построенных из начального значения (seed). Перед первым выходом и затем после каждых 624 выходов весь массив перемешивается («twist»). Каждый выход — очередное слово состояния, пропущенное через четыре шага «закалки» (tempering): сдвиги, маски и XOR.",
      "The generator's state is 624 numbers of 32 bits each, built from the seed. Before the first output and then after every 624 outputs the whole array is mixed (the “twist”). Each output is the next state word passed through four “tempering” steps: shifts, masks and XOR.")),
    kv({ seed: d.seed, [tr("начало состояния после инициализации", "start of the state after seeding")]: `${d.state_head.join(", ")}, …`,
      [tr("эталонный первый выход", "reference first output")]: d.known_first }),
    verdict(d.matches, tr(`первый выход равен эталонному ${d.known_first}`, `the first output equals the reference value ${d.known_first}`),
      tr("первый выход не совпал с эталонным", "the first output differs from the reference value")),
    player({
      count: d.steps.length,
      delay: 2500,
      label: (i) => tr(`выход №${d.steps[i].index}`, `output #${d.steps[i].index}`),
      render: (i) => {
        const s = d.steps[i];
        return [
          kv({ [tr("слово состояния", "state word")]: s.raw, [tr("выход генератора", "generator output")]: s.stages.at(-1) }),
          ...stageCards(s.raw, tr("слово состояния (после twist)", "state word (after the twist)"), s.stages, TEMPER_OPS),
          h("h3", {}, tr("Выходы к этому шагу", "Outputs so far")),
          h("pre", { class: "text" }, d.steps.slice(0, i + 1).map((x) => x.stages.at(-1)).join("\n")),
        ];
      },
    }),
  );
}
