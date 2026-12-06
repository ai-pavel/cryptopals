// Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48:
// a chart of the interval width per round and a player over the rounds.
import { tr, h, hexBytes, cell, kv, barChart, player, verdict } from "./common.js";
import { hexCell, unknownCell, meter } from "./set6.js";

const phases = () => ({
  "2a": [tr("первый множитель", "the first multiplier"),
    tr("Шаг 2a. Множители s перебираются подряд, начиная с n / 3B, пока оракул не скажет «начинается с 00 02». Обычно это самая дорогая часть: подходит в среднем один множитель из десятков тысяч. В этом прогоне он нашёлся гораздо раньше — начальное значение генератора подобрано специально.",
      "Step 2a. Multipliers s are tried one after another, starting from n / 3B, until the oracle says “starts with 00 02”. Usually this is the most expensive part: on average one multiplier in tens of thousands fits. In this run it turned up much sooner — the generator seed was picked for that.")],
  "2b": [tr("несколько интервалов", "several intervals"),
    tr("Шаг 2b. Осталось несколько интервалов-кандидатов, поэтому множитель просто увеличивается на единицу, пока оракул снова не ответит «да».",
      "Step 2b. Several candidate intervals are left, so the multiplier is simply increased by one until the oracle says “yes” again.")],
  "2c": [tr("один интервал", "one interval"),
    tr("Шаг 2c. Интервал один, и множитель больше не ищется вслепую: зная границы интервала, можно вычислить те немногие s, при которых m · s наверняка попадёт рядом с диапазоном «00 02». Множитель при этом примерно удваивается, а интервал сужается примерно вдвое.",
      "Step 2c. One interval is left, and the multiplier is no longer searched for blindly: knowing the bounds of the interval, one can compute the few s for which m · s is certain to land near the “00 02” range. The multiplier roughly doubles each time, and the interval roughly halves.")],
});

/** The padded block split into 00 02, the random filler, the 00 separator and the message. */
function blockParts(bytes) {
  const sep = bytes.indexOf(0, 2);
  return [bytes.slice(0, 2), bytes.slice(2, sep), bytes.slice(sep, sep + 1), bytes.slice(sep + 1)];
}

/** intro: nodes placed before everything else (what differs between the two challenges). */
export function bleichenbacher(el, d, intro = []) {
  const PHASES = phases();
  const steps = d.steps, block = hexBytes(d.recovered_block), size = block.length;
  const start = 8 * (size - 2); // width in bits of the starting interval [2B, 3B − 1]
  const count = (ph) => steps.filter((s) => s.phase === ph).length;
  const names = [tr("00 02", "00 02"), tr("случайный заполнитель", "random filler"), "00", tr("сообщение", "message")];

  let cols = [];
  let root = null;
  const chart = barChart({
    title: tr("Ширина интервала, в котором лежит открытый текст, бит (по раундам)", "Width of the interval that holds the plaintext, bits (by round)"),
    items: steps.map((s) => ({ value: s.width_bits, tip: `${tr("раунд", "round")} ${s.round} · ${tr("шаг", "step")} ${s.phase}\n${s.width_bits} ${tr("бит", "bits")}` })),
    height: 150, xLabels: [1, Math.round(steps.length / 4), Math.round(steps.length / 2), Math.round((3 * steps.length) / 4), steps.length].map(String),
    onSelect: (i) => {
      // A click on a bar moves the player: its scrubber is the public way in.
      const slider = root?.querySelector("input[type=range]");
      if (slider) { slider.value = i; slider.oninput(); }
    },
  });
  cols = [...chart.querySelectorAll(".col")];

  root = player({
    count: steps.length, delay: 200,
    label: (i) => tr(`раунд ${steps[i].round}, шаг ${steps[i].phase}`, `round ${steps[i].round}, step ${steps[i].phase}`),
    render: (i) => {
      const s = steps[i], w = s.width_bits;
      cols.forEach((c, k) => c.classList.toggle("sel", k === i));
      // The interval is narrower than 2^w, so everything above the lowest w bits is fixed (up to a carry).
      const unknownBytes = Math.ceil(w / 8);
      return [
        kv({ [tr("шаг алгоритма", "step of the algorithm")]: `${s.phase} — ${PHASES[s.phase][0]}`,
          [tr("множитель s, бит", "multiplier s, bits")]: s.s_bits,
          [tr("интервалов осталось", "intervals left")]: s.intervals,
          [tr("ширина интервала, бит", "interval width, bits")]: w }),
        meter(start - w, start, tr(`сужено на ${start - w} из ${start} бит`, `narrowed by ${start - w} of ${start} bits`)),
        h("p", { style: "margin-top:10px" }, PHASES[s.phase][1]),
        h("h3", {}, tr("Что уже известно о блоке", "What is known about the block so far")),
        h("div", { class: "cells" }, block.map((b, k) => (k < size - unknownBytes ? hexCell(b) : unknownCell()))),
        h("div", { class: "legend" }, h("span", {}, tr(`?? — байт ещё не определён (таких ${unknownBytes} из ${size}). Интервал уже 2^${w}, поэтому всё, что старше младших ${w} бит, зафиксировано с точностью до одного переноса из неизвестной части.`,
          `?? — a byte not determined yet (${unknownBytes} of ${size}). The interval is narrower than 2^${w}, so everything above the lowest ${w} bits is fixed, up to a single carry from the unknown part.`))),
        i === steps.length - 1 ? h("div", {}, verdict(d.correct, tr("интервал сжался до одного числа — это и есть блок", "the interval has shrunk to a single number — that is the block"),
          tr("найденное число не совпало с блоком", "the number found does not match the block"))) : null,
      ];
    },
  });

  const parts = blockParts(block);
  el.append(
    ...intro,
    kv({ [tr("модуль, бит", "modulus, bits")]: d.modulus_bits, [tr("блок, байт", "block, bytes")]: size,
      [tr("раундов", "rounds")]: d.rounds, [tr("запросов к оракулу", "oracle queries")]: d.queries,
      [tr("максимум интервалов", "most intervals at once")]: d.max_intervals }),
    kv({ [tr("раундов шага 2a", "rounds of step 2a")]: count("2a"), [tr("раундов шага 2b", "rounds of step 2b")]: count("2b"),
      [tr("раундов шага 2c", "rounds of step 2c")]: count("2c") }),
    chart,
    h("div", { class: "legend" }, h("span", {}, tr("нажмите на столбец, чтобы перейти к раунду; выбранный раунд подсвечен фоном", "click a bar to jump to that round; the selected round has a shaded background"))),
    root,
    h("h3", {}, tr("Результат: восстановленный блок", "Result: the recovered block")),
    h("div", { class: "rows", style: "align-items:start" }, parts.flatMap((seg, k) => [
      h("div", { class: "lab" }, names[k], h("br"), h("span", { class: "len" }, `× ${seg.length}`)),
      h("div", { class: "cells" }, seg.map((b) => (k === 3 ? cell(b, "k4") : hexCell(b, `k${k + 1}`)))),
    ])),
    h("pre", { class: "text", style: "margin-top:10px" }, d.message),
    h("div", { style: "margin-top:8px" }, verdict(d.correct, tr("блок совпал с тем, что был зашифрован, байт в байт", "the block equals the one that was encrypted, byte for byte"),
      tr("блок не совпал с зашифрованным", "the block does not match the encrypted one"))),
  );
}
