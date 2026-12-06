// Challenge 46: RSA parity oracle — one bit per query halves the range, and the upper bound turns into the message.
import { tr, h, hexBytes, text, kv, player, verdict } from "./common.js";
import { meter } from "./set6.js";

export function render(el, d) {
  const steps = d.steps, final = d.recovered;
  const shown = steps.map((s) => text(hexBytes(s.upper)));
  // How many leading characters of the bound already equal the final answer (only once the lengths agree).
  const settled = shown.map((t) => {
    if (t.length !== final.length) return 0;
    let k = 0;
    while (k < final.length && t[k] === final[k]) k++;
    return k;
  });
  const firstReadable = steps[settled.findIndex((k) => k > 0)]?.i;

  el.append(
    h("p", {}, tr("Оракул отвечает на один вопрос: чётно ли число, в которое расшифровался шифртекст. Умножаем шифртекст на 2ᵉ mod n — открытый текст удваивается. Удвоенное число всегда чётное, а модуль n нечётный. Если результат остался чётным, вычитания n не было: текст меньше половины n. Если стал нечётным — n вычли, текст больше половины. Каждый ответ делит отрезок, в котором лежит текст, пополам.",
      "The oracle answers one question: is the number the ciphertext decrypts to even. Multiply the ciphertext by 2ᵉ mod n — the plaintext doubles. A doubled number is always even, and the modulus n is odd. If the result is still even, n was not subtracted: the plaintext is below half of n. If it turned odd, n was subtracted and the plaintext is above half. Every answer halves the range the plaintext lies in.")),
    kv({ [tr("размер модуля, бит", "modulus size, bits")]: d.bits, [tr("запросов к оракулу", "oracle queries")]: d.queries,
      [tr("шагов в проигрывателе", "steps in the player")]: steps.length, [tr("показан каждый", "every … is shown")]: tr(`${d.keep_every}-й шаг`, `${d.keep_every}th step`) }),
    player({
      count: steps.length, delay: 250,
      label: (i) => tr(`запрос ${steps[i].i} из ${d.bits}`, `query ${steps[i].i} of ${d.bits}`),
      render: (i) => {
        const s = steps[i];
        return [
          meter(s.i, d.bits, tr(`известно бит: ${s.i} из ${d.bits}`, `bits learned: ${s.i} of ${d.bits}`)),
          kv({ [tr("ответ оракула на этот запрос", "the oracle's answer to this query")]: s.even ? tr("чётное", "even") : tr("нечётное", "odd"),
            [tr("что это значит", "what it means")]: s.even
              ? tr("переноса через n нет → опускаем верхнюю границу", "no wrap past n → the upper bound comes down")
              : tr("был перенос через n → поднимаем нижнюю границу", "wrapped past n → the lower bound goes up"),
            [tr("символов уже совпало с ответом", "characters already equal to the answer")]: `${settled[i]} / ${final.length}` }),
          h("h3", {}, tr("Верхняя граница, прочитанная как текст", "The upper bound read as text")),
          h("pre", { class: "text", style: "overflow-wrap:anywhere;min-height:5.5em" },
            settled[i] ? h("mark", {}, shown[i].slice(0, settled[i])) : null, shown[i].slice(settled[i])),
          h("div", { class: "legend" }, h("span", {}, tr("«·» — байт, который не является печатаемым символом; выделено начало, уже совпавшее с итоговым текстом",
            "“·” — a byte that is not a printable character; the highlighted start already equals the final text"))),
          i === steps.length - 1 ? h("div", {}, verdict(d.correct, tr("после последнего запроса верхняя граница равна сообщению", "after the last query the upper bound equals the message"),
            tr("верхняя граница не равна сообщению", "the upper bound does not equal the message"))) : null,
        ];
      },
    }),
    h("p", {}, tr(`Сообщение занимает ${final.length} байт (${final.length * 8} бит) из ${d.bits}, поэтому первые запросы лишь выясняют, что старшие байты числа — нули: граница становится короче, но читать в ней нечего. Первые верные символы появляются на шаге ${firstReadable}.`,
      `The message takes ${final.length} bytes (${final.length * 8} bits) out of ${d.bits}, so the first queries only establish that the top bytes of the number are zero: the bound gets shorter, but there is nothing to read in it. The first correct characters appear at step ${firstReadable}.`)),
    h("h3", {}, tr("Результат", "Result")),
    h("pre", { class: "text" }, final),
  );
}
