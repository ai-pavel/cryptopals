// Challenge 11: telling ECB from CBC by feeding identical bytes and looking for repeated blocks.
import { tr, h, kv, player, blockChips, verdict } from "./common.js";

export function render(el, d) {
  el.append(
    h("p", {}, tr(`Оракул шифрует случайным ключом в случайном режиме. Мы отправляем ${d.probe_len} одинаковых байтов: в ECB одинаковые блоки текста дают одинаковые блоки шифртекста, в CBC — нет.`,
      `The oracle encrypts under a random key in a random mode. We send ${d.probe_len} identical bytes: in ECB equal plaintext blocks give equal ciphertext blocks, in CBC they do not.`)),
    kv({ [tr("попыток", "trials")]: d.steps.length, [tr("угадано", "guessed right")]: `${d.correct} / ${d.steps.length}` }),
    player({
      count: d.steps.length,
      delay: 1200,
      label: (i) => tr(`попытка ${d.steps[i].trial}`, `trial ${d.steps[i].trial}`),
      render: (i) => {
        const s = d.steps[i];
        return [
          h("h3", {}, tr("Что видит атакующий", "What the attacker sees")),
          blockChips(s.blocks),
          kv({ [tr("повторов блоков", "repeated blocks")]: s.repeats, [tr("вывод", "guess")]: s.guess }),
          h("h3", {}, tr("Что на самом деле сделал оракул", "What the oracle actually did")),
          kv({ [tr("режим", "mode")]: s.mode, [tr("случайный префикс", "random prefix")]: `${s.prefix_len} ${tr("байт", "bytes")}`,
            [tr("случайный суффикс", "random suffix")]: `${s.suffix_len} ${tr("байт", "bytes")}` }),
          verdict(s.guess === s.mode, tr("угадано", "correct"), tr("ошибка", "wrong")),
        ];
      },
    }),
  );
}
