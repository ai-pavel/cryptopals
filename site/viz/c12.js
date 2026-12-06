// Challenge 12: byte-at-a-time ECB decryption — one unknown byte per block, matched against 256 candidates.
import { tr, h, kv, barChart } from "./common.js";
import { byteAtATime } from "./ecb_byte.js";

export function render(el, d) {
  el.append(
    h("h3", {}, tr("Шаг 1. Размер блока и длина секрета", "Step 1. Block size and secret length")),
    h("p", {}, tr("Добавляем по одному байту, пока шифртекст не вырастет. Скачок равен размеру блока, а число добавленных байтов показывает, сколько места оставалось в последнем блоке.",
      "We add one byte at a time until the ciphertext grows. The jump equals the block size, and the number of bytes added shows how much room was left in the last block.")),
    barChart({
      title: tr("Длина шифртекста в зависимости от длины нашего ввода", "Ciphertext length versus the length of our input"),
      items: d.probe.map((p) => ({ value: p.len, tip: `${tr("ввод", "input")} ${p.n} → ${p.len} ${tr("байт", "bytes")}` })),
      mark: d.probe.length - 1, markNote: tr(`скачок на ${d.block_size} при вводе ${d.probe.at(-1).n} байт`, `a jump of ${d.block_size} at ${d.probe.at(-1).n} input bytes`),
      height: 110, xLabels: [String(d.probe[0].n), String(d.probe.at(-1).n)],
    }),
    kv({ [tr("размер блока", "block size")]: d.block_size, [tr("длина секрета", "secret length")]: `${d.secret_len} ${tr("байт", "bytes")}`,
      ECB: d.is_ecb ? tr("да — одинаковые блоки ввода дали одинаковые блоки", "yes — equal input blocks gave equal blocks") : tr("нет", "no") }),
    h("h3", {}, tr("Шаг 2. По одному байту за запрос", "Step 2. One byte per query")),
    h("p", {}, tr("Мы подбираем число байтов «A» так, чтобы в конец блока попал ровно один неизвестный байт секрета. Остальные 15 байтов блока известны, поэтому достаточно сравнить шифртекст блока с 256 вариантами.",
      "We choose the number of “A” bytes so that exactly one unknown secret byte lands at the end of a block. The other 15 bytes of the block are known, so it is enough to compare the block's ciphertext with 256 variants.")),
    byteAtATime(d),
  );
}
