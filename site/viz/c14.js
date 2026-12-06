// Challenge 14: the same attack behind a random prefix — first find how to align to a block boundary.
import { tr, h, kv } from "./common.js";
import { byteAtATime } from "./ecb_byte.js";

export function render(el, d) {
  el.append(
    h("h3", {}, tr("Шаг 1. Длина случайного префикса", "Step 1. Length of the random prefix")),
    h("p", {}, tr("Отправляем 32, 33, 34… одинаковых байта, пока в шифртексте не появятся два одинаковых соседних блока. Лишние байты сверх 32 — ровно столько, сколько нужно, чтобы достроить последний блок префикса.",
      "We send 32, 33, 34… identical bytes until two equal neighbouring blocks appear in the ciphertext. The bytes beyond 32 are exactly what it takes to complete the prefix's last block.")),
    h("div", { class: "chips" }, d.probe.map((p) => h("span", { class: "chip", style: p.double >= 0 ? "border-left-color:var(--series-2)" : "" },
      `${p.n} × A → ${p.double >= 0 ? tr(`блоки ${p.double} и ${p.double + 1} совпали`, `blocks ${p.double} and ${p.double + 1} are equal`) : tr("повторов нет", "no repeat")}`))),
    kv({ [tr("байтов для выравнивания", "bytes to align")]: d.align, [tr("наш ввод начинается с блока", "our input starts at block")]: d.start_block,
      [tr("длина префикса", "prefix length")]: `${d.prefix_len} ${tr("байт", "bytes")} ${d.prefix_len_correct ? "✓" : "✗"}`,
      [tr("длина секрета", "secret length")]: `${d.secret_len} ${tr("байт", "bytes")}` }),
    h("h3", {}, tr("Шаг 2. Атака из челленджа 12 со сдвигом", "Step 2. The challenge 12 attack, shifted")),
    h("p", {}, tr(`Каждый запрос начинается с ${d.align} выравнивающих байтов, после чего префикс занимает целое число блоков и больше не мешает.`,
      `Every query starts with ${d.align} aligning bytes; after that the prefix fills a whole number of blocks and no longer gets in the way.`)),
    byteAtATime(d),
  );
}
