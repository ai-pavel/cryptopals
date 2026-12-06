// Shared by challenges 12 and 14: the byte-at-a-time ECB decryption player.
import { tr, h, hexBytes, cell, chr, hex2, kv, player } from "./common.js";

export function byteAtATime(d, blockSize = 16) {
  const bytes = d.steps.map((s) => s.byte);
  const show = (list) => list.map((b) => (b === 10 ? "\n" : b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("");
  return player({
    count: d.steps.length,
    delay: 250,
    label: (i) => tr(`байт ${i} из ${d.secret_len}`, `byte ${i} of ${d.secret_len}`),
    render: (i) => {
      const s = d.steps[i], tail = hexBytes(s.tail);
      const fill = Math.max(0, s.pad - Math.max(0, s.pad + i - (blockSize - 1))); // how many of the 15 known bytes are our own "A"s
      const pre = h("pre", { class: "text" }, show(bytes.slice(0, i)), h("mark", {}, show([s.byte])));
      queueMicrotask(() => { pre.scrollTop = pre.scrollHeight; });
      return [
        kv({ [tr("байтов «A» перед секретом", "“A” bytes before the secret")]: s.pad, [tr("смотрим блок", "watching block")]: s.block,
          [tr("найденный байт", "byte found")]: `0x${hex2(s.byte)} «${chr(s.byte)}»` }),
        h("div", { class: "rows" },
          h("div", { class: "lab" }, tr("блок открытого текста", "plaintext block")),
          h("div", { class: "cells" }, tail.map((b, j) => cell(b, j < fill ? "k1" : "k3")), cell(s.byte, "k2 new")),
          h("div", { class: "lab" }, tr("его шифртекст", "its ciphertext")),
          h("div", { class: "cells" }, hexBytes(s.target).map((b) => h("span", { class: "cell" }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)))))),
        h("div", { class: "legend" },
          h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("наши «A»", "our “A”s")),
          h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("уже известные байты секрета", "secret bytes already known")),
          h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("единственный неизвестный байт: совпал один из 256 кандидатов", "the only unknown byte: one of 256 candidates matched"))),
        h("h3", {}, tr("Восстановлено", "Recovered")), pre,
      ];
    },
  });
}
