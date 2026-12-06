// Challenge 5: the key repeats cyclically, byte i is XORed with key[i mod len].
import { tr, h, hexBytes, strBytes, hex2, chr, kv } from "./common.js";

export function render(el, d) {
  const pt = strBytes(d.plaintext), key = strBytes(d.key), ct = hexBytes(d.ciphertext);
  el.append(
    h("p", {}, tr(`Ключ «${d.key}» накладывается на текст по кругу. Цвет под ячейкой показывает, каким байтом ключа зашифрована позиция.`,
      `The key “${d.key}” is applied to the text cyclically. The colour under a cell shows which key byte encrypts that position.`)),
    kv({ [tr("ключ", "key")]: d.key, [tr("длина текста", "text length")]: pt.length, [tr("шифртекст", "ciphertext")]: d.ciphertext }),
    h("div", { class: "legend" }, key.map((k, i) =>
      h("span", {}, h("i", { style: `background:var(--series-${i + 1})` }), `«${chr(k)}» = 0x${hex2(k)}`))),
    h("div", { class: "cells" }, pt.map((p, i) =>
      h("span", { class: `cell k${(i % key.length) + 1}`, title: `${chr(p)} (0x${hex2(p)}) ⊕ ${chr(key[i % key.length])} (0x${hex2(key[i % key.length])}) = 0x${hex2(ct[i])}` },
        h("span", { class: "c" }, chr(p)),
        h("span", { class: "x" }, `⊕${chr(key[i % key.length])}`),
        h("span", { class: "c", style: "font-size:12px" }, hex2(ct[i]))))),
  );
}
