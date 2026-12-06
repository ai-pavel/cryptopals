// Challenge 18: CTR mode — encrypt a counter block to get keystream, XOR it with the data.
import { tr, h, hexBytes, cell, hex2, kv, text, player, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));

export function render(el, d) {
  el.append(
    h("p", {}, tr("CTR не шифрует сам текст. Он шифрует счётчик — nonce и номер блока — и получает 16 байтов гаммы (keystream), которые складываются с данными по XOR. Расшифровка — та же операция.",
      "CTR does not encrypt the text itself. It encrypts a counter — the nonce and the block number — to get 16 bytes of keystream, which are XORed with the data. Decryption is the same operation.")),
    kv({ [tr("ключ", "key")]: d.key, nonce: d.nonce, [tr("блоков", "blocks")]: d.steps.length,
      [tr("длина", "length")]: `${d.steps.reduce((n, s) => n + s.ct.length / 2, 0)} ${tr("байт", "bytes")}` }),
    verdict(d.roundtrip, tr("шифрование результата тем же ключом и nonce даёт исходный шифртекст", "encrypting the result with the same key and nonce gives the original ciphertext"),
      tr("повторное шифрование не сошлось", "re-encryption mismatch")),
    player({
      count: d.steps.length,
      delay: 2000,
      label: (i) => tr(`блок ${i}`, `block ${i}`),
      render: (i) => {
        const s = d.steps[i], n = s.ct.length / 2;
        const soFar = d.steps.slice(0, i + 1).flatMap((x) => hexBytes(x.pt));
        const pre = h("pre", { class: "text" }, text(soFar.slice(0, -n)), h("mark", {}, text(soFar.slice(-n))));
        return [
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr("счётчик", "counter")),
            h("div", { class: "cells" }, hexBytes(s.counter).map((b, j) => hexCell(b, j < 8 ? "k1" : "k2"))),
            h("div", { class: "lab" }, tr("гамма = AES(ключ, счётчик)", "keystream = AES(key, counter)")),
            h("div", { class: "cells" }, hexBytes(s.keystream).map((b) => hexCell(b, "k4"))),
            h("div", { class: "lab" }, tr(`⊕ шифртекст C${i}`, `⊕ ciphertext C${i}`)),
            h("div", { class: "cells" }, hexBytes(s.ct).map((b) => hexCell(b))),
            h("div", { class: "lab" }, tr(`= текст P${i}`, `= plaintext P${i}`)),
            h("div", { class: "cells" }, hexBytes(s.pt).map((b) => cell(b, "k3")))),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("nonce: 8 байт, младший байт первым", "nonce: 8 bytes, least significant byte first")),
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("номер блока: 8 байт, младший байт первым", "block number: 8 bytes, least significant byte first")),
            h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("гамма", "keystream")),
            h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("открытый текст", "plaintext"))),
          n < 16 ? h("p", { style: "margin-top:8px" }, tr(`Последний блок короче: используются только первые ${n} байта гаммы, остальные отбрасываются. Дополнение не нужно.`,
            `The last block is shorter: only the first ${n} keystream bytes are used and the rest are thrown away. No padding is needed.`)) : null,
          h("h3", {}, tr("Расшифровано к этому шагу", "Decrypted so far")), pre,
        ].filter(Boolean); // the player would print a null as text
      },
    }),
  );
}
