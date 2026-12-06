// Challenge 25: random-access CTR — writing zeros through the edit API returns the keystream itself.
import { tr, h, hexBytes, cell, hex2, kv, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));

export function render(el, d) {
  const ct = hexBytes(d.ciphertext_head), ks = hexBytes(d.keystream_head), pt = hexBytes(d.plaintext_head);
  const n = ct.length;
  el.append(
    h("p", {}, tr("В CTR шифртекст — это текст XOR гамма, и гамма зависит только от ключа, nonce и позиции. Функция edit шифрует новый текст той же гаммой на тех же позициях. Просим её записать поверх всего сообщения нулевые байты: 0 ⊕ гамма = гамма, то есть в ответ приходит сама гамма.",
      "In CTR the ciphertext is the plaintext XOR the keystream, and the keystream depends only on the key, the nonce and the position. The edit function encrypts new text with the same keystream at the same positions. We ask it to write zero bytes over the whole message: 0 ⊕ keystream = keystream, so the answer is the keystream itself.")),
    kv({ [tr("длина шифртекста, байт", "ciphertext length, bytes")]: d.length,
      [tr("вызовов edit", "calls to edit")]: d.edits,
      [tr("что записываем", "what we write")]: tr(`${d.length} нулевых байтов со смещения 0`, `${d.length} zero bytes at offset 0`) }),
    h("h3", {}, tr(`Первые ${n} байта из ${d.length}`, `The first ${n} bytes of ${d.length}`)),
    h("div", { class: "rows" },
      h("div", { class: "lab" }, tr("перехваченный шифртекст C", "captured ciphertext C")),
      h("div", { class: "cells" }, ct.map((b) => hexCell(b, "k1"))),
      h("div", { class: "lab" }, tr("ответ edit(C, 0, нули) = гамма K", "edit(C, 0, zeros) answers = keystream K")),
      h("div", { class: "cells" }, ks.map((b) => hexCell(b, "k4"))),
      h("div", { class: "lab" }, tr("C ⊕ K = текст", "C ⊕ K = plaintext")),
      h("div", { class: "cells" }, pt.map((b) => cell(b, "k3")))),
    h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("шифртекст, который был у атакующего с самого начала", "the ciphertext the attacker had from the start")),
      h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("«отредактированный» шифртекст: нули, зашифрованные той же гаммой", "the “edited” ciphertext: zeros encrypted with the same keystream")),
      h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("их XOR, байт за байтом", "their XOR, byte by byte"))),
    h("p", { style: "margin-top:12px" }, tr("Ключ AES при этом не найден и не нужен: гаммы достаточно, чтобы прочитать всё сообщение.",
      "The AES key is not found and not needed: the keystream is enough to read the whole message.")),
    h("h3", {}, tr("Восстановленный текст", "Recovered text")),
    h("div", { style: "margin-bottom:8px" }, verdict(d.correct,
      tr(`все ${d.length} байт совпали с исходным текстом`, `all ${d.length} bytes equal the original plaintext`),
      tr("результат не совпал с исходным текстом", "the result differs from the original plaintext"))),
    h("pre", { class: "text" }, d.plaintext),
  );
}
