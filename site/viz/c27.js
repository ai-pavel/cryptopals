// Challenge 27: CBC with IV = key — the forged message C1 || 0 || C1 makes the receiver's error leak the key.
import { tr, h, hexBytes, cell, hex2, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));
const isAscii = (bytes) => bytes.every((b) => b < 128);

export function render(el, d) {
  const p = d.error_plain.map(hexBytes), key = hexBytes(d.key);
  // One labelled row of 16 hex cells per block; cls(block index) picks the colour mark.
  const blockRows = (list, name, cls, note = () => null) => h("div", { class: "rows" }, list.flatMap((hex, i) => [
    h("div", { class: "lab" }, name(i)),
    h("div", { class: "cells" }, hexBytes(hex).map((b) => hexCell(b, cls(i))), note(i))]));
  const tag = (s) => h("span", { style: "align-self:center;margin-left:8px;font:12px var(--sans);color:var(--text-secondary)" }, s);
  el.append(
    h("p", {}, tr("Получатель расшифровывает CBC, взяв ключ ещё и как IV, а если в тексте встречается байт больше 127, возвращает ошибку вместе с расшифрованным текстом. Первый блок текста равен AES⁻¹(C₁) ⊕ IV. Если заставить получателя выдать ещё и «голое» AES⁻¹(C₁), их XOR даст IV, то есть ключ.",
      "The receiver decrypts CBC using the key as the IV too, and when the plaintext contains a byte above 127 it returns an error together with the decrypted text. The first plaintext block equals AES⁻¹(C₁) ⊕ IV. If the receiver can be made to reveal the bare AES⁻¹(C₁) as well, their XOR is the IV, that is, the key.")),
    h("h3", {}, tr("1. Перехваченный шифртекст", "1. The intercepted ciphertext")),
    blockRows(d.cipher, (i) => `C${i + 1}`, (i) => (i === 0 ? "k1" : "")),
    h("h3", {}, tr("2. Подделка: C₁ ‖ 0 ‖ C₁", "2. The forgery: C₁ ‖ 0 ‖ C₁")),
    blockRows(d.forged, (i) => `C′${i + 1}`, (i) => (i === 0 || i === 2 ? "k1" : i === 1 ? "k4" : ""),
      (i) => tag(i === 0 ? tr("= C₁", "= C₁") : i === 1 ? tr("нули", "zeros") : i === 2 ? tr("= C₁ ещё раз", "= C₁ again") : tr("без изменений", "unchanged"))),
    h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("блок C₁", "block C₁")),
      h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("блок из 16 нулевых байтов", "a block of 16 zero bytes"))),
    h("h3", {}, tr("3. Что получатель вернул в ошибке", "3. What the receiver returned in its error")),
    h("p", {}, tr("Каждый блок текста — это AES⁻¹ от блока шифртекста, сложенное по XOR с предыдущим блоком шифртекста. Перед третьим блоком стоят нули, поэтому P′₃ — это AES⁻¹(C₁) без всякой маски.",
      "Each plaintext block is AES⁻¹ of a ciphertext block XORed with the previous ciphertext block. The third block is preceded by zeros, so P′₃ is AES⁻¹(C₁) with no mask at all.")),
    h("div", { class: "rows" }, p.flatMap((bytes, i) => [
      h("div", { class: "lab" }, `P′${i + 1}`),
      h("div", { class: "cells" }, bytes.map((b) => cell(b, i === 0 ? "k3" : i === 2 ? "k2" : "")),
        tag(i === 0 ? "= AES⁻¹(C₁) ⊕ IV" : i === 2 ? "= AES⁻¹(C₁) ⊕ 0" : isAscii(bytes) ? tr("обычный текст", "ordinary text") : tr("мусор, есть байты > 127", "garbage, has bytes > 127")))])),
    h("div", { style: "margin-top:8px" }, verdict(!p.every(isAscii),
      tr("в тексте есть байты больше 127 — получатель выдал ошибку с текстом", "the text has bytes above 127 — the receiver raised the error with the text"),
      tr("все байты — ASCII, ошибки нет, утечки нет", "every byte is ASCII, no error, no leak"))),
    h("h3", {}, tr("4. P′₁ ⊕ P′₃ = IV = ключ", "4. P′₁ ⊕ P′₃ = IV = key")),
    h("div", { class: "rows" },
      h("div", { class: "lab" }, "P′1"),
      h("div", { class: "cells" }, p[0].map((b) => hexCell(b, "k3"))),
      h("div", { class: "lab" }, "⊕ P′3"),
      h("div", { class: "cells" }, p[2].map((b) => hexCell(b, "k2"))),
      h("div", { class: "lab" }, tr("= ключ", "= key")),
      h("div", { class: "cells" }, key.map((b) => hexCell(b, "k7")))),
    h("div", { style: "margin-top:8px" }, verdict(d.correct,
      tr("совпал с настоящим ключом получателя", "equals the receiver's real key"),
      tr("не совпал с настоящим ключом", "differs from the real key"))),
    h("h3", {}, tr("Исходное сообщение, расшифрованное найденным ключом", "The original message decrypted with the recovered key")),
    h("pre", { class: "text", style: "word-break:break-all" }, d.decrypted_with_key),
  );
}
