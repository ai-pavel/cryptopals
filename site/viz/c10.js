// Challenge 10: CBC decryption — AES^-1 of each ciphertext block, XORed with the previous ciphertext block.
import { tr, h, hexBytes, cell, kv, text, player } from "./common.js";

export function render(el, d) {
  const row = (label, hex, cls = "") => [h("div", { class: "lab" }, label), h("div", { class: "cells" }, hexBytes(hex).map((b) => cell(b, cls)))];
  el.append(
    h("p", {}, tr("В CBC каждый блок перед шифрованием складывается по XOR с предыдущим блоком шифртекста (для первого блока — с IV). При расшифровке порядок обратный: сначала AES⁻¹, затем XOR с предыдущим блоком шифртекста.",
      "In CBC every block is XORed with the previous ciphertext block before encryption (the first one with the IV). Decryption reverses it: AES⁻¹ first, then XOR with the previous ciphertext block.")),
    kv({ [tr("ключ", "key")]: d.key, IV: d.iv, [tr("блоков", "blocks")]: d.steps.length,
      [tr("проверка", "check")]: d.roundtrip ? tr("повторное шифрование даёт исходный файл", "re-encrypting gives the original file") : tr("не сошлось", "mismatch") }),
    player({
      count: d.steps.length,
      label: (i) => tr(`блок ${i}`, `block ${i}`),
      render: (i) => {
        const s = d.steps[i];
        const soFar = d.steps.slice(0, i + 1).flatMap((x) => hexBytes(x.pt));
        const pre = h("pre", { class: "text" }, text(soFar.slice(0, -16)), h("mark", {}, text(soFar.slice(-16))));
        queueMicrotask(() => { pre.scrollTop = pre.scrollHeight; });
        return [
          h("div", { class: "rows" },
            ...row(tr(`шифртекст C${i}`, `ciphertext C${i}`), s.ct),
            ...row(`AES⁻¹(C${i})`, s.dec, "k1"),
            ...row(i === 0 ? "⊕ IV" : `⊕ C${i - 1}`, s.prev, "k4"),
            ...row(tr(`= текст P${i}`, `= plaintext P${i}`), s.pt, "k3")),
          h("h3", {}, tr("Расшифровано к этому шагу", "Decrypted so far")), pre,
        ];
      },
    }),
  );
}
