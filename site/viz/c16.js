// Challenge 16: CBC bitflipping — a bit flipped in ciphertext block i-1 flips the same bit in plaintext block i.
import { tr, h, hexBytes, cell, chr, hex2, bits, kv, player, verdict } from "./common.js";

export function render(el, d) {
  const t = d.target_block;
  const names = [tr("исходное состояние", "initial state"), ...d.steps.map((s) => tr(`правим байт ${s.offset}`, `edit byte ${s.offset}`))];
  el.append(
    h("p", {}, tr(`Блок текста Pᵢ = AES⁻¹(Cᵢ) ⊕ Cᵢ₋₁. Меняя бит в блоке шифртекста ${t - 1}, мы меняем тот же бит в блоке текста ${t}. Цена — блок ${t - 1} превращается в мусор.`,
      `Plaintext block Pᵢ = AES⁻¹(Cᵢ) ⊕ Cᵢ₋₁. Changing a bit in ciphertext block ${t - 1} changes the same bit in plaintext block ${t}. The price: block ${t - 1} turns into garbage.`)),
    kv({ [tr("наш ввод", "our input")]: d.userdata, [tr("хотим получить", "we want")]: ";admin=true;" }),
    player({
      count: d.steps.length + 1,
      delay: 2000,
      label: (i) => names[i],
      render: (i) => {
        const cur = i === 0 ? d : d.steps[i - 1];
        const done = new Set(d.steps.slice(0, i).map((s) => s.offset));
        const mark = (bytes, cls) => bytes.map((b, j) => cell(b, `${done.has(j) ? cls : ""} ${cls && i > 0 && d.steps[i - 1].offset === j ? "new" : ""}`));
        const out = [
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr(`шифртекст C${t - 1}`, `ciphertext C${t - 1}`)),
            h("div", { class: "cells" }, hexBytes(cur.cipher[t - 1]).map((b, j) =>
              h("span", { class: `cell ${done.has(j) ? "k2" : ""} ${i > 0 && d.steps[i - 1].offset === j ? "new" : ""}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b))))),
            h("div", { class: "lab" }, tr(`текст P${t - 1}`, `plaintext P${t - 1}`)),
            h("div", { class: "cells" }, mark(hexBytes(cur.plain[t - 1]), "")),
            h("div", { class: "lab" }, tr(`текст P${t}`, `plaintext P${t}`)),
            h("div", { class: "cells" }, mark(hexBytes(cur.plain[t]), "k2"))),
        ];
        if (i > 0) {
          const s = d.steps[i - 1];
          out.push(h("div", { class: "card", style: "display:inline-block;margin-top:12px;white-space:pre" },
            `C${t - 1}[${s.offset}]  ${bits(s.ct_before)} → ${bits(s.ct_after)}   (0x${hex2(s.ct_before)} → 0x${hex2(s.ct_after)})\n` +
            `P${t}[${s.offset}]  ${bits(s.pt_before)} → ${bits(s.pt_after)}   («${chr(s.pt_before)}» → «${chr(s.pt_after)}»)`));
        }
        const last = i === d.steps.length;
        out.push(h("div", { style: "margin-top:12px" }, i === 0
          ? verdict(d.admin_before, "admin = true", tr("admin = false: «;» и «=» во вводе экранируются", "admin = false: “;” and “=” in the input are quoted"))
          : last ? verdict(d.admin_after, tr("сервер нашёл «;admin=true;»", "the server found “;admin=true;”"), "admin = false") : ""));
        return out;
      },
    }),
  );
}
