// Challenge 26: CTR bitflipping — a bit flipped in the ciphertext flips the same bit of the plaintext and nothing else.
import { tr, h, hexBytes, cell, chr, hex2, bits, kv, player, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));

export function render(el, d) {
  const original = hexBytes(d.plain), cipher0 = hexBytes(d.cipher);
  const from = d.start - 16, to = Math.min(d.start + 16, original.length); // the block before our data and the block with it
  const names = [tr("исходное состояние", "initial state"), ...d.steps.map((s) => tr(`правим байт ${s.pos}`, `edit byte ${s.pos}`))];
  el.append(
    h("p", {}, tr("В CTR байт текста Pᵢ = Cᵢ ⊕ Kᵢ, где K — гамма. Меняя бит в байте шифртекста, мы меняем тот же бит в том же байте текста. В отличие от CBC (челлендж 16), соседние байты и блоки не страдают: платить мусорным блоком не приходится.",
      "In CTR a plaintext byte is Pᵢ = Cᵢ ⊕ Kᵢ, where K is the keystream. Changing a bit in a ciphertext byte changes the same bit in the same plaintext byte. Unlike CBC (challenge 16), neighbouring bytes and blocks are not harmed: there is no garbage block to pay with.")),
    kv({ [tr("наш ввод", "our input")]: d.userdata, [tr("хотим получить", "we want")]: ";admin=true;",
      [tr("ввод начинается с байта", "the input starts at byte")]: d.start, [tr("длина сообщения, байт", "message length, bytes")]: original.length }),
    player({
      count: d.steps.length + 1,
      delay: 2000,
      label: (i) => names[i],
      render: (i) => {
        const plain = i === 0 ? original : hexBytes(d.steps[i - 1].plain);
        const done = new Set(d.steps.slice(0, i).map((s) => s.pos));
        const now = i > 0 ? d.steps[i - 1].pos : -1;
        // The trace keeps only the final ciphertext; an intermediate one is the original with the edits made so far.
        const cipher = cipher0.map((b, j) => { const s = d.steps.find((x) => x.pos === j); return s && done.has(j) ? s.ct_after : b; });
        const cls = (j) => `${done.has(j) ? "k2" : ""} ${j === now ? "new" : ""}`;
        const range = (a, b) => Array.from({ length: b - a }, (_, k) => a + k);
        const changed = plain.filter((b, j) => b !== original[j]).length;
        const out = [
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr(`шифртекст, байты ${d.start}–${to - 1}`, `ciphertext, bytes ${d.start}–${to - 1}`)),
            h("div", { class: "cells" }, range(d.start, to).map((j) => hexCell(cipher[j], cls(j)))),
            h("div", { class: "lab" }, tr(`текст, байты ${d.start}–${to - 1}`, `plaintext, bytes ${d.start}–${to - 1}`)),
            h("div", { class: "cells" }, range(d.start, to).map((j) => cell(plain[j], cls(j)))),
            h("div", { class: "lab" }, tr(`текст, байты ${from}–${d.start - 1}`, `plaintext, bytes ${from}–${d.start - 1}`)),
            h("div", { class: "cells" }, range(from, d.start).map((j) => cell(plain[j])))),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("исправленные байты (рамка — правка этого шага)", "edited bytes (the outline marks this step's edit)"))),
        ];
        if (i > 0) {
          const s = d.steps[i - 1];
          out.push(h("div", { class: "card", style: "display:inline-block;margin-top:4px;white-space:pre" },
            `C[${s.pos}]  ${bits(s.ct_before)} → ${bits(s.ct_after)}   (0x${hex2(s.ct_before)} → 0x${hex2(s.ct_after)})\n` +
            `P[${s.pos}]  ${bits(s.pt_before)} → ${bits(s.pt_after)}   («${chr(s.pt_before)}» → «${chr(s.pt_after)}»)`));
        }
        out.push(h("div", { style: "margin-top:12px" },
          tr(`Байтов текста, отличающихся от исходных: ${changed} из ${original.length}`, `Plaintext bytes that differ from the original: ${changed} of ${original.length}`),
          i > 0 ? tr(" — ровно те, что мы правили; предыдущий блок цел.", " — exactly the ones we edited; the previous block is intact.") : "."));
        const last = i === d.steps.length;
        out.push(h("div", { style: "margin-top:8px" }, i === 0
          ? verdict(d.admin_before, "admin = true", tr("admin = false: «;» и «=» во вводе экранируются", "admin = false: “;” and “=” in the input are quoted"))
          : last ? verdict(d.admin_after, tr("сервер нашёл «;admin=true;»", "the server found “;admin=true;”"), "admin = false") : ""));
        return out;
      },
    }),
  );
}
