// Challenge 17: CBC padding oracle — one plaintext byte per step, found by forging the previous block.
import { tr, h, hexBytes, cell, chr, hex2, kv, player, text } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));
const unknown = () => h("span", { class: "cell pad" }, h("span", { class: "x", style: "font-size:12px" }, "??"));

export function render(el, d) {
  const chain = [d.iv, ...d.blocks].map(hexBytes); // chain[b] precedes ciphertext block b
  const padded = hexBytes(d.padded);
  const perByte = Math.round(d.queries / d.steps.length);
  el.append(
    h("p", {}, tr("Сервер сообщает только одно: корректно ли дополнение после расшифровки. Блок текста равен I ⊕ (предыдущий блок), где I = AES⁻¹(C). Предыдущий блок мы подменяем своим и перебираем один его байт, пока сервер не скажет «дополнение корректно». В этот момент известно, чему равен байт текста у сервера, а значит, и байт I.",
      "The server tells us one thing only: whether the padding is valid after decryption. A plaintext block equals I ⊕ (previous block), where I = AES⁻¹(C). We replace the previous block with our own and try values of one of its bytes until the server says “padding is valid”. At that moment we know what the server's plaintext byte is, and therefore the byte of I.")),
    kv({ [tr("выбрана строка", "line picked")]: d.picked, [tr("блоков шифртекста", "ciphertext blocks")]: d.blocks.length,
      [tr("запросов к оракулу", "oracle queries")]: d.queries, [tr("в среднем на байт", "average per byte")]: `≈ ${perByte}` }),
    player({
      count: d.steps.length,
      delay: 350,
      label: (i) => tr(`блок ${d.steps[i].block}, байт ${d.steps[i].pos}`, `block ${d.steps[i].block}, byte ${d.steps[i].pos}`),
      render: (i) => {
        const s = d.steps[i], b = s.block, pos = s.pos, pad = s.pad;
        // Intermediate bytes of this block known after this step: positions pos..15.
        const inter = new Array(16).fill(null);
        for (let k = b * 16; k <= i; k++) inter[d.steps[k].pos] = d.steps[k].inter;
        const prev = chain[b], prevName = b === 0 ? "IV" : `C${b - 1}`;
        const forged = inter.map((v, j) => (j < pos ? 0 : j === pos ? s.guess : v ^ pad));
        const known = (j) => j >= pos;
        // Everything recovered so far, in message order; "_" stands for bytes not reached yet.
        const pre = h("pre", { class: "text" }, text(padded.slice(0, b * 16)), "_".repeat(pos),
          h("mark", {}, text([s.byte])), text(padded.slice(b * 16 + pos + 1, b * 16 + 16)));
        return [
          kv({ [tr("целевое дополнение", "padding targeted")]: `${pad} × 0x${hex2(pad)}`,
            [tr("подошедший байт подделки", "forged byte that passed")]: `0x${hex2(s.guess)}`,
            [tr("запросов на этот байт", "queries for this byte")]: s.tries,
            [tr("байт текста", "plaintext byte")]: `0x${hex2(s.byte)} «${chr(s.byte)}»` }),
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr(`расшифровываем C${b}`, `decrypting C${b}`)),
            h("div", { class: "cells" }, chain[b + 1].map((x) => hexCell(x))),
            h("div", { class: "lab" }, tr("подделка C′", "forged C′")),
            h("div", { class: "cells" }, forged.map((x, j) => hexCell(x, j === pos ? "k2 new" : j > pos ? "k1" : ""))),
            h("div", { class: "lab" }, tr("сервер видит I ⊕ C′", "server sees I ⊕ C′")),
            h("div", { class: "cells" }, inter.map((_, j) => (known(j) ? hexCell(pad, "k3") : unknown()))),
            h("div", { class: "lab" }, `I = AES⁻¹(C${b})`),
            h("div", { class: "cells" }, inter.map((v, j) => (known(j) ? hexCell(v, `k4 ${j === pos ? "new" : ""}`) : unknown()))),
            h("div", { class: "lab" }, tr(`настоящий ${prevName}`, `real ${prevName}`)),
            h("div", { class: "cells" }, prev.map((x) => hexCell(x))),
            h("div", { class: "lab" }, tr(`текст P${b} = I ⊕ ${prevName}`, `plaintext P${b} = I ⊕ ${prevName}`)),
            h("div", { class: "cells" }, inter.map((v, j) => (known(j) ? cell(v ^ prev[j], j === pos ? "new" : "") : unknown())))),
          h("div", { class: "card", style: "display:inline-block;margin-top:12px;white-space:pre-wrap" },
            `I[${pos}] = C′[${pos}] ⊕ ${tr("дополнение", "padding")} = 0x${hex2(s.guess)} ⊕ 0x${hex2(pad)} = 0x${hex2(s.inter)}\n` +
            `P${b}[${pos}] = I[${pos}] ⊕ ${prevName}[${pos}] = 0x${hex2(s.inter)} ⊕ 0x${hex2(s.prev)} = 0x${hex2(s.byte)} «${chr(s.byte)}»`),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("байт, который перебираем (до 256 значений)", "the byte we search (up to 256 values)")),
            h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("байты, выставленные так, чтобы хвост расшифровался в дополнение", "bytes set so that the tail decrypts to the padding")),
            h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("корректное дополнение у сервера", "valid padding on the server side")),
            h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("уже известные байты I", "bytes of I known so far")),
            h("span", {}, "?? — ", tr("ещё не известно", "not known yet"))),
          pos === 15 ? h("p", { style: "margin-top:8px" }, tr("Для последнего байта блока нужен ещё один запрос: случайно могло получиться «02 02», а не «01». Меняем байт 14 — если дополнение осталось корректным, это действительно «01».",
            "The last byte of a block needs one more query: by chance the result could be “02 02” rather than “01”. We change byte 14 — if the padding is still valid, it really is “01”.")) : null,
          h("h3", {}, tr("Восстановлено к этому шагу", "Recovered so far")), pre,
          h("div", { class: "legend" }, h("span", {}, tr("«_» — ещё не дошли; «·» — непечатаемый байт (в конце это само дополнение)",
            "“_” — not reached yet; “·” — a non-printable byte (at the end it is the padding itself)"))),
        ].filter(Boolean); // the player would print a null as text
      },
    }),
    h("h3", {}, tr("Результат", "Result")),
    h("pre", { class: "text" }, d.plaintext),
  );
}
