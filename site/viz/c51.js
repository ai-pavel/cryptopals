// Challenge 51: compression side channel — a right guess repeats the cookie, compresses better, and the length shows it.
import { tr, h, strBytes, cell, kv, player, verdict } from "./common.js";

const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const unknown = () => h("span", { class: "cell pad" }, h("span", { class: "c" }, "?"), h("span", { class: "x" }, "··"));

function run(r, mode) {
  const n = r.steps.length, cbc = mode === "cbc";
  const found = strBytes(r.steps.map((s) => s.char).join(""));
  return [
    player({
      count: n, delay: 900,
      label: (i) => tr(`символ ${r.steps[i].pos + 1} из ${n}`, `character ${r.steps[i].pos + 1} of ${n}`),
      render: (i) => {
        const s = r.steps[i];
        const known = r.steps.slice(0, i).map((x) => x.char).join("");
        const shift = s.shift ? tr(`⟨${s.shift} байт-сдвигателей⟩`, `⟨${s.shift} shifter bytes⟩`) : "";
        return [
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr("cookie к этому шагу", "cookie so far")),
            h("div", { class: "cells" }, found.map((b, j) => (j < i ? cell(b, "k3") : j === i ? cell(b, "k2 new") : unknown())))),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("найдено раньше", "found earlier")),
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("символ этого шага (в рамке)", "this step's character (outlined)")),
            h("span", {}, tr("? — ещё не известно", "? — not known yet"))),
          kv({ [tr("найденный символ", "character found")]: s.char,
            [tr("байтов-сдвигателей понадобилось", "shifter bytes needed")]: s.shift,
            [tr("размер с верной догадкой", "size with the right guess")]: `${s.size} ${tr("байт", "bytes")}`,
            [tr("размер с неверной догадкой", "size with a wrong guess")]: `${s.wrong_size} ${tr("байт", "bytes")}`,
            [tr("разница", "difference")]: `${s.wrong_size - s.size} ${tr("байт", s.wrong_size - s.size === 1 ? "byte" : "bytes")}` }),
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr("тело запроса", "request body")),
            h("div", { class: "mono", style: "word-break:break-all" }, `${shift}sessionid=${known}`, h("b", {}, s.char))),
          h("p", { class: "gap" }, cbc
            ? tr(`Сдвигатели подогнали сжатый запрос к границе блока: с неверным символом он занимает ровно ${s.wrong_size - 16} байт, и дополнение добавляет целый блок; с верным он на байт короче и умещается в ${s.size}.`,
              `The shifters pushed the compressed request up to a block boundary: with a wrong character it takes exactly ${s.wrong_size - 16} bytes and the padding adds a whole block; with the right one it is a byte shorter and fits into ${s.size}.`)
            : tr("Тело повторяет строку из заголовка Cookie. С верным символом повтор становится на символ длиннее и почти ничего не стоит; неверный символ записывается отдельно и занимает лишний байт.",
              "The body repeats a string from the Cookie header. With the right character the repeat grows by one character at almost no cost; a wrong character is written out separately and takes an extra byte.")),
        ];
      },
    }),
    kv({ [tr("восстановлено", "recovered")]: r.recovered, [tr("запросов к оракулу", "oracle queries")]: num(r.queries),
      [tr("в среднем на символ", "per character on average")]: Math.round(r.queries / n) }),
    verdict(r.correct, tr("совпадает с настоящим cookie", "matches the real cookie"), tr("не совпадает с настоящим cookie", "does not match the real cookie")),
  ];
}

export function render(el, d) {
  const max = (r) => Math.max(...r.steps.map((s) => s.shift));
  const zero = d.stream.steps.filter((s) => s.shift === 0).length;
  el.append(
    h("p", {}, tr("Запрос сначала сжимается, потом шифруется. Шифр скрывает содержимое, но не длину. Атакующий дописывает в тело запроса «sessionid=» и свою догадку о следующем символе cookie: верная догадка повторяет текст заголовка, запрос сжимается лучше и выходит короче.",
      "The request is compressed first and encrypted second. The cipher hides the content but not the length. The attacker adds “sessionid=” and a guess for the next cookie character to the request body: a right guess repeats text from the header, the request compresses better and comes out shorter.")),
    kv({ [tr("запрос с пустым телом", "request with an empty body")]: `${d.request_len} ${tr("байт", "bytes")}`,
      [tr("он же после сжатия", "the same after compression")]: `${d.compressed_len} ${tr("байт", "bytes")}`,
      [tr("вариантов символа", "candidate characters")]: d.alphabet }),
    h("p", {}, tr("Сжатие считает в битах, а длина видна в байтах, поэтому выигрыш иногда не пересекает границу байта. Тогда перед догадкой ставятся «сдвигатели» — байты, каждый из которых сжимается ровно в 9 бит и потому сдвигает всё дальнейшее на один бит. Их добавляют по одному, пока одна догадка не станет короче всех остальных.",
      "Compression counts in bits while the length is visible in bytes, so the gain sometimes fails to cross a byte boundary. Then “shifters” are put before the guess — bytes that each compress to exactly 9 bits and so move everything after them by one bit. They are added one at a time until a single guess comes out shorter than all the others.")),
    h("h3", {}, tr("Потоковый шифр: длина видна с точностью до байта", "Stream cipher: the length is visible to the byte")),
    ...run(d.stream, "stream"),
    h("p", { class: "gap" }, tr(`Для ${zero} символов из ${d.stream.steps.length} сдвигатели не понадобились; больше ${max(d.stream)} не потребовалось ни разу.`,
      `For ${zero} of the ${d.stream.steps.length} characters no shifters were needed; never more than ${max(d.stream)}.`)),
    h("h3", {}, tr("CBC: длина видна с точностью до блока", "CBC: the length is visible to the block")),
    h("p", {}, tr("CBC дополняет сообщение до целого числа блоков по 16 байт, поэтому разница в один байт обычно не видна вовсе. Приём с выравниванием: добавлять сдвигатели, пока запрос с неверной догадкой не перешагнёт границу блока. В этот момент запрос с верной догадкой на байт короче и ещё умещается в прежнее число блоков — разница в байт превращается в разницу в 16 байт.",
      "CBC pads the message to a whole number of 16-byte blocks, so a one-byte difference is usually not visible at all. The alignment trick: add shifters until the request with a wrong guess steps over a block boundary. At that moment the request with the right guess is a byte shorter and still fits into the old number of blocks — a one-byte difference becomes a 16-byte one.")),
    ...run(d.cbc, "cbc"),
    h("p", { class: "gap" }, tr(`Здесь сдвигатели нужны на каждом шаге — до ${max(d.cbc)} штук, — и запросов вышло примерно вдвое больше: ${num(d.cbc.queries)} против ${num(d.stream.queries)}.`,
      `Here shifters are needed at every step — up to ${max(d.cbc)} of them — and about twice as many queries were made: ${num(d.cbc.queries)} against ${num(d.stream.queries)}.`)),
  );
}
