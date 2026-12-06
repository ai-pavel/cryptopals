// Challenge 50: CBC-MAC as a "hash" — with a public key one glue block steers the chain back to the original.
import { tr, h, hexBytes, chr, text, kv, verdict } from "./common.js";

export function render(el, d) {
  const blocks = d.forged_blocks, g = d.glue_block;
  const blockText = (hex) => hexBytes(hex).map(chr).join("");
  const part = (i) => (i < g ? 1 : i === g ? 2 : 3);
  const tags = [, tr("новый скрипт", "new script"), tr("склейка", "glue"), tr("хвост оригинала", "tail of the original")];
  const labels = [, tr("новый скрипт; последний блок — счётчик внутри комментария", "the new script; its last block is a counter inside the comment"),
    tr("блок склейки: состояние цепочки ⊕ первый блок оригинала", "the glue block: chain state ⊕ the original's first block"),
    tr("оригинальный скрипт без первого блока", "the original script without its first block")];
  const bytes = (from, to) => blocks.slice(from, to).flatMap((b) => hexBytes(b));
  const glueBytes = hexBytes(blocks[g]);
  el.append(
    h("p", {}, tr("У хеша нет ключа, а CBC-MAC надёжен, только пока ключ секретен. Если ключ известен всем, цепочку CBC можно считать самому и свести её в любое нужное состояние одним блоком.",
      "A hash has no key, and CBC-MAC is sound only while its key is secret. Once everyone knows the key, anyone can run the CBC chain and steer it into any state they need with a single block.")),
    h("h3", {}, tr("Оригинал", "The original")),
    h("pre", { class: "text" }, d.original),
    kv({ [tr("ключ (известен всем)", "key (known to everyone)")]: "YELLOW SUBMARINE", "CBC-MAC": d.original_mac }),
    h("h3", {}, tr("Подделка по блокам", "The forgery by block")),
    h("p", {}, tr("После нового скрипта цепочка находится в некотором состоянии S. Блок склейки равен S ⊕ (первый блок оригинала): складываясь с S, он подаёт в AES ровно то, что подавал первый блок оригинала при нулевом IV. Дальше цепочка идёт как у оригинала и приходит к тому же MAC.",
      "After the new script the chain is in some state S. The glue block equals S ⊕ (the original's first block): XORed with S, it feeds AES exactly what the original's first block fed it under a zero IV. From there the chain runs as it did for the original and ends in the same MAC.")),
    h("div", { class: "chips" }, blocks.map((b, i) => h("span", { class: "chip", style: `border-left-color:var(--series-${part(i)})` },
      `${i}  ${blockText(b)}  ← ${tags[part(i)]}`))),
    h("div", { class: "legend" }, [1, 2, 3].map((s) => h("span", {}, h("i", { style: `background:var(--series-${s})` }), labels[s]))),
    h("h3", {}, tr("Тот же файл как текст", "The same file as text")),
    h("pre", { class: "text" }, text(bytes(0, g)), h("mark", {}, text(glueBytes)), text(bytes(g + 1))),
    h("p", { class: "gap" }, tr("Непечатаемые байты показаны точками; блок склейки выделен. Он стоит после «//», то есть внутри комментария, и JavaScript его не читает. Комментарий кончается на переводе строки, поэтому в склейке не должно быть байтов перевода строки (0x0a, 0x0d) и байта 0xe2, с которого в UTF-8 начинаются разделители строк U+2028 и U+2029.",
      "Unprintable bytes are shown as dots; the glue block is highlighted. It comes after “//”, that is, inside a comment, and JavaScript does not read it. A comment ends at a line break, so the glue block must not contain the line-break bytes (0x0a, 0x0d) or the byte 0xe2, which starts the UTF-8 line separators U+2028 and U+2029.")),
    kv({ [tr("попыток подобрать склейку", "tries to find the glue block")]: d.tries,
      [tr("байты склейки", "glue block bytes")]: blocks[g].match(/../g).join(" ") }),
    h("p", {}, tr(`Склейку нельзя выбрать — она вычисляется. Поэтому меняется счётчик в комментарии: каждое его значение даёт новое состояние S и новую склейку. Подошла попытка № ${d.tries}.`,
      `The glue block cannot be chosen — it is computed. So the counter in the comment is varied: each value gives a new state S and a new glue block. Try no. ${d.tries} was the one that worked.`)),
    h("h3", {}, tr("Проверка", "The check")),
    kv({ [tr("CBC-MAC оригинала", "CBC-MAC of the original")]: d.original_mac, [tr("CBC-MAC подделки", "CBC-MAC of the forgery")]: d.forged_mac,
      [tr("значение из условия", "value from the statement")]: d.target }),
    verdict(d.match && d.forged_mac === d.original_mac, tr("оба файла дают один и тот же «хеш»", "both files give the same “hash”"),
      tr("«хеши» различаются", "the “hashes” differ")),
  );
}
