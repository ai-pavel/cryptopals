// Challenge 53: second preimage of a long message — an expandable prefix, a bridge block, then the original's tail.
import { tr, h, kv, verdict } from "./common.js";

const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const hex = (v, digits = 4) => v.toString(16).padStart(digits, "0");

export function render(el, d) {
  const k = d.pairs.length, br = d.bridge;
  const digits = Math.ceil(d.bits / 4);
  const extra = d.pairs.reduce((s, p, i) => s + (d.chosen[i] ? p.extra : 0), 0);
  const tail = d.blocks - br.index;
  const pairTries = d.pairs.reduce((s, p) => s + p.tries, 0);
  const blocksWord = (n) => tr(`${n} бл.`, `${n} bl.`);
  const seg = (cls, n, label) => h("span", { class: cls, style: `flex:${n} 1 0`, title: label }, n >= 20 ? blocksWord(n) : "");

  el.append(
    h("p", {}, tr(`Хеш здесь игрушечный: состояние всего ${d.bits} бит, функция сжатия построена из AES. Исходное сообщение — ${d.blocks} случайных блоков по 16 байт. Нужно другое сообщение той же длины с тем же хешем. Подбирать его целиком — около ${num(d.brute_force_cost)} попыток; здесь хватает меньшего, потому что длинное сообщение проходит через ${d.blocks} промежуточных состояний и попасть достаточно в любое из них.`,
      `The hash here is a toy: its state is only ${d.bits} bits and its compression function is built from AES. The original message is ${d.blocks} random 16-byte blocks. The goal is a different message of the same length with the same hash. Searching for one outright takes about ${num(d.brute_force_cost)} tries; less is enough here, because a long message passes through ${d.blocks} intermediate states and hitting any one of them will do.`)),

    h("h3", {}, tr("1. Растягиваемое сообщение", "1. The expandable message")),
    h("p", {}, tr(`Последний блок хеша содержит длину сообщения, поэтому подделка обязана быть той же длины. Но заранее неизвестно, в какое место оригинала удастся попасть. Поэтому сначала строится начало, длину которого можно выбрать потом: ${k} пар, в каждой короткий вариант (1 блок) и длинный (2ⁱ + 1 блоков) приводят хеш в одно и то же состояние. Беря в каждой паре короткий или длинный вариант, получаем любую длину от ${k} до ${k + 2 ** k - 1} блоков.`,
      `The last block of the hash holds the message length, so the forgery must be exactly as long. But it is not known in advance which point of the original we will manage to hit. So first comes a beginning whose length can be chosen later: ${k} pairs, in each of which a short variant (1 block) and a long one (2ⁱ + 1 blocks) bring the hash to the same state. Taking the short or the long variant of each pair gives any length from ${k} to ${k + 2 ** k - 1} blocks.`)),
    h("div", { class: "xpairs" }, d.pairs.map((p, i) => h("div", { class: "xpair" },
      h("span", { class: "hd" }, tr(`пара ${i + 1} → ${hex(p.state, digits)}`, `pair ${i + 1} → ${hex(p.state, digits)}`)),
      h("span", { class: `opt ${d.chosen[i] ? "" : "on"}` }, `${d.chosen[i] ? "  " : "✓ "}${tr("1 блок", "1 block")}`),
      h("span", { class: `opt ${d.chosen[i] ? "on" : ""}` }, `${d.chosen[i] ? "✓ " : "  "}${p.extra} + 1 ${tr("бл.", "bl.")}`),
      h("span", { class: "opt" }, tr(`${p.tries} попыток`, `${p.tries} tries`))))),
    h("p", {}, tr(`✓ — вариант, выбранный в итоге. Над каждой парой — состояние хеша после неё, общее для обоих вариантов. На все ${k} пар ушло ${num(pairTries)} попыток, в каждой — два вызова функции сжатия.`,
      `✓ marks the variant chosen in the end. Above each pair is the hash state after it, shared by both variants. The ${k} pairs took ${num(pairTries)} tries in all, two compression calls each.`)),

    h("h3", {}, tr("2. Мост в промежуточное состояние оригинала", "2. The bridge into an intermediate state of the original")),
    h("p", {}, tr(`От конечного состояния растягиваемого сообщения (${hex(d.pairs[k - 1].state, digits)}) перебираются блоки, пока очередной не приведёт в одно из промежуточных состояний оригинала. Блок #${br.block} нашёлся с попытки № ${br.tries} и попал в состояние оригинала после ${br.index} блоков.`,
      `Starting from the final state of the expandable message (${hex(d.pairs[k - 1].state, digits)}), blocks are tried until one leads into one of the original's intermediate states. Block #${br.block} turned up on try no. ${br.tries} and landed in the state the original has after ${br.index} blocks.`)),
    kv({ [tr("блок-мост", "bridge block")]: `#${br.block}`, [tr("попыток", "tries")]: br.tries,
      [tr("попал в состояние после блоков", "hit the state after blocks")]: br.index,
      [tr("нужная длина начала", "prefix length needed")]: `${br.index} − 1 = ${d.prefix_blocks} ${tr("блоков", "blocks")}` }),

    h("h3", {}, tr("3. Сборка", "3. Assembly")),
    h("p", {}, tr(`Начало растягивается до ${d.prefix_blocks} блоков: ${k} обязательных и ещё ${extra} за счёт длинных вариантов. За ним идёт мост, а дальше — последние ${tail} блоков оригинала без изменений.`,
      `The prefix is stretched to ${d.prefix_blocks} blocks: the ${k} mandatory ones plus ${extra} more from the long variants. The bridge follows, and after it the last ${tail} blocks of the original, unchanged.`)),
    h("div", { class: "rows", style: "grid-template-columns:max-content minmax(0,1fr)" },
      h("div", { class: "lab" }, tr("оригинал", "original")),
      h("div", { class: "strip" }, seg("s0", br.index, tr("начало оригинала", "the original's beginning")), seg("s3", tail, tr("хвост оригинала", "the original's tail"))),
      h("div", { class: "lab" }, tr("подделка", "forgery")),
      h("div", { class: "strip" }, seg("s1", d.prefix_blocks, tr("растянутое начало", "the stretched prefix")), seg("s2", 1, tr("мост", "the bridge")),
        seg("s3", tail, tr("хвост оригинала", "the original's tail")))),
    h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--surface-2);border:1px solid var(--border)" }), tr(`первые ${br.index} блоков оригинала (заменены)`, `the first ${br.index} blocks of the original (replaced)`)),
      h("span", {}, h("i", { style: "background:var(--series-1)" }), tr(`растянутое начало, ${d.prefix_blocks} блоков`, `the stretched prefix, ${d.prefix_blocks} blocks`)),
      h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("мост, 1 блок (узкая полоска)", "the bridge, 1 block (the thin bar)")),
      h("span", {}, h("i", { style: "background:var(--series-3)" }), tr(`общий хвост, ${tail} блоков`, `the shared tail, ${tail} blocks`))),

    h("h3", {}, tr("Результат", "Result")),
    kv({ [tr("хеш оригинала", "hash of the original")]: hex(d.target, digits), [tr("хеш подделки", "hash of the forgery")]: hex(d.forged_hash, digits),
      [tr("длина оригинала", "length of the original")]: `${d.blocks} ${tr("блоков", "blocks")}`,
      [tr("длина подделки", "length of the forgery")]: `${d.prefix_blocks} + 1 + ${tail} = ${d.prefix_blocks + 1 + tail} ${tr("блоков", "blocks")}` }),
    h("div", {}, verdict(d.match, tr("хеши совпали", "the hashes are equal"), tr("хеши различаются", "the hashes differ"))),
    h("div", {}, verdict(d.same_length, tr("длины совпали", "the lengths are equal"), tr("длины различаются", "the lengths differ"))),
    h("div", {}, verdict(d.differ, tr("сообщения разные", "the messages are different"), tr("сообщения одинаковы", "the messages are identical"))),
    kv({ [tr("вызовов функции сжатия за весь запуск", "compression calls in the whole run")]: num(d.calls),
      [tr("перебор второго прообраза в лоб", "brute-force second preimage")]: `≈ ${num(d.brute_force_cost)}` }),
    h("p", {}, tr("В число вызовов входит всё: и хеширование оригинала, и проверка результата в конце.",
      "The call count includes everything: hashing the original and checking the result at the end as well.")),
  );
}
