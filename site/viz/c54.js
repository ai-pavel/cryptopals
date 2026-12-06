// Challenge 54: the Nostradamus attack — a funnel of collisions built in advance lets any later message fit the published hash.
import { tr, h, strBytes, chr, kv, player, verdict } from "./common.js";

const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const sup = (n) => String(n).replace(/\d/g, (c) => "⁰¹²³⁴⁵⁶⁷⁸⁹"[c]);

export function render(el, d) {
  const digits = Math.ceil(d.bits / 4);
  const hex = (v) => v.toString(16).padStart(digits, "0");
  const k = d.k, leafCount = d.levels[0].length;
  const msgBlocks = d.message.match(/.{16}/g);
  const leafState = d.levels[0][d.glue.leaf].state;
  const suffix = d.path.map((pos, l) => d.levels[l][pos].block);

  // stage 0: nothing highlighted; 1: the leaf the glue block hit; 2: the whole path down to the root.
  const funnel = (stage) => {
    const on = (l, j) => (stage === 1 && l === 0 && j === d.glue.leaf) || (stage === 2 && d.path[l] === j);
    const node = (n, lit) => h("span", { class: `node ${lit ? "on" : ""}` }, `${lit ? "▶" : ""}${hex(n.state)}`);
    return h("div", { class: "funnel" },
      d.levels.map((nodes, l) => h("div", { class: "lvl" },
        h("div", { class: "lvl-lab" }, l === 0
          ? tr(`уровень 0 · ${nodes.length} листьев`, `level 0 · ${nodes.length} leaves`)
          : tr(`уровень ${l} · ${nodes.length} состояний`, `level ${l} · ${nodes.length} states`)),
        h("div", { class: "nodes" }, nodes.flatMap((n, j) => (j % 2 ? [] : [h("span", { class: "duo" }, node(n, on(l, j)), node(nodes[j + 1], on(l, j + 1)))]))))),
      h("div", { class: "lvl" },
        h("div", { class: "lvl-lab" }, tr("корень", "root")),
        h("div", { class: "nodes" }, h("span", { class: `node ${stage === 2 ? "on" : ""}` }, `${stage === 2 ? "▶" : ""}${hex(d.root)}`))));
  };
  const names = [tr("до события: воронка и обязательство", "before the event: the funnel and the commitment"),
    tr("после события: сообщение и склейка", "after the event: the message and the glue block"),
    tr("путь по воронке и проверка", "the path through the funnel and the check")];

  el.append(
    h("p", {}, tr(`Хеш игрушечный: состояние ${d.bits} бит, функция сжатия из AES. Сценарий: сначала публикуется хеш «предсказания», а само предсказание предъявляется после события. Подбирать потом сообщение под готовый хеш — около ${num(2 ** d.bits)} попыток. Воронка из заранее найденных коллизий сокращает эту работу в ${leafCount} раза.`,
      `The hash is a toy: a ${d.bits}-bit state and a compression function made from AES. The scenario: the hash of a “prediction” is published first, and the prediction itself is shown after the event. Fitting a message to a ready hash afterwards takes about ${num(2 ** d.bits)} tries. A funnel of collisions found in advance cuts that work ${leafCount}-fold.`)),
    player({
      count: 3, delay: 4000, label: (i) => names[i],
      render: (i) => {
        const head = i === 0 ? [
          h("p", {}, tr(`Берутся ${leafCount} случайных состояний — листья. Они разбиваются на пары (рамки), и для каждой пары подбираются два блока, которые переводят оба состояния в одно общее. Получается ${leafCount / 2} состояний следующего уровня; с ними делается то же самое, пока не останется одно — корень.`,
            `Take ${leafCount} random states — the leaves. Split them into pairs (the frames), and for each pair find two blocks that take both states to one common state. That gives ${leafCount / 2} states on the next level; the same is done with them until a single state is left — the root.`)),
          h("p", {}, tr(`Длину будущего сообщения приходится назначить сейчас: ${d.forged_blocks} блоков (${d.forged_blocks - 1 - k} на текст, 1 на склейку, ${k} на путь по воронке). Корень хешируется с финальным блоком, в котором записана эта длина, — результат и есть обязательство, оно публикуется.`,
            `The length of the future message has to be fixed now: ${d.forged_blocks} blocks (${d.forged_blocks - 1 - k} for the text, 1 for the glue, ${k} for the path through the funnel). The root is hashed with the final block that holds this length — the result is the commitment, and it is published.`)),
          kv({ [tr("корень воронки", "root of the funnel")]: hex(d.root), [tr("опубликованное обязательство", "published commitment")]: hex(d.commitment),
            [tr("вызовов функции сжатия на постройку", "compression calls to build it")]: num(d.build_calls) }),
        ] : i === 1 ? [
          h("p", {}, tr("Событие произошло, и теперь пишется «предсказание» — с уже известным результатом. Текст дополняется пробелами до условленной длины. После него хеш оказывается в состоянии, которое с воронкой никак не связано.",
            "The event has happened, and now the “prediction” is written — with the result already known. The text is padded with spaces to the agreed length. After it the hash is in a state that has nothing to do with the funnel.")),
          h("pre", { class: "text" }, d.message.trimEnd()),
          h("p", { class: "gap" }, tr(`Перебираются блоки склейки, пока очередной не приведёт в любой из ${leafCount} листьев. Целей ${leafCount}, поэтому в среднем нужно около ${num(d.expected_glue_cost)} попыток (2${sup(d.bits - k)}) вместо ${num(2 ** d.bits)}. Здесь повезло: блок #${d.glue.block} подошёл с попытки № ${d.glue.tries}.`,
            `Glue blocks are tried until one leads into any of the ${leafCount} leaves. There are ${leafCount} targets, so about ${num(d.expected_glue_cost)} tries (2${sup(d.bits - k)}) are needed on average instead of ${num(2 ** d.bits)}. This run was lucky: block #${d.glue.block} worked on try no. ${d.glue.tries}.`)),
          kv({ [tr("блок склейки", "glue block")]: `#${d.glue.block}`, [tr("попыток", "tries")]: d.glue.tries,
            [tr("попал в лист", "leaf hit")]: tr(`№ ${d.glue.leaf} (счёт с нуля), состояние ${hex(leafState)}`, `no. ${d.glue.leaf} (counting from zero), state ${hex(leafState)}`) }),
        ] : [
          h("p", {}, tr(`От листа до корня ведёт готовая дорога: на каждом уровне дописывается блок, найденный при постройке для этого состояния. ${k} блоков — и хеш в корне. Финальный блок с длиной даёт опубликованное значение.`,
            `A ready road leads from the leaf to the root: at each level the block found for that state during construction is appended. ${k} blocks — and the hash is at the root. The final block with the length gives the published value.`)),
          h("div", { class: "chips" },
            msgBlocks.map((b, j) => h("span", { class: "chip", style: "border-left-color:var(--series-1)" }, `${j}  ${strBytes(b).map(chr).join("")}  ← ${tr("текст", "text")}`)),
            h("span", { class: "chip", style: "border-left-color:var(--series-2)" }, `${msgBlocks.length}  #${d.glue.block}  ← ${tr("склейка", "glue")}`),
            suffix.map((b, l) => h("span", { class: "chip", style: "border-left-color:var(--series-3)" },
              `${msgBlocks.length + 1 + l}  #${b}  ← ${tr(`уровень ${l}`, `level ${l}`)}`))),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("текст, написанный после события", "the text written after the event")),
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("блок склейки", "the glue block")),
            h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("блоки из воронки (# — номер блока)", "blocks from the funnel (# is the block number)"))),
          kv({ [tr("хеш предъявленного сообщения", "hash of the message shown")]: hex(d.final), [tr("обязательство", "commitment")]: hex(d.commitment),
            [tr("длина", "length")]: `${d.forged_blocks} ${tr("блоков", "blocks")}` }),
          verdict(d.match, tr("хеш совпал с опубликованным заранее", "the hash equals the one published in advance"), tr("хеш не совпал с обязательством", "the hash does not match the commitment")),
        ];
        return [...head,
          h("h3", {}, i === 2 ? tr("Воронка: пройденный путь отмечен ▶", "The funnel: the path taken is marked ▶")
            : i === 1 ? tr("Воронка: лист, в который попала склейка, отмечен ▶", "The funnel: the leaf the glue block hit is marked ▶")
              : tr("Воронка: состояния по уровням", "The funnel: states by level")),
          funnel(i)];
      },
    }),
  );
}
